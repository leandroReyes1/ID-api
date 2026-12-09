import prisma from '../lib/prisma.js';
import { hashPassword, comparePassword, dummyCompare, validatePassword } from '../lib/password.js';
import { signAccessToken, verifyAccessToken, decodeAccessToken } from '../lib/tokens.js';
import { randomToken, sha256, safeEqual, generateNumericCode } from '../lib/crypto.js';
import { sendResetPasswordEmail, sendEmailChangeCodeEmail } from '../lib/email.js';
import { logEvent } from '../lib/audit.js';
import { logger } from '../lib/logger.js';
import { AppError, badRequest, forbidden, unauthorized } from '../lib/errors.js';
import { validate } from '../lib/validate.js';
import * as schemas from '../lib/schemas.js';
import {
  createSession,
  rotateSession,
  revokeSession,
  revokeByRefreshToken,
  revokeUserSessions,
} from '../lib/sessions.js';
import { isLocked, registerFailure, registerSuccess, UNLOCK_DATA } from '../lib/lockout.js';

const GENERIC_RESET_MESSAGE = 'Si el correo existe, se ha enviado un enlace de recuperación';

const publicUser = (user, roleName) => ({
  id: user.id,
  username: user.username,
  email: user.email,
  recoveryEmail: user.recoveryEmail ?? null,
  role: roleName ?? null,
  mustChangePassword: Boolean(user.mustChangePassword),
  recommendPasswordChange: Boolean(user.recommendPasswordChange),
  tempPasswordExpiresAt: user.tempPasswordExpiresAt ?? null,
});

const getBearer = (req) => {
  const header = req.get('authorization');
  if (header && header.startsWith('Bearer ')) return header.slice(7);
  return typeof req.body?.token === 'string' ? req.body.token : null;
};

const assertPasswordPolicy = (password, project) => {
  const error = validatePassword(password, project);
  if (error) throw badRequest(error, 'PASSWORD_POLICY');
};

// Valida el access token Y que su sesión siga activa (no revocada ni vencida) y el usuario activo.
// Devuelve { session, user, claims } o lanza AppError(401).
const resolveAuth = async (project, token) => {
  if (!token) throw unauthorized('Token requerido', 'INVALID_TOKEN');

  const claims = verifyAccessToken(project, token);
  if (claims.pid !== project.id || !claims.sid) throw unauthorized('Token inválido', 'INVALID_TOKEN');

  const session = await prisma.session.findFirst({
    where: {
      id: claims.sid,
      projectId: project.id,
      userId: claims.sub,
      revokedAt: null,
      expiresAt: { gt: new Date() },
      user: { isActive: true },
    },
    include: { user: { include: { role: true } } },
  });
  if (!session) throw unauthorized('Sesión revocada o expirada', 'INVALID_TOKEN');

  return { session, user: session.user, claims };
};

// Construye la respuesta con access token + refresh token
const buildTokenResponse = (project, user, session, refreshToken) => ({
  token: signAccessToken(project, user, user.role?.name, session.id),
  refreshToken,
  tokenType: 'Bearer',
  expiresIn: project.accessTokenMinutes * 60, // segundos de vida del access token
  sessionHours: project.sessionHours,
  sessionExpiresAt: session.expiresAt,
  user: publicUser(user, user.role?.name),
});

// POST /api/v1/auth/login   { identifier, password }
// identifier = nombre de usuario o correo electrónico
export const login = async (req, res) => {
  const { identifier, password } = validate(schemas.loginSchema, req.body);
  const project = req.project;

  const id = identifier.toLowerCase();
  const where = id.includes('@') ? { projectId: project.id, email: id } : { projectId: project.id, username: id };

  const user = await prisma.user.findFirst({ where, include: { role: true } });
  const locked = user ? isLocked(user) : false;

  // Siempre se hace una comparación bcrypt (real o falsa) para igualar tiempos de respuesta
  const valid = user && !locked ? await comparePassword(password, user.passwordHash) : await dummyCompare(password);

  if (!user || locked || !valid || !user.isActive) {
    let event = 'LOGIN_FAILED';
    let lockedUntil = locked ? user.lockedUntil : null;
    if (locked) event = 'LOGIN_BLOCKED';
    else if (user && user.isActive && !valid) {
      const nowLockedUntil = await registerFailure(user);
      if (nowLockedUntil) {
        event = 'ACCOUNT_LOCKED';
        lockedUntil = nowLockedUntil;
        logger.warn('account_locked', { projectId: project.id, userId: user.id });
      }
    }
    await logEvent({ projectId: project.id, userId: user?.id, event, identifier: id, ip: req.ip });

    if (lockedUntil) {
      const minutesLeft = Math.max(1, Math.ceil((lockedUntil.getTime() - Date.now()) / 60000));
      const unit = minutesLeft === 1 ? 'minuto' : 'minutos';
      throw new AppError(
        429,
        'ACCOUNT_LOCKED',
        `Demasiados intentos fallidos. Por seguridad, espera ${minutesLeft} ${unit} e intenta de nuevo.`
      );
    }
    throw unauthorized('Credenciales inválidas', 'INVALID_CREDENTIALS');
  }

  // Si la contraseña temporal generada superó las 24 horas sin cambiarse, se bloquea el ingreso
  if (user.tempPasswordExpiresAt && user.tempPasswordExpiresAt <= new Date()) {
    await logEvent({ projectId: project.id, userId: user.id, event: 'TEMP_PASSWORD_EXPIRED', identifier: id, ip: req.ip });
    throw forbidden(
      'Tu contraseña temporal expiró (24 horas). Usa "¿Olvidaste tu contraseña?" para crear una nueva.',
      'TEMP_PASSWORD_EXPIRED'
    );
  }

  await registerSuccess(user);
  const { session, refreshToken } = await createSession({
    project,
    user,
    ip: req.ip,
    userAgent: req.get('user-agent'),
  });
  await logEvent({ projectId: project.id, userId: user.id, event: 'LOGIN_OK', identifier: id, ip: req.ip });

  return res.json(buildTokenResponse(project, user, session, refreshToken));
};

// POST /api/v1/auth/refresh   { refreshToken }  → access token nuevo + refresh token nuevo (rotación)
export const refresh = async (req, res) => {
  const { refreshToken } = validate(schemas.refreshSchema, req.body);
  const project = req.project;

  const rotated = await rotateSession({ project, refreshToken });
  return res.json(buildTokenResponse(project, rotated.user, rotated.session, rotated.refreshToken));
};

// POST /api/v1/auth/logout   { refreshToken }  o  Authorization: Bearer <access token>
// Idempotente: siempre responde 200.
export const logout = async (req, res) => {
  const project = req.project;
  const refreshToken = typeof req.body?.refreshToken === 'string' ? req.body.refreshToken : null;

  if (refreshToken) {
    await revokeByRefreshToken(project.id, refreshToken, 'LOGOUT');
  } else {
    const token = getBearer(req);
    const claims = token ? decodeAccessToken(project, token) : null;
    if (claims?.sid && claims.pid === project.id) await revokeSession(claims.sid, 'LOGOUT', project.id);
  }
  return res.json({ message: 'Sesión cerrada' });
};

// POST /api/v1/auth/logout-all   (Bearer) → cierra TODAS las sesiones del usuario
export const logoutAll = async (req, res) => {
  const { user } = await resolveAuth(req.project, getBearer(req));
  const result = await revokeUserSessions(user.id, 'LOGOUT_ALL');
  await logEvent({ projectId: req.project.id, userId: user.id, event: 'LOGOUT_ALL', ip: req.ip });
  return res.json({ message: 'Todas las sesiones cerradas', revoked: result.count });
};

// POST /api/v1/auth/verify   (Authorization: Bearer <token>  o  { token })
export const verify = async (req, res) => {
  try {
    const { user } = await resolveAuth(req.project, getBearer(req));
    return res.json({ valid: true, user: publicUser(user, user.role?.name) });
  } catch (error) {
    if (error instanceof AppError) {
      return res.status(error.status).json({ valid: false, error: error.message, code: error.code });
    }
    throw error;
  }
};

// GET /api/v1/auth/me   (Authorization: Bearer <token>)
export const me = async (req, res) => {
  const { user } = await resolveAuth(req.project, getBearer(req));
  return res.json({ user: { ...publicUser(user, user.role?.name), createdAt: user.createdAt } });
};

// POST /api/v1/auth/change-password   (Bearer) { currentPassword, newPassword }
export const changePassword = async (req, res) => {
  const { currentPassword, newPassword } = validate(schemas.changePasswordSchema, req.body);
  const project = req.project;

  const { user, session } = await resolveAuth(project, getBearer(req));

  if (!(await comparePassword(currentPassword, user.passwordHash))) {
    throw unauthorized('La contraseña actual es incorrecta', 'INVALID_CREDENTIALS');
  }
  assertPasswordPolicy(newPassword, project);

  await prisma.user.update({
    where: { id: user.id },
    data: {
      passwordHash: await hashPassword(newPassword),
      mustChangePassword: false,
      recommendPasswordChange: false,
      tempPasswordExpiresAt: null,
      ...UNLOCK_DATA,
    },
  });
  // Cierra las demás sesiones (otros dispositivos); la actual se conserva
  await revokeUserSessions(user.id, 'PASSWORD_CHANGED', session.id);
  await logEvent({ projectId: project.id, userId: user.id, event: 'PASSWORD_CHANGED', ip: req.ip });
  return res.json({ message: 'Contraseña actualizada' });
};

// POST /api/v1/auth/forgot-password   { email, useRecoveryEmail?: boolean }
// Acepta el correo principal O el correo de recuperación. Si useRecoveryEmail=true,
// envía el enlace directamente al correo de recuperación registrado de la cuenta.
export const forgotPassword = async (req, res) => {
  const { email, useRecoveryEmail } = validate(schemas.forgotPasswordSchema, req.body);
  const project = req.project;

  const user = await prisma.user.findFirst({
    where: {
      projectId: project.id,
      isActive: true,
      OR: [{ email }, { recoveryEmail: email }],
    },
  });

  if (user) {
    const matchedByRecovery = Boolean(user.recoveryEmail && user.recoveryEmail.toLowerCase() === email);
    const destination = useRecoveryEmail || matchedByRecovery ? user.recoveryEmail : user.email;

    if (destination) {
      try {
        const resetToken = randomToken(32);
        await prisma.user.update({
          where: { id: user.id },
          data: { resetTokenHash: sha256(resetToken), resetTokenExpiry: new Date(Date.now() + 15 * 60 * 1000) },
        });
        await sendResetPasswordEmail(project, destination, resetToken);
        await logEvent({
          projectId: project.id,
          userId: user.id,
          event: useRecoveryEmail || matchedByRecovery ? 'RESET_REQUESTED_RECOVERY' : 'RESET_REQUESTED',
          identifier: destination,
          ip: req.ip,
        });
      } catch (error) {
        logger.error('forgot_password_failed', { projectId: project.id, error });
      }
    }
  }

  // Respuesta idéntica exista o no el correo (evita enumeración de usuarios)
  return res.json({ message: GENERIC_RESET_MESSAGE });
};

// POST /api/v1/auth/reset-password   { token, newPassword }
export const resetPassword = async (req, res) => {
  const { token, newPassword } = validate(schemas.resetPasswordSchema, req.body);
  const project = req.project;

  assertPasswordPolicy(newPassword, project);

  const user = await prisma.user.findFirst({
    where: { projectId: project.id, resetTokenHash: sha256(token), resetTokenExpiry: { gt: new Date() } },
  });
  if (!user) throw badRequest('Token inválido o expirado', 'RESET_TOKEN_INVALID');

  await prisma.user.update({
    where: { id: user.id },
    data: {
      passwordHash: await hashPassword(newPassword),
      resetTokenHash: null,
      resetTokenExpiry: null,
      mustChangePassword: false,
      recommendPasswordChange: false,
      tempPasswordExpiresAt: null,
      ...UNLOCK_DATA,
    },
  });
  await revokeUserSessions(user.id, 'PASSWORD_RESET');
  await logEvent({ projectId: project.id, userId: user.id, event: 'PASSWORD_RESET', ip: req.ip });

  return res.json({ message: 'Contraseña restablecida con éxito' });
};

const EMAIL_CODE_TTL_MS = 15 * 60 * 1000;
const EMAIL_CODE_MAX_ATTEMPTS = 3;

// POST /api/v1/auth/request-email-change   (Bearer) { newEmail, currentPassword, sendTo?: 'new_email' | 'recovery_email' }
// Envía un código OTP de 6 dígitos al nuevo correo (o al correo de recuperación si sendTo='recovery_email').
export const requestEmailChange = async (req, res) => {
  const { newEmail, currentPassword, sendTo = 'new_email' } = validate(schemas.requestEmailChangeSchema, req.body);
  const project = req.project;

  const { user } = await resolveAuth(project, getBearer(req));

  if (!(await comparePassword(currentPassword, user.passwordHash))) {
    throw unauthorized('La contraseña actual es incorrecta', 'INVALID_CREDENTIALS');
  }
  if (user.email && user.email.toLowerCase() === newEmail) {
    throw badRequest('El nuevo correo es igual a tu correo actual', 'SAME_EMAIL');
  }

  const targetEmail = sendTo === 'recovery_email' ? user.recoveryEmail : newEmail;
  if (!targetEmail) {
    throw badRequest('Tu cuenta no tiene un correo de recuperación registrado', 'NO_RECOVERY_EMAIL');
  }

  const existing = await prisma.user.findFirst({
    where: { projectId: project.id, email: newEmail, NOT: { id: user.id } },
    select: { id: true },
  });
  if (existing) throw new AppError(409, 'EMAIL_IN_USE', 'Ese correo ya está registrado en este proyecto');

  const code = generateNumericCode();
  const expiry = new Date(Date.now() + EMAIL_CODE_TTL_MS);

  await prisma.user.update({
    where: { id: user.id },
    data: {
      pendingEmail: newEmail,
      emailCodeHash: sha256(code),
      emailCodeExpiry: expiry,
      emailCodeAttempts: 0,
    },
  });

  try {
    await sendEmailChangeCodeEmail(project, { to: targetEmail, code, recipientName: user.username });
  } catch (error) {
    await prisma.user.update({
      where: { id: user.id },
      data: { pendingEmail: null, emailCodeHash: null, emailCodeExpiry: null, emailCodeAttempts: 0 },
    });
    logger.error('email_change_send_failed', { projectId: project.id, userId: user.id, error });
    throw new AppError(502, 'EMAIL_DELIVERY_FAILED', `No se pudo enviar el código de verificación: ${error.message}`);
  }

  await logEvent({ projectId: project.id, userId: user.id, event: 'EMAIL_CHANGE_REQUESTED', identifier: targetEmail, ip: req.ip });
  return res.json({
    message:
      sendTo === 'recovery_email'
        ? 'Te enviamos un código de 6 dígitos a tu correo de recuperación'
        : 'Te enviamos un código de 6 dígitos a tu nuevo correo',
    pendingEmail: newEmail,
    sentTo: targetEmail,
    expiresInMinutes: 15,
  });
};

// POST /api/v1/auth/confirm-email-change   (Bearer) { code }
// Valida el código de 6 dígitos (máx. 3 intentos) y aplica el cambio de correo.
export const confirmEmailChange = async (req, res) => {
  const { code } = validate(schemas.confirmEmailChangeSchema, req.body);
  const project = req.project;

  const { user } = await resolveAuth(project, getBearer(req));
  const cleanCode = code.replace(/\s+/g, '');

  if (!user.pendingEmail || !user.emailCodeHash || !user.emailCodeExpiry || user.emailCodeExpiry <= new Date()) {
    throw badRequest('No hay un cambio de correo pendiente o el código expiró', 'INVALID_EMAIL_CODE');
  }

  if (!/^\d{6}$/.test(cleanCode) || !safeEqual(sha256(cleanCode), user.emailCodeHash)) {
    const nextAttempts = (user.emailCodeAttempts || 0) + 1;
    if (nextAttempts >= EMAIL_CODE_MAX_ATTEMPTS) {
      await prisma.user.update({
        where: { id: user.id },
        data: { pendingEmail: null, emailCodeHash: null, emailCodeExpiry: null, emailCodeAttempts: 0 },
      });
      throw badRequest('Demasiados intentos fallidos. Solicita un nuevo código.', 'EMAIL_CODE_EXHAUSTED');
    }
    await prisma.user.update({ where: { id: user.id }, data: { emailCodeAttempts: nextAttempts } });
    throw badRequest(`Código incorrecto (intento ${nextAttempts} de ${EMAIL_CODE_MAX_ATTEMPTS})`, 'INVALID_EMAIL_CODE');
  }

  const nextEmail = user.pendingEmail;
  const conflict = await prisma.user.findFirst({
    where: { projectId: project.id, email: nextEmail, NOT: { id: user.id } },
    select: { id: true },
  });
  if (conflict) throw new AppError(409, 'EMAIL_IN_USE', 'Ese correo ya fue registrado por otra cuenta');

  // Si el usuario usaba su correo como username, lo actualizamos también si no choca
  let nextUsername = user.username;
  if (user.email && user.username.toLowerCase() === user.email.toLowerCase()) {
    const userConflict = await prisma.user.findFirst({
      where: { projectId: project.id, username: nextEmail, NOT: { id: user.id } },
      select: { id: true },
    });
    if (!userConflict) nextUsername = nextEmail;
  }

  const updated = await prisma.user.update({
    where: { id: user.id },
    data: {
      email: nextEmail,
      username: nextUsername,
      pendingEmail: null,
      emailCodeHash: null,
      emailCodeExpiry: null,
      emailCodeAttempts: 0,
    },
    include: { role: true },
  });

  await logEvent({ projectId: project.id, userId: user.id, event: 'EMAIL_CHANGED', identifier: nextEmail, ip: req.ip });
  return res.json({
    message: 'Correo actualizado correctamente',
    user: publicUser(updated, updated.role?.name),
  });
};

// PATCH /api/v1/auth/recovery-email   (Bearer) { recoveryEmail, currentPassword }
// Permite registrar, actualizar o quitar el correo de recuperación del usuario autenticado.
export const updateRecoveryEmail = async (req, res) => {
  const { recoveryEmail, currentPassword } = validate(schemas.updateRecoveryEmailSchema, req.body);
  const project = req.project;

  const { user } = await resolveAuth(project, getBearer(req));
  if (!(await comparePassword(currentPassword, user.passwordHash))) {
    throw unauthorized('La contraseña actual es incorrecta', 'INVALID_CREDENTIALS');
  }
  if (recoveryEmail && user.email && user.email.toLowerCase() === recoveryEmail) {
    throw badRequest('El correo de recuperación debe ser distinto a tu correo principal', 'SAME_EMAIL');
  }

  const updated = await prisma.user.update({
    where: { id: user.id },
    data: { recoveryEmail: recoveryEmail ?? null },
    include: { role: true },
  });

  await logEvent({
    projectId: project.id,
    userId: user.id,
    event: 'RECOVERY_EMAIL_UPDATED',
    identifier: updated.recoveryEmail || 'removed',
    ip: req.ip,
  });

  return res.json({
    message: updated.recoveryEmail ? 'Correo de recuperación actualizado' : 'Correo de recuperación eliminado',
    user: publicUser(updated, updated.role?.name),
  });
};
