import prisma from '../lib/prisma.js';
import { hashPassword, comparePassword, dummyCompare, validatePassword } from '../lib/password.js';
import { signAccessToken, verifyAccessToken, decodeAccessToken } from '../lib/tokens.js';
import { randomToken, sha256 } from '../lib/crypto.js';
import { sendResetPasswordEmail } from '../lib/email.js';
import { logEvent } from '../lib/audit.js';
import { logger } from '../lib/logger.js';
import { AppError, badRequest, unauthorized } from '../lib/errors.js';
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
  role: roleName ?? null,
  mustChangePassword: Boolean(user.mustChangePassword),
  recommendPasswordChange: Boolean(user.recommendPasswordChange),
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
    if (locked) event = 'LOGIN_BLOCKED';
    else if (user && user.isActive && !valid) {
      const nowLocked = await registerFailure(user);
      if (nowLocked) {
        event = 'ACCOUNT_LOCKED';
        logger.warn('account_locked', { projectId: project.id, userId: user.id });
      }
    }
    await logEvent({ projectId: project.id, userId: user?.id, event, identifier: id, ip: req.ip });
    throw unauthorized('Credenciales inválidas', 'INVALID_CREDENTIALS');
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
      ...UNLOCK_DATA,
    },
  });
  // Cierra las demás sesiones (otros dispositivos); la actual se conserva
  await revokeUserSessions(user.id, 'PASSWORD_CHANGED', session.id);
  await logEvent({ projectId: project.id, userId: user.id, event: 'PASSWORD_CHANGED', ip: req.ip });
  return res.json({ message: 'Contraseña actualizada' });
};

// POST /api/v1/auth/forgot-password   { email }
export const forgotPassword = async (req, res) => {
  const { email } = validate(schemas.forgotPasswordSchema, req.body);
  const project = req.project;

  const user = await prisma.user.findFirst({ where: { projectId: project.id, email, isActive: true } });

  if (user) {
    try {
      const resetToken = randomToken(32);
      await prisma.user.update({
        where: { id: user.id },
        data: { resetTokenHash: sha256(resetToken), resetTokenExpiry: new Date(Date.now() + 15 * 60 * 1000) },
      });
      await sendResetPasswordEmail(project, user.email, resetToken);
      await logEvent({ projectId: project.id, userId: user.id, event: 'RESET_REQUESTED', ip: req.ip });
    } catch (error) {
      logger.error('forgot_password_failed', { projectId: project.id, error });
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
      ...UNLOCK_DATA,
    },
  });
  await revokeUserSessions(user.id, 'PASSWORD_RESET');
  await logEvent({ projectId: project.id, userId: user.id, event: 'PASSWORD_RESET', ip: req.ip });

  return res.json({ message: 'Contraseña restablecida con éxito' });
};
