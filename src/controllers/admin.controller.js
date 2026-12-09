import prisma from '../lib/prisma.js';
import { hashPassword, comparePassword, dummyCompare, validatePassword } from '../lib/password.js';
import { generateClientCredentials, generateLiveClientCredentials, randomToken, sha256, safeEqual, generateNumericCode, slugify } from '../lib/crypto.js';
import { generateProjectKeys } from '../lib/keys.js';
import { signAdminToken, ADMIN_COOKIE, adminCookieOptions } from '../middlewares/admin.middleware.js';
import { config } from '../config/env.js';
import { AppError, badRequest, forbidden, notFound, unauthorized } from '../lib/errors.js';
import { encryptSecret } from '../lib/secretBox.js';
import { sendTestEmail, sendAdminResetPasswordEmail, sendAdminEmailChangeCodeEmail, sendProjectLifecycleCodeEmail } from '../lib/email.js';
import { logEvent } from '../lib/audit.js';
import { logger } from '../lib/logger.js';
import { validate } from '../lib/validate.js';
import * as schemas from '../lib/schemas.js';
import { UNLOCK_DATA } from '../lib/lockout.js';
import { listActiveSessions, revokeSession, revokeUserSessions, revokeProjectSessions } from '../lib/sessions.js';

// Nunca exponer secretos al panel (incluyendo smtpPassEnc, liveClientSecretHash y códigos OTP)
const serializeProject = ({
  clientSecretHash,
  liveClientSecretHash,
  signingSecret,
  privateKeyEnc,
  publicKeyPem,
  smtpPassEnc,
  lifecycleCodeHash,
  lifecycleCodeAction,
  lifecycleCodeAdminId,
  lifecycleCodeExpiry,
  lifecycleCodeAttempts,
  ...project
}) => ({
  ...project,
  hasSmtpPassword: Boolean(smtpPassEnc),
  jwksUrl: project.clientId ? `${config.publicApiUrl || ''}/api/v1/jwks/${project.clientId}` : undefined,
  liveJwksUrl: project.liveClientId ? `${config.publicApiUrl || ''}/api/v1/jwks/${project.liveClientId}` : null,
});

const serializeUser = ({ passwordHash, resetTokenHash, resetTokenExpiry, emailCodeHash, emailCodeExpiry, emailCodeAttempts, ...user }) => user;
const serializeAdmin = ({ passwordHash, resetTokenHash, resetTokenExpiry, emailCodeHash, emailCodeExpiry, emailCodeAttempts, ...admin }) => ({
  ...admin,
  pendingEmail: admin.pendingEmail && emailCodeExpiry && emailCodeExpiry > new Date() ? admin.pendingEmail : null,
});

const normalizeOrigin = (value) => {
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol)) return null;
    return url.origin;
  } catch {
    return null;
  }
};

const requireProject = async (id) => {
  const project = await prisma.project.findUnique({ where: { id } });
  if (!project) throw notFound('Proyecto no encontrado', 'PROJECT_NOT_FOUND');
  return project;
};

const assertPassword = (password, project) => {
  const error = validatePassword(password, project);
  if (error) throw badRequest(error, 'PASSWORD_POLICY');
};

// ---------- Sesión de administrador y recuperación ----------

export const adminLogin = async (req, res) => {
  const { email, password } = validate(schemas.adminLoginSchema, req.body);

  const admin = await prisma.adminUser.findUnique({ where: { email: email.toLowerCase() } });
  const valid = admin && admin.isActive ? await comparePassword(password, admin.passwordHash) : await dummyCompare(password);
  if (!admin || !admin.isActive || !valid) throw unauthorized('Credenciales inválidas', 'INVALID_CREDENTIALS');

  res.cookie(ADMIN_COOKIE, signAdminToken(admin), adminCookieOptions);
  return res.json({ admin: serializeAdmin(admin) });
};

export const adminLogout = (req, res) => {
  res.clearCookie(ADMIN_COOKIE, { ...adminCookieOptions, maxAge: undefined });
  return res.json({ message: 'Sesión cerrada' });
};

export const adminForgotPassword = async (req, res) => {
  const { email } = validate(schemas.adminForgotPasswordSchema, req.body);
  const admin = await prisma.adminUser.findUnique({ where: { email } });

  if (admin && admin.isActive) {
    try {
      const resetToken = randomToken(32);
      await prisma.adminUser.update({
        where: { id: admin.id },
        data: { resetTokenHash: sha256(resetToken), resetTokenExpiry: new Date(Date.now() + 15 * 60 * 1000) },
      });
      await sendAdminResetPasswordEmail(admin.email, admin.name, resetToken);
    } catch (error) {
      logger.error('admin_forgot_password_failed', { adminId: admin.id, error });
    }
  }

  return res.json({ message: 'Si el correo está registrado, enviamos un enlace para restablecer tu contraseña' });
};

export const adminResetPassword = async (req, res) => {
  const { token, newPassword } = validate(schemas.adminResetPasswordSchema, req.body);

  const admin = await prisma.adminUser.findFirst({
    where: { resetTokenHash: sha256(token), resetTokenExpiry: { gt: new Date() }, isActive: true },
  });
  if (!admin) throw badRequest('El enlace es inválido o expiró', 'RESET_TOKEN_INVALID');

  await prisma.adminUser.update({
    where: { id: admin.id },
    data: { passwordHash: await hashPassword(newPassword), resetTokenHash: null, resetTokenExpiry: null },
  });

  return res.json({ message: 'Contraseña actualizada correctamente. Ya puedes iniciar sesión.' });
};

export const adminMe = (req, res) => res.json({ admin: req.admin });

export const adminUpdateProfile = async (req, res) => {
  const data = validate(schemas.adminUpdateProfileSchema, req.body);
  const updated = await prisma.adminUser.update({
    where: { id: req.admin.id },
    data,
  });
  return res.json({ admin: serializeAdmin(updated) });
};

// El administrador o colaborador cambia su propia contraseña (pide la actual)
export const adminChangePassword = async (req, res) => {
  const { currentPassword, newPassword } = validate(schemas.adminChangePasswordSchema, req.body);

  const admin = await prisma.adminUser.findUnique({ where: { id: req.admin.id } });
  if (!admin || !(await comparePassword(currentPassword, admin.passwordHash))) {
    throw unauthorized('La contraseña actual es incorrecta', 'INVALID_CREDENTIALS');
  }

  await prisma.adminUser.update({ where: { id: admin.id }, data: { passwordHash: await hashPassword(newPassword) } });
  return res.json({ message: 'Contraseña actualizada' });
};

// Solicitar cambio de correo del administrador/colaborador: envía código OTP de 6 dígitos
export const adminRequestEmailChange = async (req, res) => {
  const { newEmail, currentPassword } = validate(schemas.requestEmailChangeSchema, req.body);

  const admin = await prisma.adminUser.findUnique({ where: { id: req.admin.id } });
  if (!admin || !(await comparePassword(currentPassword, admin.passwordHash))) {
    throw unauthorized('La contraseña actual es incorrecta', 'INVALID_CREDENTIALS');
  }
  if (admin.email.toLowerCase() === newEmail) {
    throw badRequest('El nuevo correo es igual a tu correo actual', 'SAME_EMAIL');
  }

  const existing = await prisma.adminUser.findUnique({ where: { email: newEmail }, select: { id: true } });
  if (existing) throw new AppError(409, 'EMAIL_IN_USE', 'Ese correo ya está registrado por otra cuenta del panel');

  const code = generateNumericCode();
  await prisma.adminUser.update({
    where: { id: admin.id },
    data: {
      pendingEmail: newEmail,
      emailCodeHash: sha256(code),
      emailCodeExpiry: new Date(Date.now() + 15 * 60 * 1000),
      emailCodeAttempts: 0,
    },
  });

  try {
    await sendAdminEmailChangeCodeEmail(newEmail, admin.name, code);
  } catch (error) {
    await prisma.adminUser.update({
      where: { id: admin.id },
      data: { pendingEmail: null, emailCodeHash: null, emailCodeExpiry: null, emailCodeAttempts: 0 },
    });
    logger.error('admin_email_change_send_failed', { adminId: admin.id, error });
    throw new AppError(502, 'EMAIL_DELIVERY_FAILED', `No se pudo enviar el código de verificación: ${error.message}`);
  }

  return res.json({
    message: 'Te enviamos un código de 6 dígitos a tu nuevo correo',
    pendingEmail: newEmail,
    expiresInMinutes: 15,
  });
};

// Confirmar cambio de correo del administrador con el código de 6 dígitos (máx. 3 intentos)
export const adminConfirmEmailChange = async (req, res) => {
  const { code } = validate(schemas.confirmEmailChangeSchema, req.body);
  const cleanCode = code.replace(/\s+/g, '');

  const admin = await prisma.adminUser.findUnique({ where: { id: req.admin.id } });
  if (!admin || !admin.pendingEmail || !admin.emailCodeHash || !admin.emailCodeExpiry || admin.emailCodeExpiry <= new Date()) {
    throw badRequest('No hay un cambio de correo pendiente o el código expiró', 'INVALID_EMAIL_CODE');
  }

  if (!/^\d{6}$/.test(cleanCode) || !safeEqual(sha256(cleanCode), admin.emailCodeHash)) {
    const nextAttempts = (admin.emailCodeAttempts || 0) + 1;
    if (nextAttempts >= 3) {
      await prisma.adminUser.update({
        where: { id: admin.id },
        data: { pendingEmail: null, emailCodeHash: null, emailCodeExpiry: null, emailCodeAttempts: 0 },
      });
      throw badRequest('Demasiados intentos fallidos. Solicita un nuevo código.', 'EMAIL_CODE_EXHAUSTED');
    }
    await prisma.adminUser.update({ where: { id: admin.id }, data: { emailCodeAttempts: nextAttempts } });
    throw badRequest(`Código incorrecto (intento ${nextAttempts} de 3)`, 'INVALID_EMAIL_CODE');
  }

  const conflict = await prisma.adminUser.findUnique({ where: { email: admin.pendingEmail }, select: { id: true } });
  if (conflict && conflict.id !== admin.id) {
    throw new AppError(409, 'EMAIL_IN_USE', 'Ese correo ya fue registrado por otra cuenta');
  }

  const updated = await prisma.adminUser.update({
    where: { id: admin.id },
    data: {
      email: admin.pendingEmail,
      pendingEmail: null,
      emailCodeHash: null,
      emailCodeExpiry: null,
      emailCodeAttempts: 0,
    },
  });

  // Re-emitimos la cookie JWT con el nuevo correo para mantener la sesión activa
  res.cookie(ADMIN_COOKIE, signAdminToken(updated), adminCookieOptions);
  return res.json({ message: 'Correo actualizado correctamente', admin: serializeAdmin(updated) });
};

// ---------- Colaboradores del panel (solo role: owner) ----------

export const listCollaborators = async (req, res) => {
  const admins = await prisma.adminUser.findMany({ orderBy: { createdAt: 'asc' } });
  return res.json({ collaborators: admins.map(serializeAdmin) });
};

export const createCollaborator = async (req, res) => {
  const body = validate(schemas.createCollaboratorSchema, req.body);
  const created = await prisma.adminUser.create({
    data: {
      name: body.name ?? null,
      email: body.email,
      passwordHash: await hashPassword(body.password),
      role: body.role,
      isActive: true,
    },
  });
  return res.status(201).json({ collaborator: serializeAdmin(created) });
};

export const updateCollaborator = async (req, res) => {
  const target = await prisma.adminUser.findUnique({ where: { id: req.params.adminId } });
  if (!target) throw notFound('Colaborador no encontrado', 'ADMIN_NOT_FOUND');

  const { password, ...data } = validate(schemas.updateCollaboratorSchema, req.body);

  if (target.id === req.admin.id && ((data.role && data.role !== 'owner') || data.isActive === false)) {
    throw badRequest('No puedes quitarte el rol de propietario ni desactivarte a ti mismo', 'CANNOT_MODIFY_SELF');
  }

  if (password !== undefined) {
    data.passwordHash = await hashPassword(password);
    data.resetTokenHash = null;
    data.resetTokenExpiry = null;
  }

  const updated = await prisma.adminUser.update({ where: { id: target.id }, data });
  return res.json({ collaborator: serializeAdmin(updated) });
};

export const deleteCollaborator = async (req, res) => {
  const target = await prisma.adminUser.findUnique({ where: { id: req.params.adminId } });
  if (!target) throw notFound('Colaborador no encontrado', 'ADMIN_NOT_FOUND');

  if (target.id === req.admin.id) {
    throw badRequest('No puedes eliminar tu propia cuenta', 'CANNOT_MODIFY_SELF');
  }

  await prisma.adminUser.delete({ where: { id: target.id } });
  return res.json({ message: 'Colaborador eliminado' });
};

// ---------- Proyectos ----------

export const listProjects = async (req, res) => {
  const onlyArchived = req.query.archived === 'true' || req.query.archived === '1';
  const projects = await prisma.project.findMany({
    where: onlyArchived ? { archivedAt: { not: null } } : { archivedAt: null },
    orderBy: onlyArchived ? { archivedAt: 'desc' } : { createdAt: 'desc' },
    include: { _count: { select: { users: true, origins: true, roles: true } } },
  });
  return res.json({ projects: projects.map(serializeProject) });
};

const DEFAULT_PROJECT_ROLES = ['superadmin', 'admin', 'staff'];
const DEFAULT_SECURITY_POLICY = {
  sessionHours: 24,
  accessTokenMinutes: 15,
  minPasswordLength: 8,
};

export const createProject = async (req, res) => {
  const body = validate(schemas.createProjectSchema, req.body);

  const originData = [];
  for (const o of body.origins ?? []) {
    const url = normalizeOrigin(o.url);
    if (!url) throw badRequest(`Origen inválido: ${o.url}`, 'INVALID_ORIGIN');
    originData.push({ url, environment: o.environment ?? 'production' });
  }

  const slug = slugify(body.name);
  const { clientId, clientSecret } = generateClientCredentials(slug);
  const keys = await generateProjectKeys();
  const requestedRoles = [...new Set(body.roles ?? [])];
  const roleNames = requestedRoles.length > 0 ? requestedRoles : DEFAULT_PROJECT_ROLES;

  const project = await prisma.project.create({
    data: {
      name: body.name,
      customerName: body.customerName ?? null,
      slug: `${slug}-${randomToken(2)}`,
      clientId,
      clientSecretHash: sha256(clientSecret),
      ...keys,
      resetUrl: body.resetUrl ?? null,
      loginUrl: body.loginUrl ?? null,
      mailFromName: body.mailFromName ?? null,
      mailFromEmail: body.mailFromEmail ?? null,
      smtpHost: body.smtpHost ?? null,
      smtpPort: body.smtpPort ?? null,
      smtpUser: body.smtpUser ?? null,
      smtpPassEnc: body.smtpPass ? encryptSecret(body.smtpPass, config.secretsKey) : null,
      allowApiProvisioning: Boolean(body.allowApiProvisioning),
      sessionHours: body.sessionHours ?? DEFAULT_SECURITY_POLICY.sessionHours,
      accessTokenMinutes: body.accessTokenMinutes ?? DEFAULT_SECURITY_POLICY.accessTokenMinutes,
      minPasswordLength: body.minPasswordLength ?? DEFAULT_SECURITY_POLICY.minPasswordLength,
      requireStrongPassword: Boolean(body.requireStrongPassword),
      createdByAdminId: req.admin.id,
      createdByRole: req.admin.role,
      origins: { create: originData },
      roles: { create: roleNames.map((name) => ({ name })) },
    },
  });

  // clientSecret solo se muestra esta vez; en la BD solo queda su hash
  return res.status(201).json({ project: serializeProject(project), clientId, clientSecret });
};

export const getProject = async (req, res) => {
  const project = await prisma.project.findUnique({
    where: { id: req.params.id },
    include: { origins: true, roles: true, _count: { select: { users: true } } },
  });
  if (!project) throw notFound('Proyecto no encontrado', 'PROJECT_NOT_FOUND');
  return res.json({ project: serializeProject(project) });
};

// Regla de gobierno: todo proyecto creado por un Propietario (o previo a esta función)
// solo puede ser dado de baja o reactivado por un Propietario. Un Editor solo puede gestionar
// baja/alta de proyectos que no pertenezcan a un Propietario.
const assertCanManageLifecycle = (admin, project) => {
  if (admin.role === 'owner') return;
  if (admin.role === 'editor' && project.createdByRole === 'editor') return;
  throw forbidden(
    'Este proyecto fue creado por un Propietario; solo un Propietario puede darlo de baja o reactivarlo.',
    'OWNER_PROJECT_PROTECTED'
  );
};

export const updateProject = async (req, res) => {
  const project = await requireProject(req.params.id);
  const { smtpPass, ...data } = validate(schemas.updateProjectSchema, req.body);

  if (data.isActive !== undefined && data.isActive !== project.isActive) {
    assertCanManageLifecycle(req.admin, project);
  }

  if (smtpPass !== undefined) {
    data.smtpPassEnc = smtpPass ? encryptSecret(smtpPass, config.secretsKey) : null;
  }
  // Si se borra el host SMTP propio, limpiamos también el resto de credenciales propias
  if (data.smtpHost === null) {
    data.smtpPort = null;
    data.smtpUser = null;
    data.smtpPassEnc = null;
  }

  const updated = await prisma.project.update({ where: { id: project.id }, data });
  if (data.isActive === false) await revokeProjectSessions(project.id, 'PROJECT_DISABLED');
  return res.json({ project: serializeProject(updated) });
};

// Envía un correo de prueba con la configuración del proyecto (propia o respaldo global)
export const testProjectEmail = async (req, res) => {
  const project = await requireProject(req.params.id);
  const { to } = validate(schemas.testEmailSchema, req.body);

  try {
    await sendTestEmail(project, to);
  } catch (error) {
    throw new AppError(502, 'EMAIL_DELIVERY_FAILED', `Error al enviar correo de prueba: ${error.message}`);
  }
  return res.json({ message: `Correo de prueba enviado a ${to}` });
};

export const deleteProject = async (req, res) => {
  const project = await requireProject(req.params.id);
  await prisma.project.delete({ where: { id: project.id } });
  return res.json({ message: 'Proyecto eliminado junto con sus usuarios' });
};

// Terminar registro de producción: guarda dominios https://, URLs y correo/SMTP,
// y genera/activa las claves de Producción (liveClientId + liveClientSecret).
export const activateProduction = async (req, res) => {
  const project = await prisma.project.findUnique({
    where: { id: req.params.id },
    include: { origins: true },
  });
  if (!project) throw notFound('Proyecto no encontrado', 'PROJECT_NOT_FOUND');

  const { productionOrigins, smtpPass, ...settings } = validate(schemas.activateProductionSchema, req.body);

  const normalizedOrigins = [];
  for (const raw of productionOrigins ?? []) {
    const url = normalizeOrigin(raw);
    if (!url || !url.startsWith('https://')) {
      throw badRequest(`Dominio de producción inválido (debe iniciar con https://): ${raw}`, 'INVALID_ORIGIN');
    }
    if (!normalizedOrigins.includes(url)) normalizedOrigins.push(url);
  }

  const existingProdUrls = new Set(
    project.origins.filter((o) => o.environment === 'production' && o.isActive).map((o) => o.url)
  );
  if (normalizedOrigins.length === 0 && existingProdUrls.size === 0) {
    throw badRequest('Agrega al menos un dominio de producción con https:// para activar producción', 'PRODUCTION_ORIGIN_REQUIRED');
  }

  const data = { ...settings };
  if (smtpPass !== undefined) {
    data.smtpPassEnc = smtpPass ? encryptSecret(smtpPass, config.secretsKey) : null;
  }
  if (data.smtpHost === null) {
    data.smtpPort = null;
    data.smtpUser = null;
    data.smtpPassEnc = null;
  }

  // Si aún no tiene claves de producción, las generamos y activamos ahora
  let liveClientSecret = null;
  if (!project.liveClientId || !project.liveClientSecretHash) {
    const creds = generateLiveClientCredentials(slugify(project.name));
    liveClientSecret = creds.liveClientSecret;
    data.liveClientId = creds.liveClientId;
    data.liveClientSecretHash = sha256(creds.liveClientSecret);
  }
  data.liveEnabled = true;
  if (!project.liveActivatedAt) data.liveActivatedAt = new Date();

  const existingAll = new Map(project.origins.map((o) => [o.url, o]));
  for (const url of normalizedOrigins) {
    const match = existingAll.get(url);
    if (!match) {
      await prisma.projectOrigin.create({ data: { projectId: project.id, url, environment: 'production', isActive: true } });
    } else if (match.environment !== 'production' || !match.isActive) {
      await prisma.projectOrigin.update({ where: { id: match.id }, data: { environment: 'production', isActive: true } });
    }
  }

  const updated = await prisma.project.update({
    where: { id: project.id },
    data,
    include: { origins: true, roles: true, _count: { select: { users: true } } },
  });

  return res.json({
    project: serializeProject(updated),
    liveClientId: updated.liveClientId,
    liveClientSecret,
    alreadyActive: !liveClientSecret,
  });
};

// Solicita código OTP por correo (enviado al admin/colaborador solicitante) para dar de baja o alta un proyecto
export const requestProjectLifecycle = async (req, res) => {
  const project = await requireProject(req.params.id);
  const { action } = validate(schemas.requestProjectLifecycleSchema, req.body);

  assertCanManageLifecycle(req.admin, project);

  if (action === 'archive' && project.archivedAt) {
    throw badRequest('Este proyecto ya se encuentra dado de baja', 'PROJECT_ALREADY_ARCHIVED');
  }
  if (action === 'restore' && !project.archivedAt) {
    throw badRequest('Este proyecto ya se encuentra activo', 'PROJECT_NOT_ARCHIVED');
  }

  const code = generateNumericCode();
  await prisma.project.update({
    where: { id: project.id },
    data: {
      lifecycleCodeHash: sha256(code),
      lifecycleCodeAction: action,
      lifecycleCodeAdminId: req.admin.id,
      lifecycleCodeExpiry: new Date(Date.now() + 15 * 60 * 1000),
      lifecycleCodeAttempts: 0,
    },
  });

  try {
    await sendProjectLifecycleCodeEmail(req.admin.email, req.admin.name, project.name, action, code);
  } catch (error) {
    await prisma.project.update({
      where: { id: project.id },
      data: {
        lifecycleCodeHash: null,
        lifecycleCodeAction: null,
        lifecycleCodeAdminId: null,
        lifecycleCodeExpiry: null,
        lifecycleCodeAttempts: 0,
      },
    });
    logger.error('project_lifecycle_mail_failed', { projectId: project.id, adminId: req.admin.id, action, error });
    throw new AppError(502, 'EMAIL_DELIVERY_FAILED', `No se pudo enviar el código de verificación: ${error.message}`);
  }

  return res.json({
    message: `Enviamos un código de 6 dígitos a ${req.admin.email}`,
    sentTo: req.admin.email,
    action,
    expiresInMinutes: 15,
  });
};

// Confirma con el código OTP (máx. 3 intentos) la baja lógica (oculta + desactiva claves) o reactivación del proyecto
export const confirmProjectLifecycle = async (req, res) => {
  const project = await requireProject(req.params.id);
  const { action, code } = validate(schemas.confirmProjectLifecycleSchema, req.body);
  const cleanCode = code.replace(/\s+/g, '');

  assertCanManageLifecycle(req.admin, project);

  const hasValidPending =
    project.lifecycleCodeHash &&
    project.lifecycleCodeAction === action &&
    project.lifecycleCodeAdminId === req.admin.id &&
    project.lifecycleCodeExpiry &&
    project.lifecycleCodeExpiry > new Date();

  if (!hasValidPending) {
    throw badRequest('No hay una solicitud vigente o el código expiró. Solicita uno nuevo.', 'INVALID_LIFECYCLE_CODE');
  }

  if (!/^\d{6}$/.test(cleanCode) || !safeEqual(sha256(cleanCode), project.lifecycleCodeHash)) {
    const nextAttempts = (project.lifecycleCodeAttempts || 0) + 1;
    if (nextAttempts >= 3) {
      await prisma.project.update({
        where: { id: project.id },
        data: {
          lifecycleCodeHash: null,
          lifecycleCodeAction: null,
          lifecycleCodeAdminId: null,
          lifecycleCodeExpiry: null,
          lifecycleCodeAttempts: 0,
        },
      });
      throw badRequest('Demasiados intentos fallidos. Solicita un nuevo código.', 'LIFECYCLE_CODE_EXHAUSTED');
    }
    await prisma.project.update({ where: { id: project.id }, data: { lifecycleCodeAttempts: nextAttempts } });
    throw badRequest(`Código incorrecto (intento ${nextAttempts} de 3)`, 'INVALID_LIFECYCLE_CODE');
  }

  const isArchive = action === 'archive';
  const updated = await prisma.project.update({
    where: { id: project.id },
    data: {
      isActive: !isArchive,
      archivedAt: isArchive ? new Date() : null,
      archivedByAdminId: isArchive ? req.admin.id : null,
      lifecycleCodeHash: null,
      lifecycleCodeAction: null,
      lifecycleCodeAdminId: null,
      lifecycleCodeExpiry: null,
      lifecycleCodeAttempts: 0,
    },
  });

  if (isArchive) {
    await revokeProjectSessions(project.id, 'PROJECT_ARCHIVED');
  }
  await logEvent({
    projectId: project.id,
    event: isArchive ? 'PROJECT_ARCHIVED' : 'PROJECT_RESTORED',
    identifier: req.admin.email,
    ip: req.ip,
  });

  return res.json({
    message: isArchive
      ? `El proyecto "${project.name}" fue dado de baja y sus claves quedaron desactivadas`
      : `El proyecto "${project.name}" fue dado de alta y sus claves vuelven a estar activas`,
    project: serializeProject(updated),
  });
};

// Genera nuevo clientSecret (de pruebas o de producción) y nuevas claves RS256; revoca sesiones
export const rotateSecret = async (req, res) => {
  const project = await requireProject(req.params.id);
  const { env = 'test' } = validate(schemas.rotateSecretSchema, req.body || {});

  if (env === 'production') {
    if (!project.liveEnabled || !project.liveClientId) {
      throw badRequest('Primero activa producción terminando el registro del proyecto', 'PRODUCTION_NOT_ENABLED');
    }
    const clientSecret = `cs_live_${randomToken(32)}`;
    const keys = await generateProjectKeys();
    await prisma.project.update({
      where: { id: project.id },
      data: { liveClientSecretHash: sha256(clientSecret), ...keys, signingSecret: null },
    });
    await revokeProjectSessions(project.id, 'CREDENTIALS_ROTATED');
    return res.json({ env: 'production', clientId: project.liveClientId, clientSecret });
  }

  const clientSecret = `cs_${randomToken(32)}`;
  const keys = await generateProjectKeys();
  await prisma.project.update({
    where: { id: project.id },
    data: { clientSecretHash: sha256(clientSecret), ...keys, signingSecret: null },
  });
  await revokeProjectSessions(project.id, 'CREDENTIALS_ROTATED');
  return res.json({ env: 'test', clientId: project.clientId, clientSecret });
};

// ---------- Orígenes ----------

export const addOrigin = async (req, res) => {
  const project = await requireProject(req.params.id);
  const body = validate(schemas.createOriginSchema, req.body);

  const url = normalizeOrigin(body.url);
  if (!url) throw badRequest('URL de origen inválida (ej. https://midominio.com o http://localhost:3000)', 'INVALID_ORIGIN');

  const origin = await prisma.projectOrigin.create({
    data: { projectId: project.id, url, environment: body.environment ?? 'production' },
  });
  return res.status(201).json({ origin });
};

export const updateOrigin = async (req, res) => {
  const origin = await prisma.projectOrigin.findFirst({ where: { id: req.params.originId, projectId: req.params.id } });
  if (!origin) throw notFound('Origen no encontrado', 'ORIGIN_NOT_FOUND');

  const data = validate(schemas.updateOriginSchema, req.body);
  const updated = await prisma.projectOrigin.update({ where: { id: origin.id }, data });
  return res.json({ origin: updated });
};

export const deleteOrigin = async (req, res) => {
  const origin = await prisma.projectOrigin.findFirst({ where: { id: req.params.originId, projectId: req.params.id } });
  if (!origin) throw notFound('Origen no encontrado', 'ORIGIN_NOT_FOUND');
  await prisma.projectOrigin.delete({ where: { id: origin.id } });
  return res.json({ message: 'Origen eliminado' });
};

// ---------- Roles ----------

export const addRole = async (req, res) => {
  const project = await requireProject(req.params.id);
  const { name } = validate(schemas.createRoleSchema, req.body);
  const role = await prisma.role.create({ data: { projectId: project.id, name } });
  return res.status(201).json({ role });
};

export const deleteRole = async (req, res) => {
  const role = await prisma.role.findFirst({ where: { id: req.params.roleId, projectId: req.params.id } });
  if (!role) throw notFound('Rol no encontrado', 'ROLE_NOT_FOUND');
  await prisma.role.delete({ where: { id: role.id } });
  return res.json({ message: 'Rol eliminado (los usuarios con ese rol quedan sin rol)' });
};

// ---------- Usuarios del proyecto ----------

const resolveRoleId = async (projectId, roleId) => {
  if (!roleId) return null;
  const role = await prisma.role.findFirst({ where: { id: roleId, projectId } });
  if (!role) throw badRequest('Rol inválido para este proyecto', 'INVALID_ROLE');
  return role.id;
};

export const listUsers = async (req, res) => {
  const project = await requireProject(req.params.id);
  const users = await prisma.user.findMany({
    where: { projectId: project.id },
    orderBy: { createdAt: 'desc' },
    include: { role: true },
  });
  return res.json({ users: users.map(serializeUser) });
};

export const createUser = async (req, res) => {
  const project = await requireProject(req.params.id);
  const body = validate(schemas.createUserSchema, req.body);

  const username = (body.username ?? body.email ?? '').toLowerCase();
  if (!username) throw badRequest('Indica un usuario o un correo', 'VALIDATION_ERROR');
  assertPassword(body.password, project);
  const roleId = await resolveRoleId(project.id, body.roleId);

  const user = await prisma.user.create({
    data: {
      projectId: project.id,
      username,
      email: body.email ?? null,
      recoveryEmail: body.recoveryEmail ?? null,
      passwordHash: await hashPassword(body.password),
      roleId,
      mustChangePassword: Boolean(body.mustChangePassword),
      recommendPasswordChange: Boolean(body.recommendPasswordChange),
    },
    include: { role: true },
  });
  return res.status(201).json({ user: serializeUser(user) });
};

export const updateUser = async (req, res) => {
  const project = await requireProject(req.params.id);
  const user = await prisma.user.findFirst({ where: { id: req.params.userId, projectId: project.id } });
  if (!user) throw notFound('Usuario no encontrado', 'USER_NOT_FOUND');

  const body = validate(schemas.updateUserSchema, req.body);
  const data = {};

  if (body.username !== undefined) data.username = body.username.toLowerCase();
  if (body.email !== undefined) data.email = body.email; // string | null
  if (body.recoveryEmail !== undefined) data.recoveryEmail = body.recoveryEmail; // string | null
  if (body.isActive !== undefined) data.isActive = body.isActive;
  if (body.mustChangePassword !== undefined) data.mustChangePassword = body.mustChangePassword;
  if (body.recommendPasswordChange !== undefined) data.recommendPasswordChange = body.recommendPasswordChange;
  if (body.roleId !== undefined) data.roleId = await resolveRoleId(project.id, body.roleId);

  const passwordChanged = body.password !== undefined;
  if (passwordChanged) {
    assertPassword(body.password, project);
    data.passwordHash = await hashPassword(body.password);
    data.resetTokenHash = null;
    data.resetTokenExpiry = null;
    data.tempPasswordExpiresAt = null;
    if (body.recommendPasswordChange === undefined) data.recommendPasswordChange = false;
    Object.assign(data, UNLOCK_DATA);
  }

  const updated = await prisma.user.update({ where: { id: user.id }, data, include: { role: true } });

  // Desactivar o cambiar la contraseña desde el panel cierra todas las sesiones del usuario
  if (passwordChanged) await revokeUserSessions(user.id, 'PASSWORD_CHANGED_BY_ADMIN');
  else if (body.isActive === false) await revokeUserSessions(user.id, 'USER_DISABLED');

  return res.json({ user: serializeUser(updated) });
};

export const deleteUser = async (req, res) => {
  const user = await prisma.user.findFirst({ where: { id: req.params.userId, projectId: req.params.id } });
  if (!user) throw notFound('Usuario no encontrado', 'USER_NOT_FOUND');
  await prisma.user.delete({ where: { id: user.id } });
  return res.json({ message: 'Usuario eliminado' });
};

// Quita el bloqueo temporal por intentos fallidos
export const unlockUser = async (req, res) => {
  const user = await prisma.user.findFirst({ where: { id: req.params.userId, projectId: req.params.id } });
  if (!user) throw notFound('Usuario no encontrado', 'USER_NOT_FOUND');
  await prisma.user.update({ where: { id: user.id }, data: UNLOCK_DATA });
  return res.json({ message: 'Usuario desbloqueado' });
};

// ---------- Sesiones ----------

export const listSessions = async (req, res) => {
  const project = await requireProject(req.params.id);
  const sessions = await listActiveSessions({ projectId: project.id });
  return res.json({ sessions });
};

export const revokeOneSession = async (req, res) => {
  const result = await revokeSession(req.params.sessionId, 'REVOKED_BY_ADMIN', req.params.id);
  if (result.count === 0) throw notFound('Sesión no encontrada o ya revocada', 'SESSION_NOT_FOUND');
  return res.json({ message: 'Sesión revocada' });
};

export const revokeAllUserSessions = async (req, res) => {
  const user = await prisma.user.findFirst({ where: { id: req.params.userId, projectId: req.params.id } });
  if (!user) throw notFound('Usuario no encontrado', 'USER_NOT_FOUND');
  const result = await revokeUserSessions(user.id, 'REVOKED_BY_ADMIN');
  return res.json({ message: 'Sesiones revocadas', revoked: result.count });
};

// ---------- Auditoría ----------

export const listAudit = async (req, res) => {
  const logs = await prisma.auditLog.findMany({
    where: { projectId: req.params.id },
    orderBy: { createdAt: 'desc' },
    take: 200,
  });
  return res.json({ logs });
};

// Información útil para conectar un proyecto (sin secretos)
export const connectionInfo = (req, res) =>
  res.json({ authApiUrl: config.publicApiUrl || `http://localhost:${config.port}` });
