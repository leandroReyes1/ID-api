// Aprovisionamiento y gestión de usuarios servidor → servidor (/api/v1/users).
// Pensado para que proyectos clientes (ej. tras validar un pago o crear una cuenta cortesía)
// creen usuarios, envíen sus credenciales temporales por correo y activen/suspendan accesos.

import prisma from '../lib/prisma.js';
import { hashPassword, validatePassword, generateTemporaryPassword } from '../lib/password.js';
import { sendWelcomeCredentialsEmail } from '../lib/email.js';
import { revokeUserSessions } from '../lib/sessions.js';
import { logEvent } from '../lib/audit.js';
import { logger } from '../lib/logger.js';
import { AppError, badRequest, forbidden, notFound } from '../lib/errors.js';
import { validate } from '../lib/validate.js';
import * as schemas from '../lib/schemas.js';
import { hashRequest, checkIdempotency, saveIdempotency } from '../lib/idempotency.js';

const TEMP_PASSWORD_TTL_HOURS = 24;

const serializeProvisionedUser = (user) => ({
  id: user.id,
  username: user.username,
  email: user.email,
  recoveryEmail: user.recoveryEmail ?? null,
  role: user.role?.name ?? null,
  isActive: user.isActive,
  mustChangePassword: Boolean(user.mustChangePassword),
  recommendPasswordChange: Boolean(user.recommendPasswordChange),
  tempPasswordExpiresAt: user.tempPasswordExpiresAt ?? null,
  createdAt: user.createdAt,
});

// Middleware: exige que el proyecto tenga habilitado el aprovisionamiento por API en el panel
export const requireApiProvisioning = (req, res, next) => {
  if (!req.project?.allowApiProvisioning) {
    throw forbidden(
      'El aprovisionamiento de usuarios por API está desactivado en este proyecto',
      'PROVISIONING_DISABLED'
    );
  }
  next();
};

// POST /api/v1/users/provision
// Crea un usuario en el proyecto (generando una contraseña temporal segura si no se envía),
// envía el correo de bienvenida con sus credenciales y devuelve el usuario creado.
// Soporta la cabecera `Idempotency-Key` para evitar duplicados ante reintentos de webhooks.
export const provisionUser = async (req, res) => {
  const project = req.project;
  const rawKey = req.get('idempotency-key');
  const idempotencyKey = rawKey ? rawKey.trim() : null;
  if (idempotencyKey && idempotencyKey.length > 190) {
    throw badRequest('La cabecera Idempotency-Key es demasiado larga (máximo 190 caracteres)', 'VALIDATION_ERROR');
  }

  const body = validate(schemas.provisionUserSchema, req.body);
  const requestHash = idempotencyKey ? hashRequest(body) : null;

  if (idempotencyKey) {
    const cached = await checkIdempotency(project.id, idempotencyKey, requestHash);
    if (cached) {
      res.setHeader('X-Idempotent-Replayed', 'true');
      return res.status(cached.status).json(cached.body);
    }
  }

  const shouldSendEmail = body.sendEmail !== false;
  if (shouldSendEmail && !body.email) {
    throw badRequest('El correo es obligatorio para enviar las credenciales de bienvenida', 'VALIDATION_ERROR');
  }

  const username = (body.username ?? body.email ?? '').toLowerCase();
  if (!username) {
    throw badRequest('Indica un correo o un nombre de usuario', 'VALIDATION_ERROR');
  }
  if (body.recoveryEmail && body.email && body.recoveryEmail === body.email) {
    throw badRequest('El correo de recuperación debe ser distinto al correo principal', 'SAME_EMAIL');
  }

  let roleId = null;
  if (body.role) {
    const role = await prisma.role.findFirst({ where: { projectId: project.id, name: body.role } });
    if (!role) throw badRequest(`El rol "${body.role}" no existe en este proyecto`, 'INVALID_ROLE');
    roleId = role.id;
  }

  const generated = !body.password;
  const plainPassword = generated ? generateTemporaryPassword(project) : body.password;
  if (!generated) {
    const policyError = validatePassword(plainPassword, project);
    if (policyError) throw badRequest(policyError, 'PASSWORD_POLICY');
  }

  const passwordChangeMode = body.passwordChangeMode ?? (generated ? 'recommended' : 'none');
  const mustChangePassword = passwordChangeMode === 'required';
  const recommendPasswordChange = passwordChangeMode === 'recommended';
  const tempPasswordExpiresAt = generated ? new Date(Date.now() + TEMP_PASSWORD_TTL_HOURS * 60 * 60 * 1000) : null;

  const user = await prisma.user.create({
    data: {
      projectId: project.id,
      username,
      email: body.email ?? null,
      recoveryEmail: body.recoveryEmail ?? null,
      passwordHash: await hashPassword(plainPassword),
      roleId,
      isActive: true,
      mustChangePassword,
      recommendPasswordChange,
      tempPasswordExpiresAt,
    },
    include: { role: true },
  });

  if (shouldSendEmail) {
    try {
      await sendWelcomeCredentialsEmail(project, {
        to: user.email,
        recipientName: body.name,
        username: user.username,
        temporaryPassword: plainPassword,
        loginUrl: body.loginUrl,
        passwordChangeMode,
        expiresInHours: generated ? TEMP_PASSWORD_TTL_HOURS : null,
      });
    } catch (error) {
      // Revertimos la creación del usuario para que un reintento del webhook pueda completarse limpio
      await prisma.user.delete({ where: { id: user.id } }).catch(() => {});
      logger.error('welcome_email_failed', { projectId: project.id, userId: user.id, error });
      throw new AppError(
        502,
        'EMAIL_DELIVERY_FAILED',
        'No se pudo enviar el correo con las credenciales. El usuario no fue creado; intenta de nuevo.'
      );
    }
  }

  await logEvent({ projectId: project.id, userId: user.id, event: 'USER_PROVISIONED', identifier: user.username, ip: req.ip });

  // NUNCA guardamos la contraseña temporal en la base de datos ni en IdempotencyRecord
  const cacheableBody = { user: serializeProvisionedUser(user), emailSent: shouldSendEmail };
  if (idempotencyKey) {
    await saveIdempotency(project.id, idempotencyKey, requestHash, 201, cacheableBody);
  }

  // Si el proyecto desactivó el envío de correo y pidió generar la clave, se entrega UNA sola vez aquí
  const responseBody = !shouldSendEmail && generated
    ? { ...cacheableBody, temporaryPassword: plainPassword }
    : cacheableBody;

  return res.status(201).json(responseBody);
};

// PATCH /api/v1/users/:userId/status   { isActive: boolean }
// Permite a un proyecto suspender (ej. suscripción vencida) o reactivar el acceso de un usuario.
// Al desactivar se revocan todas las sesiones activas de inmediato.
export const updateUserStatus = async (req, res) => {
  const project = req.project;
  const { isActive } = validate(schemas.updateUserStatusSchema, req.body);

  const user = await prisma.user.findFirst({ where: { id: req.params.userId, projectId: project.id } });
  if (!user) throw notFound('Usuario no encontrado', 'USER_NOT_FOUND');

  const updated = await prisma.user.update({
    where: { id: user.id },
    data: { isActive },
    include: { role: true },
  });

  if (!isActive) {
    await revokeUserSessions(user.id, 'USER_DISABLED_BY_API');
  }

  await logEvent({
    projectId: project.id,
    userId: user.id,
    event: isActive ? 'USER_ENABLED_BY_API' : 'USER_DISABLED_BY_API',
    identifier: user.username,
    ip: req.ip,
  });

  return res.json({ user: serializeProvisionedUser(updated) });
};
