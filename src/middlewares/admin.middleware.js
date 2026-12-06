import jwt from 'jsonwebtoken';
import { config } from '../config/env.js';
import prisma from '../lib/prisma.js';
import { forbidden, unauthorized } from '../lib/errors.js';

export const ADMIN_COOKIE = 'admin_token';

export const adminCookieOptions = {
  httpOnly: true,
  secure: config.nodeEnv === 'production',
  sameSite: 'strict',
  maxAge: 8 * 60 * 60 * 1000,
};

export const signAdminToken = (admin) =>
  jwt.sign({ email: admin.email, role: admin.role }, config.adminJwtSecret, {
    subject: admin.id,
    audience: 'admin',
    algorithm: 'HS256',
    expiresIn: '8h',
  });

// Protege las rutas del panel de administración y consulta el estado/rol real en BD
// (así desactivar o cambiar el rol de un colaborador tiene efecto inmediato).
export const requireAdmin = async (req, res, next) => {
  const token = req.cookies[ADMIN_COOKIE];
  if (!token) throw unauthorized('No autorizado', 'ADMIN_REQUIRED');

  let decoded;
  try {
    decoded = jwt.verify(token, config.adminJwtSecret, { audience: 'admin', algorithms: ['HS256'] });
  } catch {
    throw unauthorized('Sesión de administrador inválida o expirada', 'ADMIN_SESSION_INVALID');
  }

  const admin = await prisma.adminUser.findUnique({
    where: { id: decoded.sub },
    select: { id: true, name: true, email: true, role: true, isActive: true, pendingEmail: true, emailCodeExpiry: true, createdAt: true },
  });
  if (!admin || !admin.isActive) {
    throw unauthorized('Sesión de administrador inválida o desactivada', 'ADMIN_SESSION_INVALID');
  }

  const activePending = admin.pendingEmail && admin.emailCodeExpiry && admin.emailCodeExpiry > new Date() ? admin.pendingEmail : null;
  req.admin = { id: admin.id, name: admin.name, email: admin.email, role: admin.role, pendingEmail: activePending, createdAt: admin.createdAt };
  next();
};

// Restringe acciones según el rol del colaborador en el panel: owner | editor | viewer
export const requireAdminRole =
  (...roles) =>
  (req, res, next) => {
    if (!req.admin || !roles.includes(req.admin.role)) {
      throw forbidden('No tienes permisos suficientes para esta acción', 'ADMIN_FORBIDDEN');
    }
    next();
  };
