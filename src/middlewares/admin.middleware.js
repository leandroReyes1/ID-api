import jwt from 'jsonwebtoken';
import { config } from '../config/env.js';
import { unauthorized } from '../lib/errors.js';

export const ADMIN_COOKIE = 'admin_token';

export const adminCookieOptions = {
  httpOnly: true,
  secure: config.nodeEnv === 'production',
  sameSite: 'strict',
  maxAge: 8 * 60 * 60 * 1000,
};

export const signAdminToken = (admin) =>
  jwt.sign({ email: admin.email }, config.adminJwtSecret, {
    subject: admin.id,
    audience: 'admin',
    algorithm: 'HS256',
    expiresIn: '8h',
  });

// Protege las rutas del panel de administración
export const requireAdmin = (req, res, next) => {
  const token = req.cookies[ADMIN_COOKIE];
  if (!token) throw unauthorized('No autorizado', 'ADMIN_REQUIRED');

  try {
    const decoded = jwt.verify(token, config.adminJwtSecret, { audience: 'admin', algorithms: ['HS256'] });
    req.admin = { id: decoded.sub, email: decoded.email };
    next();
  } catch {
    throw unauthorized('Sesión de administrador inválida o expirada', 'ADMIN_SESSION_INVALID');
  }
};
