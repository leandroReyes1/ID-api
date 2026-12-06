import rateLimit, { ipKeyGenerator } from 'express-rate-limit';

const WINDOW = 15 * 60 * 1000;
const limited = (error) => ({ error, code: 'RATE_LIMITED' });

// En pruebas se puede ajustar el tamaño de las ventanas con variables de entorno
const max = (envName, fallback) => Number(process.env[envName]) || fallback;

// Límite general de la API de proyectos, por clientId (o IP si no lo trae).
// Los backends de los proyectos comparten IP, por eso NO se limita solo por IP.
export const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: max('RATE_LIMIT_API_PER_MINUTE', 600),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.get('x-client-id') || ipKeyGenerator(req.ip),
  message: limited('Demasiadas peticiones, intenta de nuevo en un momento.'),
});

// Anti fuerza bruta del login: 10 intentos FALLIDOS por cuenta (proyecto + usuario + IP) cada 15 min.
// Va por encima del bloqueo de cuenta (5 intentos): protege también a identificadores que no existen.
export const loginLimiter = rateLimit({
  windowMs: WINDOW,
  limit: max('RATE_LIMIT_LOGIN_FAILURES', 10),
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    `${req.get('x-client-id') || 'anon'}|${String(req.body?.identifier ?? '').toLowerCase()}|${ipKeyGenerator(req.ip)}`,
  message: limited('Demasiados intentos de inicio de sesión. Intenta de nuevo en 15 minutos.'),
});

// Límite del login del panel de administración: por IP
export const adminLoginLimiter = rateLimit({
  windowMs: WINDOW,
  limit: max('RATE_LIMIT_ADMIN_LOGIN_FAILURES', 10),
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => ipKeyGenerator(req.ip),
  message: limited('Demasiados intentos. Intenta de nuevo en 15 minutos.'),
});

// Límite para recuperación de contraseña de proyectos
export const resetLimiter = rateLimit({
  windowMs: WINDOW,
  limit: max('RATE_LIMIT_RESET', 10),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => `${req.get('x-client-id') || 'anon'}|${ipKeyGenerator(req.ip)}`,
  message: limited('Demasiadas solicitudes de recuperación. Intenta más tarde.'),
});

// Límite para recuperación de contraseña del panel de administración: por IP
export const adminResetLimiter = rateLimit({
  windowMs: WINDOW,
  limit: max('RATE_LIMIT_RESET', 10),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => ipKeyGenerator(req.ip),
  message: limited('Demasiadas solicitudes de recuperación. Intenta más tarde.'),
});
