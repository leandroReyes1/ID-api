import crypto from 'crypto';
import { logger } from '../lib/logger.js';

// Registra una línea JSON por petición: método, ruta (sin query), estado y duración.
// Nunca se registran cuerpos, cabeceras ni query strings (pueden contener secretos o tokens).
export const requestLogger = (req, res, next) => {
  const start = process.hrtime.bigint();
  req.id = req.get('x-request-id') || crypto.randomUUID();
  res.setHeader('X-Request-Id', req.id);

  res.on('finish', () => {
    const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
    const level = res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
    // El health check se llama cada pocos segundos: solo a nivel debug
    const effectiveLevel = req.path.startsWith('/api/health') && res.statusCode < 400 ? 'debug' : level;
    logger[effectiveLevel]('request', {
      requestId: req.id,
      method: req.method,
      path: req.baseUrl + req.path,
      status: res.statusCode,
      durationMs: Math.round(durationMs * 10) / 10,
      ip: req.ip,
      clientId: req.get('x-client-id') || undefined,
    });
  });
  next();
};
