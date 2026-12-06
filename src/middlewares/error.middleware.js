import { logger } from '../lib/logger.js';
import { AppError } from '../lib/errors.js';

// 404 para rutas inexistentes
export const notFoundHandler = (req, res) => {
  res.status(404).json({ error: 'Ruta no encontrada', code: 'ROUTE_NOT_FOUND' });
};

// Convierte cualquier error en { error, code, details? }.
// `error` es siempre un texto legible (compatible con los clientes existentes).
export const errorHandler = (err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err instanceof AppError) {
    const body = { error: err.message, code: err.code };
    if (err.details) body.details = err.details;
    return res.status(err.status).json(body);
  }
  if (err.code === 'P2002') {
    return res.status(409).json({ error: 'Ya existe un registro con esos datos (usuario, correo o nombre duplicado)', code: 'DUPLICATE' });
  }
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'JSON inválido', code: 'INVALID_JSON' });
  }
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'La petición es demasiado grande', code: 'PAYLOAD_TOO_LARGE' });
  }

  logger.error('unhandled_error', { requestId: req.id, path: req.path, error: err });
  return res.status(500).json({ error: 'Error interno del servidor', code: 'INTERNAL_ERROR', requestId: req.id });
};
