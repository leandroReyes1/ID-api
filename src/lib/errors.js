// Errores de la aplicación con código estable. El middleware global los convierte en:
//   { error: "mensaje legible", code: "CODIGO_ESTABLE", details?: [...] }
// `error` sigue siendo un texto para no romper a los clientes existentes.

export class AppError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const badRequest = (message, code = 'BAD_REQUEST', details) => new AppError(400, code, message, details);
export const unauthorized = (message = 'No autorizado', code = 'UNAUTHORIZED') => new AppError(401, code, message);
export const forbidden = (message = 'Acción no permitida', code = 'FORBIDDEN') => new AppError(403, code, message);
export const notFound = (message = 'No encontrado', code = 'NOT_FOUND') => new AppError(404, code, message);
export const conflict = (message = 'Conflicto', code = 'CONFLICT') => new AppError(409, code, message);
export const tooMany = (message = 'Demasiadas peticiones', code = 'RATE_LIMITED') => new AppError(429, code, message);

export const ErrorCodes = {
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  INVALID_CREDENTIALS: 'INVALID_CREDENTIALS',
  INVALID_CLIENT: 'INVALID_CLIENT',
  CLIENT_REQUIRED: 'CLIENT_REQUIRED',
  PROJECT_DISABLED: 'PROJECT_DISABLED',
  ORIGIN_NOT_ALLOWED: 'ORIGIN_NOT_ALLOWED',
  INVALID_TOKEN: 'INVALID_TOKEN',
  INVALID_REFRESH_TOKEN: 'INVALID_REFRESH_TOKEN',
  REFRESH_REUSE_DETECTED: 'REFRESH_REUSE_DETECTED',
  PASSWORD_POLICY: 'PASSWORD_POLICY',
  PASSWORD_MISMATCH: 'PASSWORD_MISMATCH',
  RESET_TOKEN_INVALID: 'RESET_TOKEN_INVALID',
  MUST_CHANGE_PASSWORD: 'MUST_CHANGE_PASSWORD',
  PROVISIONING_DISABLED: 'PROVISIONING_DISABLED',
  IDEMPOTENCY_CONFLICT: 'IDEMPOTENCY_CONFLICT',
  EMAIL_DELIVERY_FAILED: 'EMAIL_DELIVERY_FAILED',
  ADMIN_FORBIDDEN: 'ADMIN_FORBIDDEN',
  CANNOT_MODIFY_SELF: 'CANNOT_MODIFY_SELF',
  DUPLICATE: 'DUPLICATE',
};
