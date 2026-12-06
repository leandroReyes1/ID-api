// Idempotencia para operaciones de escritura llamadas desde webhooks (ej. pagos).
// Si el mismo `Idempotency-Key` llega de nuevo con el mismo cuerpo, se devuelve la respuesta original
// sin volver a crear usuarios ni reenviar correos. Si llega con un cuerpo distinto → 422.

import prisma from './prisma.js';
import { sha256 } from './crypto.js';
import { AppError } from './errors.js';
import { logger } from './logger.js';

// Serialización canónica (claves ordenadas) para que el hash no dependa del orden de propiedades JSON
const canonical = (value) => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
};

export const hashRequest = (body) => sha256(canonical(body ?? {}));

export const checkIdempotency = async (projectId, key, requestHash) => {
  const existing = await prisma.idempotencyRecord.findUnique({
    where: { projectId_key: { projectId, key } },
  });
  if (!existing) return null;

  if (existing.requestHash !== requestHash) {
    throw new AppError(422, 'IDEMPOTENCY_CONFLICT', 'La cabecera Idempotency-Key ya fue usada con datos distintos');
  }
  return { status: existing.responseStatus, body: JSON.parse(existing.responseBody) };
};

export const saveIdempotency = async (projectId, key, requestHash, responseStatus, responseBody) => {
  try {
    await prisma.idempotencyRecord.create({
      data: {
        projectId,
        key,
        requestHash,
        responseStatus,
        responseBody: JSON.stringify(responseBody),
      },
    });
  } catch (error) {
    if (error.code !== 'P2002') throw error;
  }
};

export const cleanupIdempotencyRecords = async (days = 7) => {
  const limit = new Date(Date.now() - days * 24 * 3600 * 1000);
  const result = await prisma.idempotencyRecord.deleteMany({ where: { createdAt: { lt: limit } } });
  if (result.count) logger.info('idempotency_cleanup', { deleted: result.count });
  return result.count;
};
