import prisma from './prisma.js';
import { logger } from './logger.js';

// Registra un evento de auditoría. Nunca debe romper la petición principal.
export const logEvent = async ({ projectId = null, userId = null, event, identifier = null, ip = null }) => {
  try {
    await prisma.auditLog.create({ data: { projectId, userId, event, identifier, ip } });
  } catch (error) {
    logger.error('audit_log_failed', { event, error });
  }
};
