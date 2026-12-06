// Sesiones con refresh token rotativo.
//
//  - El refresh token tiene formato "<sessionId>.<secreto>" y SOLO se guarda su hash (SHA-256).
//  - En cada refresh se emite un refresh token nuevo y el anterior queda como `prevRefreshTokenHash`.
//  - Si alguien presenta un refresh token YA rotado (reuso), se asume robo: se revoca TODA la sesión.
//    Excepción: dentro de una ventana corta (REUSE_GRACE_MS) se trata como carrera benigna
//    (dos peticiones simultáneas del mismo cliente) y solo se rechaza esa petición.

import prisma from './prisma.js';
import { randomToken, sha256, safeEqual } from './crypto.js';
import { unauthorized } from './errors.js';
import { logger } from './logger.js';
import { logEvent } from './audit.js';

export const REUSE_GRACE_MS = 10_000;
const REFRESH_SECRET_BYTES = 48;

const truncate = (value, max) => (value ? String(value).slice(0, max) : null);
const invalidRefresh = () => unauthorized('Refresh token inválido o expirado', 'INVALID_REFRESH_TOKEN');

const parseRefreshToken = (token) => {
  const dot = typeof token === 'string' ? token.indexOf('.') : -1;
  if (dot < 1 || dot === token.length - 1) return null;
  return { sessionId: token.slice(0, dot), secret: token.slice(dot + 1) };
};

export const createSession = async ({ project, user, ip, userAgent }) => {
  const secret = randomToken(REFRESH_SECRET_BYTES);
  const session = await prisma.session.create({
    data: {
      projectId: project.id,
      userId: user.id,
      refreshTokenHash: sha256(secret),
      expiresAt: new Date(Date.now() + project.sessionHours * 3600 * 1000),
      ip: truncate(ip, 64),
      userAgent: truncate(userAgent, 190),
    },
  });
  return { session, refreshToken: `${session.id}.${secret}` };
};

// Valida y ROTA el refresh token. Devuelve { session, user, refreshToken } con el token nuevo.
export const rotateSession = async ({ project, refreshToken }) => {
  const parsed = parseRefreshToken(refreshToken);
  if (!parsed) throw invalidRefresh();

  const session = await prisma.session.findFirst({
    where: { id: parsed.sessionId, projectId: project.id },
    include: { user: { include: { role: true } } },
  });
  if (!session || session.revokedAt || session.expiresAt <= new Date()) throw invalidRefresh();

  const presented = sha256(parsed.secret);

  if (safeEqual(presented, session.refreshTokenHash)) {
    if (!session.user.isActive) {
      await revokeSession(session.id, 'USER_INACTIVE', project.id);
      throw invalidRefresh();
    }
    const newSecret = randomToken(REFRESH_SECRET_BYTES);
    // Compare-and-swap: solo rota si el hash actual sigue siendo el que leímos
    const updated = await prisma.session.updateMany({
      where: { id: session.id, refreshTokenHash: session.refreshTokenHash, revokedAt: null },
      data: {
        prevRefreshTokenHash: session.refreshTokenHash,
        refreshTokenHash: sha256(newSecret),
        lastUsedAt: new Date(),
      },
    });
    if (updated.count === 0) throw invalidRefresh(); // otra petición rotó primero
    return { session, user: session.user, refreshToken: `${session.id}.${newSecret}` };
  }

  if (session.prevRefreshTokenHash && safeEqual(presented, session.prevRefreshTokenHash)) {
    if (Date.now() - session.lastUsedAt.getTime() < REUSE_GRACE_MS) throw invalidRefresh();

    await revokeSession(session.id, 'REUSE_DETECTED', project.id);
    logger.warn('refresh_token_reuse_detected', { projectId: project.id, sessionId: session.id, userId: session.userId });
    await logEvent({ projectId: project.id, userId: session.userId, event: 'REFRESH_REUSE_DETECTED' });
    throw unauthorized('Sesión revocada por seguridad: se reutilizó un refresh token', 'REFRESH_REUSE_DETECTED');
  }

  throw invalidRefresh();
};

export const revokeSession = (sessionId, reason, projectId) =>
  prisma.session.updateMany({
    where: { id: sessionId, revokedAt: null, ...(projectId ? { projectId } : {}) },
    data: { revokedAt: new Date(), revokedReason: reason },
  });

// Revoca la sesión a la que pertenece un refresh token (si el secreto es válido)
export const revokeByRefreshToken = async (projectId, refreshToken, reason) => {
  const parsed = parseRefreshToken(refreshToken);
  if (!parsed) return 0;
  const session = await prisma.session.findFirst({ where: { id: parsed.sessionId, projectId } });
  if (!session) return 0;
  const presented = sha256(parsed.secret);
  const matches =
    safeEqual(presented, session.refreshTokenHash) ||
    (session.prevRefreshTokenHash && safeEqual(presented, session.prevRefreshTokenHash));
  if (!matches) return 0;
  return (await revokeSession(session.id, reason, projectId)).count;
};

export const revokeUserSessions = (userId, reason, exceptSessionId) =>
  prisma.session.updateMany({
    where: { userId, revokedAt: null, ...(exceptSessionId ? { id: { not: exceptSessionId } } : {}) },
    data: { revokedAt: new Date(), revokedReason: reason },
  });

export const revokeProjectSessions = (projectId, reason) =>
  prisma.session.updateMany({
    where: { projectId, revokedAt: null },
    data: { revokedAt: new Date(), revokedReason: reason },
  });

export const listActiveSessions = (where) =>
  prisma.session.findMany({
    where: { ...where, revokedAt: null, expiresAt: { gt: new Date() } },
    orderBy: { lastUsedAt: 'desc' },
    take: 200,
    select: {
      id: true,
      userId: true,
      ip: true,
      userAgent: true,
      createdAt: true,
      lastUsedAt: true,
      expiresAt: true,
      user: { select: { username: true, email: true } },
    },
  });

// Borra sesiones vencidas o revocadas hace más de `days` días
export const cleanupSessions = async (days = 7) => {
  const limit = new Date(Date.now() - days * 24 * 3600 * 1000);
  const result = await prisma.session.deleteMany({
    where: { OR: [{ expiresAt: { lt: limit } }, { revokedAt: { lt: limit } }] },
  });
  if (result.count) logger.info('sessions_cleanup', { deleted: result.count });
  return result.count;
};
