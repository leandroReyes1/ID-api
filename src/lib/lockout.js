// Bloqueo temporal de cuenta tras intentos fallidos de contraseña.
// Por defecto: 5 intentos fallidos → bloqueo de 15 minutos (LOCKOUT_MAX_ATTEMPTS / LOCKOUT_MINUTES).
// Mientras está bloqueada, el login responde igual que con credenciales inválidas
// (no se revela si la cuenta existe ni si está bloqueada).

import prisma from './prisma.js';
import { config } from '../config/env.js';

export const isLocked = (user) => Boolean(user.lockedUntil && user.lockedUntil > new Date());

// Registra un intento fallido. Devuelve true si con este intento la cuenta quedó bloqueada.
export const registerFailure = async (user) => {
  const updated = await prisma.user.update({
    where: { id: user.id },
    data: { failedLoginCount: { increment: 1 } },
    select: { failedLoginCount: true },
  });

  if (updated.failedLoginCount >= config.lockout.maxAttempts) {
    await prisma.user.update({
      where: { id: user.id },
      data: { failedLoginCount: 0, lockedUntil: new Date(Date.now() + config.lockout.minutes * 60 * 1000) },
    });
    return true;
  }
  return false;
};

// Login correcto: limpia contadores
export const registerSuccess = async (user) => {
  if (user.failedLoginCount > 0 || user.lockedUntil) {
    await prisma.user.update({ where: { id: user.id }, data: { failedLoginCount: 0, lockedUntil: null } });
  }
};

// Datos para limpiar el bloqueo dentro de un update (cambio/restablecimiento de contraseña, desbloqueo admin)
export const UNLOCK_DATA = { failedLoginCount: 0, lockedUntil: null };
