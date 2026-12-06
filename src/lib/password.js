import crypto from 'crypto';
import bcrypt from 'bcryptjs';

export const hashPassword = (password) => bcrypt.hash(password, 10);
export const comparePassword = (password, hash) => bcrypt.compare(password, hash);

// Hash falso para igualar tiempos cuando el usuario no existe (evita timing attacks)
const DUMMY_HASH = bcrypt.hashSync('dummy-password', 10);
export const dummyCompare = (password) => bcrypt.compare(password, DUMMY_HASH);

// Valida la contraseña según la política configurada en el proyecto.
// Devuelve un mensaje de error, o null si es válida.
export const validatePassword = (password, project) => {
  const min = project?.minPasswordLength ?? 6;
  if (typeof password !== 'string' || password.length < min) {
    return `La contraseña debe tener al menos ${min} caracteres`;
  }
  if (project?.requireStrongPassword && !(/[A-Za-z]/.test(password) && /\d/.test(password))) {
    return 'La contraseña debe incluir letras y números';
  }
  return null;
};

// Genera una contraseña temporal criptográficamente segura, fácil de leer (sin 0/O/o/1/l/I)
// y que siempre cumple la política del proyecto (mayúsculas, minúsculas y números).
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghjkmnpqrstuvwxyz';
const DIGITS = '23456789';
const ALL = UPPER + LOWER + DIGITS;

const pick = (charset) => charset[crypto.randomInt(charset.length)];

export const generateTemporaryPassword = (project) => {
  const target = Math.min(72, Math.max(12, project?.minPasswordLength ?? 12));
  const useGroups = target <= 48;
  const rawLen = useGroups ? Math.ceil(target / 4) * 4 : target;

  const chars = [pick(UPPER), pick(LOWER), pick(DIGITS)];
  while (chars.length < rawLen) chars.push(pick(ALL));

  // Mezcla Fisher-Yates con entropía criptográfica
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  const raw = chars.join('');
  if (!useGroups) return raw;
  return raw.match(/.{1,4}/g).join('-');
};
