import dotenv from 'dotenv';

dotenv.config();

const required = ['DATABASE_URL', 'ADMIN_JWT_SECRET', 'SECRETS_KEY'];
for (const key of required) {
  if (!process.env[key]) {
    throw new Error(
      `Falta la variable de entorno obligatoria: ${key}` +
        (key === 'SECRETS_KEY'
          ? ' (genérala con: npm run gen-secret -- 32  y pégala en .env como SECRETS_KEY=...)'
          : '')
    );
  }
}

if (!/^[0-9a-fA-F]{64}$/.test(process.env.SECRETS_KEY)) {
  throw new Error('SECRETS_KEY inválida: debe tener exactamente 64 caracteres hexadecimales (32 bytes). Usa: npm run gen-secret -- 32');
}

const int = (value, fallback) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

export const config = {
  port: int(process.env.PORT, 5001),
  nodeEnv: process.env.NODE_ENV || 'development',
  databaseUrl: process.env.DATABASE_URL,
  adminJwtSecret: process.env.ADMIN_JWT_SECRET,
  // Clave maestra para cifrar las claves privadas de los proyectos en la base de datos
  secretsKey: process.env.SECRETS_KEY,
  publicApiUrl: process.env.PUBLIC_API_URL || '',
  // Bloqueo temporal de cuenta tras intentos fallidos de contraseña (regla estándar: 3 intentos)
  lockout: {
    maxAttempts: int(process.env.LOCKOUT_MAX_ATTEMPTS, 3),
    minutes: int(process.env.LOCKOUT_MINUTES, 15),
  },
  smtp: {
    host: process.env.SMTP_HOST,
    port: int(process.env.SMTP_PORT, 587),
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
};
