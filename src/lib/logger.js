// Logger JSON estructurado (una línea por evento) → stdout/stderr.
// Pensado para PM2, Docker o cualquier recolector (Loki, Datadog, CloudWatch...).
//
//   logger.info('login_ok', { projectId, userId });
//   {"time":"2026-11-24T21:00:00.000Z","level":"info","msg":"login_ok","projectId":"...","userId":"..."}
//
// Nunca registres contraseñas, tokens ni secretos. Los campos sensibles se redactan por si acaso.

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 };
const SENSITIVE = /(pass(word)?|secret|token|authorization|cookie|hash|key)/i;

const threshold = () => LEVELS[process.env.LOG_LEVEL] ?? (process.env.NODE_ENV === 'test' ? LEVELS.silent : LEVELS.info);

const redact = (value, depth = 0) => {
  if (value instanceof Error) {
    return { name: value.name, message: value.message, code: value.code, stack: process.env.NODE_ENV === 'production' ? undefined : value.stack };
  }
  if (Array.isArray(value)) return depth > 3 ? '[...]' : value.map((v) => redact(v, depth + 1));
  if (value && typeof value === 'object') {
    if (depth > 3) return '[...]';
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, SENSITIVE.test(k) ? '[REDACTED]' : redact(v, depth + 1)])
    );
  }
  return value;
};

const write = (level, msg, fields = {}) => {
  if (LEVELS[level] < threshold()) return;
  const line = JSON.stringify({ time: new Date().toISOString(), level, msg, ...redact(fields) });
  (level === 'error' || level === 'warn' ? process.stderr : process.stdout).write(`${line}\n`);
};

export const logger = {
  debug: (msg, fields) => write('debug', msg, fields),
  info: (msg, fields) => write('info', msg, fields),
  warn: (msg, fields) => write('warn', msg, fields),
  error: (msg, fields) => write('error', msg, fields),
};

export const __testing = { redact };
