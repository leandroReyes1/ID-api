import { config } from './config/env.js';
import { createApp } from './app.js';
import prisma from './lib/prisma.js';
import { logger } from './lib/logger.js';
import { cleanupSessions } from './lib/sessions.js';
import { cleanupIdempotencyRecords } from './lib/idempotency.js';

const app = createApp();

const server = app.listen(config.port, () => {
  logger.info('server_started', {
    port: config.port,
    env: config.nodeEnv,
    panel: `http://localhost:${config.port}/admin/`,
  });
  // Mensaje legible para desarrollo (los logs JSON van en la línea anterior)
  if (config.nodeEnv !== 'production') {
    console.log(`\nID: http://localhost:${config.port}  |  Panel: http://localhost:${config.port}/admin/  |  Health: /api/health\n`);
  }
});

// Limpieza periódica de sesiones y registros de idempotencia vencidos (cada hora)
const cleanupTimer = setInterval(() => {
  cleanupSessions().catch((error) => logger.error('sessions_cleanup_failed', { error }));
  cleanupIdempotencyRecords().catch((error) => logger.error('idempotency_cleanup_failed', { error }));
}, 60 * 60 * 1000);
cleanupTimer.unref();

// Apagado ordenado: termina las peticiones en curso y cierra la base de datos
const shutdown = (signal) => {
  logger.info('server_stopping', { signal });
  server.close(async () => {
    await prisma.$disconnect().catch(() => {});
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
};
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

process.on('unhandledRejection', (error) => logger.error('unhandled_rejection', { error }));
process.on('uncaughtException', (error) => {
  logger.error('uncaught_exception', { error });
  process.exit(1);
});
