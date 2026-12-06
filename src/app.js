import express from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import path from 'path';
import { fileURLToPath } from 'url';
import { config } from './config/env.js';
import prisma from './lib/prisma.js';
import { getPublicJwk, ensureProjectKeys } from './lib/keys.js';
import authRoutes from './routes/auth.routes.js';
import usersRoutes from './routes/users.routes.js';
import adminRoutes from './routes/admin.routes.js';
import { apiLimiter } from './middlewares/rateLimit.middleware.js';
import { requestLogger } from './middlewares/requestLogger.middleware.js';
import { errorHandler, notFoundHandler } from './middlewares/error.middleware.js';
import { notFound } from './lib/errors.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const startedAt = Date.now();
const version = process.env.npm_package_version || '1.0.0';

// Construye la aplicación Express SIN abrir ningún puerto (así se puede probar con pruebas automáticas).
export function createApp() {
  const app = express();

  // Detrás de Nginx: necesario para obtener la IP real del cliente
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use(requestLogger);
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          ...helmet.contentSecurityPolicy.getDefaultDirectives(),
          'style-src': ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
          'font-src': ["'self'", 'https://fonts.gstatic.com', 'data:'],
          // En local (http) no forzamos https para que el panel cargue
          'upgrade-insecure-requests': config.nodeEnv === 'production' ? [] : null,
        },
      },
    })
  );
  app.use(express.json({ limit: '100kb' }));
  app.use(cookieParser());

  // ---- Monitoreo ----
  // Liveness: el proceso responde (para reinicio automático)
  app.get('/api/health/live', (req, res) => res.json({ status: 'OK' }));

  // Readiness/health: también comprueba la base de datos. 503 si no responde (para monitores externos)
  app.get(['/api/health', '/api/health/ready'], async (req, res) => {
    const base = { service: 'id', version, uptimeSeconds: Math.round((Date.now() - startedAt) / 1000), time: new Date().toISOString() };
    try {
      await prisma.$queryRaw`SELECT 1`;
      return res.json({ status: 'OK', db: 'up', ...base });
    } catch {
      return res.status(503).json({ status: 'DEGRADED', db: 'down', ...base });
    }
  });

  // ---- JWKS público: permite a los proyectos validar los access tokens SIN llamar a la API ----
  app.get('/api/v1/jwks/:clientId', apiLimiter, async (req, res) => {
    const found = await prisma.project.findFirst({
      where: { OR: [{ clientId: req.params.clientId }, { liveClientId: req.params.clientId }] },
    });
    if (!found || !found.isActive) throw notFound('Proyecto no encontrado', 'PROJECT_NOT_FOUND');
    const project = await ensureProjectKeys(found);
    res.set('Cache-Control', 'public, max-age=300');
    res.json({ keys: [getPublicJwk(project)] });
  });

  // ---- API para los proyectos (servidor → servidor, con clientId + clientSecret) ----
  app.use('/api/v1/auth', apiLimiter, authRoutes);
  app.use('/api/v1/users', apiLimiter, usersRoutes);

  // ---- API del panel de administración (cookie de administrador) ----
  app.use('/api/admin', adminRoutes);

  // ---- Panel de administración (archivos estáticos) ----
  app.use('/admin', express.static(path.join(__dirname, '..', 'public', 'admin')));

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
