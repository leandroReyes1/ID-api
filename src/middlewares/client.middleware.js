import prisma from '../lib/prisma.js';
import { sha256, safeEqual } from '../lib/crypto.js';
import { ensureProjectKeys } from '../lib/keys.js';
import { unauthorized, forbidden } from '../lib/errors.js';

// Autentica al PROYECTO que llama a la API (backend del proyecto → API central).
// Acepta claves de Pruebas (clientId) y de Producción (liveClientId).
// Requiere las cabeceras X-Client-Id y X-Client-Secret.
// Si la petición trae cabecera Origin, debe estar registrada y activa para el entorno correspondiente.
export const requireClient = async (req, res, next) => {
  const clientId = req.get('x-client-id');
  const clientSecret = req.get('x-client-secret');

  if (!clientId || !clientSecret) {
    throw unauthorized('Credenciales de proyecto requeridas (X-Client-Id y X-Client-Secret)', 'CLIENT_REQUIRED');
  }

  const project = await prisma.project.findFirst({
    where: { OR: [{ clientId }, { liveClientId: clientId }] },
    include: { origins: { where: { isActive: true } } },
  });

  if (!project) throw unauthorized('Credenciales de proyecto inválidas', 'INVALID_CLIENT');

  const isLive = Boolean(project.liveClientId && clientId === project.liveClientId);
  const expectedHash = isLive ? project.liveClientSecretHash : project.clientSecretHash;
  const validSecret = Boolean(expectedHash) && safeEqual(sha256(clientSecret), expectedHash);
  if (!validSecret) throw unauthorized('Credenciales de proyecto inválidas', 'INVALID_CLIENT');

  if (!project.isActive) throw forbidden('El proyecto está desactivado', 'PROJECT_DISABLED');
  if (isLive && !project.liveEnabled) {
    throw forbidden('Las claves de producción aún no están activadas para este proyecto', 'PRODUCTION_NOT_ENABLED');
  }

  const origin = req.get('origin');
  if (origin) {
    const allowedOrigins = isLive
      ? project.origins.filter((o) => o.environment === 'production')
      : project.liveEnabled
        ? project.origins.filter((o) => o.environment === 'development')
        : project.origins;

    if (!allowedOrigins.some((o) => o.url === origin)) {
      throw forbidden(`Origen no permitido para este proyecto: ${origin}`, 'ORIGIN_NOT_ALLOWED');
    }
  }

  // Proyectos creados antes de RS256 reciben sus claves aquí, la primera vez
  req.project = await ensureProjectKeys(project);
  req.clientEnv = isLive ? 'production' : 'development';
  next();
};
