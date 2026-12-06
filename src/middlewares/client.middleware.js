import prisma from '../lib/prisma.js';
import { sha256, safeEqual } from '../lib/crypto.js';
import { ensureProjectKeys } from '../lib/keys.js';
import { unauthorized, forbidden } from '../lib/errors.js';

// Autentica al PROYECTO que llama a la API (backend del proyecto → API central).
// Requiere las cabeceras X-Client-Id y X-Client-Secret.
// Si la petición trae cabecera Origin, debe estar registrada y activa en el proyecto.
export const requireClient = async (req, res, next) => {
  const clientId = req.get('x-client-id');
  const clientSecret = req.get('x-client-secret');

  if (!clientId || !clientSecret) {
    throw unauthorized('Credenciales de proyecto requeridas (X-Client-Id y X-Client-Secret)', 'CLIENT_REQUIRED');
  }

  const project = await prisma.project.findUnique({
    where: { clientId },
    include: { origins: { where: { isActive: true } } },
  });

  const validSecret = project && safeEqual(sha256(clientSecret), project.clientSecretHash);
  if (!project || !validSecret) throw unauthorized('Credenciales de proyecto inválidas', 'INVALID_CLIENT');

  if (!project.isActive) throw forbidden('El proyecto está desactivado', 'PROJECT_DISABLED');

  const origin = req.get('origin');
  if (origin && !project.origins.some((o) => o.url === origin)) {
    throw forbidden(`Origen no permitido para este proyecto: ${origin}`, 'ORIGIN_NOT_ALLOWED');
  }

  // Proyectos creados antes de RS256 reciben sus claves aquí, la primera vez
  req.project = await ensureProjectKeys(project);
  next();
};
