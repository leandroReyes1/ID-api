// Claves RS256 por proyecto.
//  - La clave PÚBLICA se guarda en claro (y se publica en el endpoint JWKS).
//  - La clave PRIVADA se guarda CIFRADA con AES-256-GCM (SECRETS_KEY).
//  - Los proyectos que aún no tienen claves (creados antes de RS256) las reciben de forma
//    perezosa en su primera petición (ensureProjectKeys).

import crypto from 'crypto';
import { promisify } from 'util';
import prisma from './prisma.js';
import { config } from '../config/env.js';
import { encryptSecret, decryptSecret } from './secretBox.js';

const generateKeyPair = promisify(crypto.generateKeyPair);

export const generateProjectKeys = async () => {
  const { publicKey, privateKey } = await generateKeyPair('rsa', { modulusLength: 2048 });
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  return {
    keyId: crypto.randomBytes(8).toString('hex'),
    publicKeyPem,
    privateKeyEnc: encryptSecret(privatePem, config.secretsKey),
  };
};

export const hasKeys = (project) => Boolean(project.keyId && project.publicKeyPem && project.privateKeyEnc);

// Garantiza que el proyecto tenga claves RS256. Seguro ante peticiones concurrentes.
export const ensureProjectKeys = async (project) => {
  if (hasKeys(project)) return project;

  const keys = await generateProjectKeys();
  // Solo escribe si nadie más las generó mientras tanto (evita sobrescribir con otra clave)
  const result = await prisma.project.updateMany({
    where: { id: project.id, keyId: null },
    data: { ...keys, signingSecret: null },
  });

  if (result.count === 1) return { ...project, ...keys, signingSecret: null };

  const fresh = await prisma.project.findUnique({ where: { id: project.id } });
  return { ...project, ...fresh };
};

export const getPrivateKeyPem = (project) => decryptSecret(project.privateKeyEnc, config.secretsKey);

// JWK público (para el endpoint /api/v1/jwks/:clientId)
export const getPublicJwk = (project) => {
  const jwk = crypto.createPublicKey(project.publicKeyPem).export({ format: 'jwk' });
  return { ...jwk, kid: project.keyId, alg: 'RS256', use: 'sig' };
};
