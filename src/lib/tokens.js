import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { getPrivateKeyPem } from './keys.js';
import { unauthorized } from './errors.js';

const ISSUER = 'id';

// Access token de vida corta firmado con la clave PRIVADA RS256 del proyecto.
// Lleva `sid` (id de sesión) para poder revocarlo, `aud` = clientId y `kid` = id de clave.
export const signAccessToken = (project, user, roleName, sessionId) =>
  jwt.sign(
    { pid: project.id, sid: sessionId, username: user.username, email: user.email, role: roleName ?? null },
    getPrivateKeyPem(project),
    {
      algorithm: 'RS256',
      keyid: project.keyId,
      jwtid: crypto.randomUUID(), // identificador único de cada token (trazabilidad; dos emisiones nunca son idénticas)
      subject: user.id,
      audience: project.clientId,
      issuer: ISSUER,
      expiresIn: `${project.accessTokenMinutes}m`,
    }
  );

const verifyOptions = (project, extra = {}) => ({
  algorithms: ['RS256'],
  audience: project.clientId,
  issuer: ISSUER,
  ...extra,
});

// Verifica firma, audience, issuer y expiración. Lanza AppError(401) si no es válido.
export const verifyAccessToken = (project, token) => {
  try {
    return jwt.verify(token, project.publicKeyPem, verifyOptions(project));
  } catch (error) {
    if (error.name === 'TokenExpiredError') throw unauthorized('Token expirado', 'TOKEN_EXPIRED');
    throw unauthorized('Token inválido', 'INVALID_TOKEN');
  }
};

// Igual que verify pero ignora la expiración (útil para cerrar sesión con un token vencido).
// Devuelve null si la firma o el audience no son válidos.
export const decodeAccessToken = (project, token) => {
  try {
    return jwt.verify(token, project.publicKeyPem, verifyOptions(project, { ignoreExpiration: true }));
  } catch {
    return null;
  }
};
