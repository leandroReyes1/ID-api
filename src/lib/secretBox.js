// Cifrado de secretos en reposo con AES-256-GCM.
// Formato guardado: "v1:<iv base64>:<tag base64>:<ciphertext base64>"
//
// La clave maestra viene de SECRETS_KEY (64 caracteres hexadecimales = 32 bytes) y NUNCA
// se guarda en la base de datos. Si se pierde, las claves privadas cifradas no se pueden
// recuperar (en ese caso hay que rotar las credenciales de los proyectos).

import crypto from 'crypto';

const VERSION = 'v1';

const loadKey = (hex) => {
  if (!/^[0-9a-fA-F]{64}$/.test(hex || '')) {
    throw new Error('SECRETS_KEY inválida: debe tener 64 caracteres hexadecimales (32 bytes)');
  }
  return Buffer.from(hex, 'hex');
};

export const encryptSecret = (plaintext, hexKey) => {
  const key = loadKey(hexKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [VERSION, iv.toString('base64'), tag.toString('base64'), encrypted.toString('base64')].join(':');
};

export const decryptSecret = (payload, hexKey) => {
  const key = loadKey(hexKey);
  const [version, iv, tag, data] = String(payload).split(':');
  if (version !== VERSION || !iv || !tag || !data) throw new Error('Formato de secreto cifrado no reconocido');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
};
