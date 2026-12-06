import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import { encryptSecret, decryptSecret } from '../../src/lib/secretBox.js';

const KEY = crypto.randomBytes(32).toString('hex');
const OTHER_KEY = crypto.randomBytes(32).toString('hex');
const PEM = '-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----';

describe('secretBox (AES-256-GCM)', () => {
  test('cifra y descifra (ida y vuelta)', () => {
    const encrypted = encryptSecret(PEM, KEY);
    assert.equal(decryptSecret(encrypted, KEY), PEM);
  });

  test('el texto cifrado no contiene el secreto en claro', () => {
    const encrypted = encryptSecret(PEM, KEY);
    assert.ok(!encrypted.includes('PRIVATE KEY'));
    assert.ok(!encrypted.includes('abc123'));
    assert.ok(encrypted.startsWith('v1:'));
  });

  test('dos cifrados del mismo texto son distintos (IV aleatorio)', () => {
    assert.notEqual(encryptSecret(PEM, KEY), encryptSecret(PEM, KEY));
  });

  test('con otra clave no se puede descifrar', () => {
    assert.throws(() => decryptSecret(encryptSecret(PEM, KEY), OTHER_KEY));
  });

  test('detecta manipulación del texto cifrado (autenticado)', () => {
    const [v, iv, tag, data] = encryptSecret(PEM, KEY).split(':');
    const flipped = Buffer.from(data, 'base64');
    flipped[0] ^= 0xff;
    assert.throws(() => decryptSecret([v, iv, tag, flipped.toString('base64')].join(':'), KEY));
  });

  test('rechaza claves mal formadas y formatos desconocidos', () => {
    assert.throws(() => encryptSecret(PEM, 'corta'), /SECRETS_KEY/);
    assert.throws(() => encryptSecret(PEM, 'z'.repeat(64)), /SECRETS_KEY/);
    assert.throws(() => decryptSecret('v9:a:b:c', KEY), /Formato/);
    assert.throws(() => decryptSecret('basura', KEY), /Formato/);
  });
});
