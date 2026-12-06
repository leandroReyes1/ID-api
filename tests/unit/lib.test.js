import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { __testing } from '../../src/lib/logger.js';
import { validatePassword, hashPassword, comparePassword, generateTemporaryPassword } from '../../src/lib/password.js';
import { sha256, safeEqual, slugify, generateClientCredentials } from '../../src/lib/crypto.js';
import { hashRequest } from '../../src/lib/idempotency.js';

describe('logger: redacción de datos sensibles', () => {
  const { redact } = __testing;

  test('oculta contraseñas, tokens, secretos y cabeceras de autorización', () => {
    const out = redact({ user: 'ana', password: '123', refreshToken: 'abc', clientSecret: 's', authorization: 'Bearer x', ok: 1 });
    assert.equal(out.user, 'ana');
    assert.equal(out.ok, 1);
    for (const key of ['password', 'refreshToken', 'clientSecret', 'authorization']) assert.equal(out[key], '[REDACTED]');
  });

  test('redacta también dentro de objetos anidados y listas', () => {
    const out = redact({ a: { b: { passwordHash: 'x' } }, list: [{ token: 't' }] });
    assert.equal(out.a.b.passwordHash, '[REDACTED]');
    assert.equal(out.list[0].token, '[REDACTED]');
  });

  test('serializa errores sin romperse', () => {
    const out = redact({ error: new Error('boom') });
    assert.equal(out.error.message, 'boom');
  });
});

describe('política de contraseñas', () => {
  test('respeta el largo mínimo del proyecto', () => {
    assert.match(validatePassword('abc', { minPasswordLength: 6 }), /al menos 6/);
    assert.equal(validatePassword('abcdef', { minPasswordLength: 6 }), null);
    assert.match(validatePassword('abcdefg', { minPasswordLength: 10 }), /al menos 10/);
  });

  test('con requireStrongPassword exige letras y números', () => {
    const project = { minPasswordLength: 6, requireStrongPassword: true };
    assert.match(validatePassword('sololetras', project), /letras y números/);
    assert.match(validatePassword('12345678', project), /letras y números/);
    assert.equal(validatePassword('abc12345', project), null);
  });

  test('bcrypt: el hash valida la contraseña correcta y rechaza otras', async () => {
    const hash = await hashPassword('MiClave123');
    assert.ok(await comparePassword('MiClave123', hash));
    assert.ok(!(await comparePassword('otra', hash)));
  });

  test('generateTemporaryPassword genera claves fuertes, legibles y compatibles con cualquier política', () => {
    const strongProject = { minPasswordLength: 16, requireStrongPassword: true };
    const a = generateTemporaryPassword(strongProject);
    const b = generateTemporaryPassword(strongProject);
    assert.notEqual(a, b);
    assert.equal(validatePassword(a, strongProject), null);
    assert.ok(a.length <= 72);
    assert.ok(!/[0Oo1lI]/.test(a), 'no debe incluir caracteres ambiguos');
    assert.match(a, /^[A-Za-z0-9-]+$/);

    const longProject = { minPasswordLength: 60, requireStrongPassword: true };
    const longPw = generateTemporaryPassword(longProject);
    assert.equal(validatePassword(longPw, longProject), null);
    assert.ok(longPw.length >= 60 && longPw.length <= 72);
  });
});

describe('idempotency: hash canónico', () => {
  test('el hash no depende del orden de las claves JSON', () => {
    assert.equal(hashRequest({ a: 1, b: { c: 2, d: 3 } }), hashRequest({ b: { d: 3, c: 2 }, a: 1 }));
    assert.notEqual(hashRequest({ a: 1 }), hashRequest({ a: 2 }));
  });
});

describe('utilidades criptográficas', () => {
  test('sha256 es determinista y safeEqual compara en tiempo constante', () => {
    assert.equal(sha256('a'), sha256('a'));
    assert.notEqual(sha256('a'), sha256('b'));
    assert.ok(safeEqual('abc', 'abc'));
    assert.ok(!safeEqual('abc', 'abd'));
    assert.ok(!safeEqual('abc', 'abcd'));
  });

  test('slugify normaliza acentos y símbolos', () => {
    assert.equal(slugify('Clínica Dental Sonrisa!'), 'clinica-dental-sonrisa');
    assert.equal(slugify('###'), 'proyecto');
  });

  test('las credenciales de cliente son únicas y con formato esperado', () => {
    const a = generateClientCredentials('demo');
    const b = generateClientCredentials('demo');
    assert.match(a.clientId, /^demo_[0-9a-f]{8}$/);
    assert.match(a.clientSecret, /^cs_[0-9a-f]{64}$/);
    assert.notEqual(a.clientSecret, b.clientSecret);
  });
});
