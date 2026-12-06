import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer } from '../helpers.js';

describe('monitoreo y manejo de errores', () => {
  let ctx;
  before(async () => {
    ctx = await startTestServer();
  });
  after(() => ctx.cleanup());

  test('/api/health comprueba también la base de datos', async () => {
    const res = await ctx.request('/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.body.status, 'OK');
    assert.equal(res.body.db, 'up');
    assert.equal(typeof res.body.uptimeSeconds, 'number');
    assert.equal(res.body.service, 'id');
  });

  test('/api/health/live responde sin depender de la base de datos', async () => {
    const res = await ctx.request('/api/health/live');
    assert.equal(res.status, 200);
    assert.equal(res.body.status, 'OK');
  });

  test('cada respuesta lleva un X-Request-Id y se respeta el que envía el cliente', async () => {
    const res = await ctx.request('/api/health');
    assert.match(res.headers['x-request-id'], /^[0-9a-f-]{36}$/);
    const custom = await ctx.request('/api/health', { headers: { 'X-Request-Id': 'mi-id-123' } });
    assert.equal(custom.headers['x-request-id'], 'mi-id-123');
  });

  test('ruta inexistente → 404 con código', async () => {
    const res = await ctx.request('/api/no-existe');
    assert.equal(res.status, 404);
    assert.equal(res.body.code, 'ROUTE_NOT_FOUND');
  });

  test('JSON inválido → 400 INVALID_JSON (no 500)', async () => {
    const res = await ctx.request('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"email": roto',
    });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'INVALID_JSON');
  });

  test('un cuerpo demasiado grande → 413 PAYLOAD_TOO_LARGE', async () => {
    const res = await ctx.request('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'a@b.com', password: 'x'.repeat(200_000) }),
    });
    assert.equal(res.status, 413);
    assert.equal(res.body.code, 'PAYLOAD_TOO_LARGE');
  });

  test('JWKS de un proyecto inexistente → 404', async () => {
    const res = await ctx.request('/api/v1/jwks/no-existe');
    assert.equal(res.status, 404);
    assert.equal(res.body.code, 'PROJECT_NOT_FOUND');
  });

  test('cabeceras de seguridad (helmet) y sin x-powered-by', async () => {
    const res = await ctx.request('/api/health');
    assert.ok(res.headers['content-security-policy']);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-powered-by'], undefined);
  });

  test('el panel estático se sirve en /admin/', async () => {
    const res = await ctx.request('/admin/');
    assert.equal(res.status, 200);
    assert.match(res.text, /ID · Access/);
  });
});
