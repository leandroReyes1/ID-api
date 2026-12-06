import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import '../useDefaultLimits.js'; // debe ir antes que helpers.js
import { startTestServer, loginAsAdmin, createProject, createUser, login, authPost, uid } from '../helpers.js';

// Límites por defecto: login 10 fallos/15 min por cuenta+IP, reset 10/15 min, login del panel 10 fallos/15 min por IP
describe('límite de tasa (rate limit)', () => {
  let ctx, admin, A, B;

  before(async () => {
    ctx = await startTestServer();
    admin = await loginAsAdmin(ctx);
    A = await createProject(ctx, admin);
    B = await createProject(ctx, admin);
  });
  after(() => ctx.cleanup());

  test('login: tras 10 intentos fallidos con el mismo identificador → 429 RATE_LIMITED', async () => {
    const ghost = `fantasma-${uid()}`; // no existe → no hay bloqueo de cuenta; solo actúa el rate limit
    for (let i = 1; i <= 10; i += 1) {
      const res = await login(ctx, A, ghost, 'incorrecta');
      assert.equal(res.status, 401, `intento ${i}`);
    }
    const blocked = await login(ctx, A, ghost, 'incorrecta');
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.code, 'RATE_LIMITED');
    assert.equal(typeof blocked.body.error, 'string');
    assert.ok(Object.keys(blocked.headers).some((h) => h.startsWith('ratelimit')), 'debe enviar cabeceras RateLimit-*');
  });

  test('el límite del login es por identificador: otro usuario no se ve afectado', async () => {
    const ghost = `fantasma-${uid()}`;
    for (let i = 0; i < 11; i += 1) await login(ctx, A, ghost, 'incorrecta');
    assert.equal((await login(ctx, A, ghost, 'x')).status, 429);

    const other = await createUser(ctx, admin, A, { username: `u-${uid()}`, password: 'ClaveSegura123' });
    assert.equal((await login(ctx, A, other.username, other.password)).status, 200);
  });

  test('el límite del login es por proyecto: el mismo identificador en otro proyecto no está limitado', async () => {
    const name = `compartido-${uid()}`;
    for (let i = 0; i < 11; i += 1) await login(ctx, A, name, 'incorrecta');
    assert.equal((await login(ctx, A, name, 'x')).status, 429);
    assert.equal((await login(ctx, B, name, 'x')).status, 401); // otro proyecto: sigue siendo 401, no 429
  });

  test('los logins CORRECTOS no cuentan para el límite', async () => {
    const u = await createUser(ctx, admin, A, { username: `ok-${uid()}`, password: 'ClaveSegura123' });
    for (let i = 0; i < 12; i += 1) {
      const res = await login(ctx, A, u.username, u.password);
      assert.equal(res.status, 200, `login correcto #${i + 1}`);
    }
  });

  test('forgot-password: tras 10 solicitudes → 429 RATE_LIMITED', async () => {
    const P = await createProject(ctx, admin); // proyecto propio: contador limpio
    for (let i = 1; i <= 10; i += 1) {
      const res = await authPost(ctx, P, '/forgot-password', { body: { email: `x${i}-${uid()}@test.local` } });
      assert.equal(res.status, 200, `solicitud ${i}`);
    }
    const blocked = await authPost(ctx, P, '/forgot-password', { body: { email: `x-${uid()}@test.local` } });
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.code, 'RATE_LIMITED');
  });

  test('login del panel de administración: tras 10 fallos → 429 RATE_LIMITED', async () => {
    for (let i = 1; i <= 10; i += 1) {
      const res = await ctx.request('/api/admin/login', { method: 'POST', body: { email: 'nadie@test.local', password: 'incorrecta' } });
      assert.equal(res.status, 401, `intento ${i}`);
    }
    const blocked = await ctx.request('/api/admin/login', { method: 'POST', body: { email: 'nadie@test.local', password: 'incorrecta' } });
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.code, 'RATE_LIMITED');
  });
});
