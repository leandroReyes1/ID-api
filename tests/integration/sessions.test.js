import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, loginAsAdmin, createProject, createUser, login, authPost, verifyToken, uid } from '../helpers.js';

describe('sesiones, refresh tokens con rotación y revocación', () => {
  let ctx, admin, A, B;

  before(async () => {
    ctx = await startTestServer();
    admin = await loginAsAdmin(ctx);
    A = await createProject(ctx, admin);
    B = await createProject(ctx, admin);
  });
  after(() => ctx.cleanup());

  const newUser = (project = A) => createUser(ctx, admin, project, { username: `u-${uid()}`, password: 'ClaveSegura123' });
  const loginNew = async (project = A) => {
    const user = await newUser(project);
    const res = await login(ctx, project, user.username, user.password);
    assert.equal(res.status, 200);
    return { user, ...res.body };
  };
  const refresh = (project, refreshToken) => authPost(ctx, project, '/refresh', { body: { refreshToken } });
  // Simula que pasó más de la ventana de gracia desde el último uso (evita esperar 10 s reales)
  const ageSession = (refreshToken) =>
    ctx.prisma.session.update({ where: { id: refreshToken.split('.')[0] }, data: { lastUsedAt: new Date(Date.now() - 60_000) } });

  test('el login crea una sesión y guarda solo el HASH del refresh token', async () => {
    const s = await loginNew();
    const [sessionId, secret] = s.refreshToken.split('.');
    const row = await ctx.prisma.session.findUnique({ where: { id: sessionId } });
    assert.ok(row);
    assert.notEqual(row.refreshTokenHash, secret);
    assert.match(row.refreshTokenHash, /^[0-9a-f]{64}$/);
    assert.equal(row.revokedAt, null);
    assert.ok(row.expiresAt > new Date());
  });

  test('refresh ROTA: devuelve access y refresh tokens nuevos y distintos', async () => {
    const s = await loginNew();
    const res = await refresh(A, s.refreshToken);
    assert.equal(res.status, 200);
    assert.notEqual(res.body.refreshToken, s.refreshToken);
    assert.notEqual(res.body.token, s.token);
    assert.equal(res.body.user.username, s.user.username);
    assert.equal((await verifyToken(ctx, A, res.body.token)).status, 200);

    // y el nuevo refresh token también se puede usar
    assert.equal((await refresh(A, res.body.refreshToken)).status, 200);
  });

  test('REUSO de un refresh token ya rotado → se revoca TODA la sesión (robo de token)', async () => {
    const s = await loginNew();
    const rotated = await refresh(A, s.refreshToken);
    assert.equal(rotated.status, 200);
    await ageSession(rotated.body.refreshToken);

    const reuse = await refresh(A, s.refreshToken); // el atacante usa el token viejo
    assert.equal(reuse.status, 401);
    assert.equal(reuse.body.code, 'REFRESH_REUSE_DETECTED');

    // La sesión entera quedó revocada: tampoco sirven el token nuevo ni el access token
    assert.equal((await refresh(A, rotated.body.refreshToken)).status, 401);
    assert.equal((await verifyToken(ctx, A, rotated.body.token)).status, 401);

    const row = await ctx.prisma.session.findUnique({ where: { id: s.refreshToken.split('.')[0] } });
    assert.equal(row.revokedReason, 'REUSE_DETECTED');
    const event = await ctx.prisma.auditLog.findFirst({ where: { projectId: A.id, userId: s.user.id, event: 'REFRESH_REUSE_DETECTED' } });
    assert.ok(event, 'debe quedar registrado en la auditoría');
  });

  test('doble refresh simultáneo (dentro de la ventana de gracia) NO revoca la sesión', async () => {
    const s = await loginNew();
    const rotated = await refresh(A, s.refreshToken);
    const race = await refresh(A, s.refreshToken); // llega justo después, mismo cliente
    assert.equal(race.status, 401);
    assert.equal(race.body.code, 'INVALID_REFRESH_TOKEN');
    // la sesión sigue viva con el token nuevo
    assert.equal((await refresh(A, rotated.body.refreshToken)).status, 200);
  });

  test('refresh token inventado, mal formado o vacío se rechaza', async () => {
    const s = await loginNew();
    const sessionId = s.refreshToken.split('.')[0];
    for (const bad of [`${sessionId}.${'0'.repeat(96)}`, 'sin-punto-ni-nada', 'x'.repeat(40), `${sessionId}.`]) {
      const res = await refresh(A, bad);
      assert.equal(res.status, 401, `debía rechazar: ${bad}`);
      assert.equal(res.body.code, 'INVALID_REFRESH_TOKEN');
    }
    // demasiado corto o ausente → falla la validación de entrada
    assert.equal((await refresh(A, 'a.b')).status, 400);
    const empty = await authPost(ctx, A, '/refresh', { body: {} });
    assert.equal(empty.status, 400);
    assert.equal(empty.body.code, 'VALIDATION_ERROR');
  });

  test('un refresh token vencido se rechaza', async () => {
    const s = await loginNew();
    await ctx.prisma.session.update({ where: { id: s.refreshToken.split('.')[0] }, data: { expiresAt: new Date(Date.now() - 1000) } });
    const res = await refresh(A, s.refreshToken);
    assert.equal(res.status, 401);
    assert.equal(res.body.code, 'INVALID_REFRESH_TOKEN');
  });

  test('AISLAMIENTO: un refresh token del proyecto A no sirve en el proyecto B', async () => {
    const s = await loginNew(A);
    const res = await refresh(B, s.refreshToken);
    assert.equal(res.status, 401);
    // y en A sigue funcionando (no se revocó)
    assert.equal((await refresh(A, s.refreshToken)).status, 200);
  });

  test('logout con refresh token revoca la sesión (access y refresh dejan de valer)', async () => {
    const s = await loginNew();
    assert.equal((await authPost(ctx, A, '/logout', { body: { refreshToken: s.refreshToken } })).status, 200);
    assert.equal((await verifyToken(ctx, A, s.token)).status, 401);
    assert.equal((await refresh(A, s.refreshToken)).status, 401);
  });

  test('logout con access token (Bearer) también revoca la sesión', async () => {
    const s = await loginNew();
    assert.equal((await authPost(ctx, A, '/logout', { token: s.token })).status, 200);
    assert.equal((await verifyToken(ctx, A, s.token)).status, 401);
    assert.equal((await refresh(A, s.refreshToken)).status, 401);
  });

  test('logout es idempotente y no revela nada con tokens inválidos', async () => {
    assert.equal((await authPost(ctx, A, '/logout', { body: { refreshToken: 'basura.basura' } })).status, 200);
    assert.equal((await authPost(ctx, A, '/logout', {})).status, 200);
  });

  test('logout-all cierra TODAS las sesiones del usuario', async () => {
    const user = await newUser();
    const first = (await login(ctx, A, user.username, user.password)).body;
    const second = (await login(ctx, A, user.username, user.password)).body;

    const res = await authPost(ctx, A, '/logout-all', { token: first.token });
    assert.equal(res.status, 200);
    assert.equal(res.body.revoked, 2);
    for (const s of [first, second]) {
      assert.equal((await verifyToken(ctx, A, s.token)).status, 401);
      assert.equal((await refresh(A, s.refreshToken)).status, 401);
    }
  });

  test('cambiar la contraseña cierra las OTRAS sesiones pero conserva la actual', async () => {
    const user = await newUser();
    const phone = (await login(ctx, A, user.username, user.password)).body;
    const laptop = (await login(ctx, A, user.username, user.password)).body;

    const res = await authPost(ctx, A, '/change-password', { token: laptop.token, body: { currentPassword: user.password, newPassword: 'NuevaClave456' } });
    assert.equal(res.status, 200);

    assert.equal((await verifyToken(ctx, A, laptop.token)).status, 200);
    assert.equal((await verifyToken(ctx, A, phone.token)).status, 401);
    assert.equal((await refresh(A, phone.refreshToken)).status, 401);
  });

  test('el administrador puede listar y revocar sesiones activas', async () => {
    const s = await loginNew();
    const list = await ctx.request(`/api/admin/projects/${A.id}/sessions`, { cookie: admin.cookie });
    assert.equal(list.status, 200);
    const sessionId = s.refreshToken.split('.')[0];
    assert.ok(list.body.sessions.some((x) => x.id === sessionId));

    const revoke = await ctx.request(`/api/admin/projects/${A.id}/sessions/${sessionId}`, { method: 'DELETE', cookie: admin.cookie });
    assert.equal(revoke.status, 200);
    assert.equal((await verifyToken(ctx, A, s.token)).status, 401);

    const again = await ctx.request(`/api/admin/projects/${A.id}/sessions/${sessionId}`, { method: 'DELETE', cookie: admin.cookie });
    assert.equal(again.status, 404);
  });

  test('el administrador puede cerrar todas las sesiones de un usuario', async () => {
    const user = await newUser();
    const a = (await login(ctx, A, user.username, user.password)).body;
    const b = (await login(ctx, A, user.username, user.password)).body;
    const res = await ctx.request(`/api/admin/projects/${A.id}/users/${user.id}/sessions`, { method: 'DELETE', cookie: admin.cookie });
    assert.equal(res.status, 200);
    assert.equal(res.body.revoked, 2);
    assert.equal((await verifyToken(ctx, A, a.token)).status, 401);
    assert.equal((await verifyToken(ctx, A, b.token)).status, 401);
  });

  test('desactivar a un usuario desde el panel cierra sus sesiones', async () => {
    const s = await loginNew();
    await ctx.request(`/api/admin/projects/${A.id}/users/${s.user.id}`, { method: 'PATCH', cookie: admin.cookie, body: { isActive: false } });
    assert.equal((await verifyToken(ctx, A, s.token)).status, 401);
    assert.equal((await refresh(A, s.refreshToken)).status, 401);
  });

  test('un administrador de un proyecto no puede revocar sesiones de otro (ruta cruzada)', async () => {
    const s = await loginNew(A);
    const sessionId = s.refreshToken.split('.')[0];
    const res = await ctx.request(`/api/admin/projects/${B.id}/sessions/${sessionId}`, { method: 'DELETE', cookie: admin.cookie });
    assert.equal(res.status, 404);
    assert.equal((await verifyToken(ctx, A, s.token)).status, 200);
  });

  test('rotar credenciales del proyecto invalida todas sus sesiones, claves y el secreto anterior', async () => {
    const P = await createProject(ctx, admin);
    const user = await createUser(ctx, admin, P, { username: 'rot', password: 'ClaveSegura123' });
    const { body } = await login(ctx, P, user.username, user.password);
    const keyBefore = (await ctx.request(`/api/v1/jwks/${P.clientId}`)).body.keys[0].kid;

    const rotated = await ctx.request(`/api/admin/projects/${P.id}/rotate-secret`, { method: 'POST', cookie: admin.cookie });
    assert.equal(rotated.status, 200);
    assert.notEqual(rotated.body.clientSecret, P.clientSecret);

    // secreto viejo → rechazado; secreto nuevo → el token anterior ya no vale
    assert.equal((await verifyToken(ctx, P, body.token)).body.code, 'INVALID_CLIENT');
    const fresh = { ...P, headers: { 'X-Client-Id': P.clientId, 'X-Client-Secret': rotated.body.clientSecret } };
    assert.equal((await verifyToken(ctx, fresh, body.token)).status, 401);
    assert.equal((await refresh(fresh, body.refreshToken)).status, 401);
    // y las claves RS256 cambiaron
    assert.notEqual((await ctx.request(`/api/v1/jwks/${P.clientId}`)).body.keys[0].kid, keyBefore);
    // se puede volver a iniciar sesión con el secreto nuevo
    assert.equal((await login(ctx, fresh, user.username, user.password)).status, 200);
  });

  test('la limpieza borra sesiones vencidas o revocadas hace tiempo y conserva las vigentes', async () => {
    const { cleanupSessions } = await import('../../src/lib/sessions.js');
    const user = await newUser();
    const old = new Date(Date.now() - 30 * 24 * 3600 * 1000);
    const expired = await ctx.prisma.session.create({ data: { projectId: A.id, userId: user.id, refreshTokenHash: 'x'.repeat(64), expiresAt: old } });
    const revoked = await ctx.prisma.session.create({ data: { projectId: A.id, userId: user.id, refreshTokenHash: 'y'.repeat(64), expiresAt: new Date(Date.now() + 3600000), revokedAt: old } });
    const active = (await login(ctx, A, user.username, user.password)).body.refreshToken.split('.')[0];

    await cleanupSessions(7);
    assert.equal(await ctx.prisma.session.findUnique({ where: { id: expired.id } }), null);
    assert.equal(await ctx.prisma.session.findUnique({ where: { id: revoked.id } }), null);
    assert.ok(await ctx.prisma.session.findUnique({ where: { id: active } }));
  });
});
