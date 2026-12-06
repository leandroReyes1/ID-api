import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import { startTestServer, loginAsAdmin, createProject, createUser, login, authPost, verifyToken, uid } from '../helpers.js';

const sha256 = (v) => crypto.createHash('sha256').update(v).digest('hex');

describe('recuperación de contraseña (reset)', () => {
  let ctx, admin, A, B;

  before(async () => {
    ctx = await startTestServer();
    admin = await loginAsAdmin(ctx);
    A = await createProject(ctx, admin);
    B = await createProject(ctx, admin);
  });
  after(() => ctx.cleanup());

  // Los tokens de reset solo viajan por correo; en las pruebas los dejamos en la BD con un valor conocido
  const armResetToken = async (user, { minutes = 15 } = {}) => {
    const token = crypto.randomBytes(16).toString('hex');
    await ctx.prisma.user.update({
      where: { id: user.id },
      data: { resetTokenHash: sha256(token), resetTokenExpiry: new Date(Date.now() + minutes * 60 * 1000) },
    });
    return token;
  };

  const newUser = async (project = A) => {
    const email = `u-${uid()}@test.local`;
    const user = await createUser(ctx, admin, project, { username: `u-${uid()}`, email, password: 'ClaveVieja123' });
    return { ...user, email };
  };

  test('forgot-password responde IGUAL exista o no el correo (sin enumeración)', async () => {
    const u = await newUser();
    const existing = await authPost(ctx, A, '/forgot-password', { body: { email: u.email } });
    const missing = await authPost(ctx, A, '/forgot-password', { body: { email: `nadie-${uid()}@test.local` } });
    assert.equal(existing.status, 200);
    assert.equal(missing.status, 200);
    assert.deepEqual(existing.body, missing.body);
  });

  test('forgot-password valida el formato del correo', async () => {
    const res = await authPost(ctx, A, '/forgot-password', { body: { email: 'no-es-correo' } });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'VALIDATION_ERROR');
  });

  test('forgot-password guarda solo el HASH del token, con vencimiento a ~15 minutos', async () => {
    const u = await newUser();
    await authPost(ctx, A, '/forgot-password', { body: { email: u.email } });
    const row = await ctx.prisma.user.findUnique({ where: { id: u.id } });
    assert.match(row.resetTokenHash, /^[0-9a-f]{64}$/);
    const minutes = (row.resetTokenExpiry.getTime() - Date.now()) / 60000;
    assert.ok(minutes > 13 && minutes <= 15, `vencimiento inesperado: ${minutes} min`);
  });

  test('reset con token válido cambia la contraseña; la vieja deja de funcionar', async () => {
    const u = await newUser();
    const token = await armResetToken(u);

    const res = await authPost(ctx, A, '/reset-password', { body: { token, newPassword: 'ClaveNueva456' } });
    assert.equal(res.status, 200);

    assert.equal((await login(ctx, A, u.username, 'ClaveNueva456')).status, 200);
    assert.equal((await login(ctx, A, u.username, 'ClaveVieja123')).status, 401);
  });

  test('el token de reset es de UN SOLO USO', async () => {
    const u = await newUser();
    const token = await armResetToken(u);
    assert.equal((await authPost(ctx, A, '/reset-password', { body: { token, newPassword: 'ClaveNueva456' } })).status, 200);

    const again = await authPost(ctx, A, '/reset-password', { body: { token, newPassword: 'OtraClave789' } });
    assert.equal(again.status, 400);
    assert.equal(again.body.code, 'RESET_TOKEN_INVALID');
  });

  test('un token de reset vencido se rechaza', async () => {
    const u = await newUser();
    const token = await armResetToken(u, { minutes: -1 });
    const res = await authPost(ctx, A, '/reset-password', { body: { token, newPassword: 'ClaveNueva456' } });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'RESET_TOKEN_INVALID');
  });

  test('AISLAMIENTO: un token de reset del proyecto A no funciona en el proyecto B', async () => {
    const u = await newUser(A);
    const token = await armResetToken(u);
    const res = await authPost(ctx, B, '/reset-password', { body: { token, newPassword: 'ClaveNueva456' } });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'RESET_TOKEN_INVALID');
    // y la contraseña original sigue intacta
    assert.equal((await login(ctx, A, u.username, 'ClaveVieja123')).status, 200);
  });

  test('el reset respeta la política de contraseñas del proyecto', async () => {
    const u = await newUser();
    const token = await armResetToken(u);
    const res = await authPost(ctx, A, '/reset-password', { body: { token, newPassword: '123' } });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'PASSWORD_POLICY');
    // el token sigue siendo válido después de un intento rechazado por política
    assert.equal((await authPost(ctx, A, '/reset-password', { body: { token, newPassword: 'ClaveNueva456' } })).status, 200);
  });

  test('un token inventado se rechaza', async () => {
    const res = await authPost(ctx, A, '/reset-password', { body: { token: crypto.randomBytes(16).toString('hex'), newPassword: 'ClaveNueva456' } });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'RESET_TOKEN_INVALID');
  });

  test('restablecer la contraseña CIERRA todas las sesiones abiertas', async () => {
    const u = await newUser();
    const { body } = await login(ctx, A, u.username, 'ClaveVieja123');
    assert.equal((await verifyToken(ctx, A, body.token)).status, 200);

    const token = await armResetToken(u);
    await authPost(ctx, A, '/reset-password', { body: { token, newPassword: 'ClaveNueva456' } });

    assert.equal((await verifyToken(ctx, A, body.token)).status, 401);
    assert.equal((await authPost(ctx, A, '/refresh', { body: { refreshToken: body.refreshToken } })).status, 401);
  });

  test('restablecer la contraseña también desbloquea la cuenta y quita mustChangePassword', async () => {
    const u = await newUser();
    await ctx.prisma.user.update({ where: { id: u.id }, data: { lockedUntil: new Date(Date.now() + 600000), failedLoginCount: 3, mustChangePassword: true } });
    const token = await armResetToken(u);
    await authPost(ctx, A, '/reset-password', { body: { token, newPassword: 'ClaveNueva456' } });

    const row = await ctx.prisma.user.findUnique({ where: { id: u.id } });
    assert.equal(row.lockedUntil, null);
    assert.equal(row.failedLoginCount, 0);
    assert.equal(row.mustChangePassword, false);
  });
});
