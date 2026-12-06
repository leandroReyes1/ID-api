import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { startTestServer, loginAsAdmin, createProject, createUser, login, authPost, verifyToken, uid } from '../helpers.js';

describe('login, verificación y aislamiento entre proyectos', () => {
  let ctx, admin, A, B, doctora;
  const email = `doc-${uid()}@test.local`;

  before(async () => {
    ctx = await startTestServer();
    admin = await loginAsAdmin(ctx);
    A = await createProject(ctx, admin);
    B = await createProject(ctx, admin);
    doctora = await createUser(ctx, admin, A, { username: 'doctora', email, password: 'ClaveSegura123', roleName: 'ADMIN' });
  });
  after(() => ctx.cleanup());

  test('login por NOMBRE DE USUARIO devuelve access token, refresh token y rol', async () => {
    const res = await login(ctx, A, 'doctora', 'ClaveSegura123');
    assert.equal(res.status, 200);
    assert.equal(typeof res.body.token, 'string');
    assert.match(res.body.refreshToken, /^[0-9a-f-]{36}\.[0-9a-f]+$/);
    assert.equal(res.body.tokenType, 'Bearer');
    assert.equal(res.body.expiresIn, 15 * 60);
    assert.equal(res.body.user.username, 'doctora');
    assert.equal(res.body.user.role, 'ADMIN');
    assert.equal(res.body.user.mustChangePassword, false);
  });

  test('login por CORREO (sin importar mayúsculas)', async () => {
    const res = await login(ctx, A, email.toUpperCase(), 'ClaveSegura123');
    assert.equal(res.status, 200);
    assert.equal(res.body.user.email, email);
  });

  test('un usuario puede existir solo con nombre de usuario (sin correo)', async () => {
    const solo = await createUser(ctx, admin, A, { username: 'admin', password: 'admin1234' });
    const res = await login(ctx, A, 'admin', 'admin1234');
    assert.equal(res.status, 200);
    assert.equal(res.body.user.email, null);
    assert.equal(solo.username, 'admin');
  });

  test('contraseña incorrecta y usuario inexistente dan la MISMA respuesta (sin enumeración)', async () => {
    const wrongPassword = await login(ctx, A, 'doctora', 'incorrecta');
    const unknownUser = await login(ctx, A, `no-existe-${uid()}`, 'incorrecta');
    assert.equal(wrongPassword.status, 401);
    assert.equal(unknownUser.status, 401);
    assert.equal(wrongPassword.body.code, 'INVALID_CREDENTIALS');
    assert.deepEqual(wrongPassword.body, unknownUser.body);
  });

  test('validación: faltan campos → 400 VALIDATION_ERROR con detalle por campo', async () => {
    const res = await authPost(ctx, A, '/login', { body: { identifier: 'doctora' } });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'VALIDATION_ERROR');
    assert.ok(res.body.details.some((d) => d.field === 'password'));
    assert.equal(typeof res.body.error, 'string');
  });

  test('credenciales de proyecto: faltantes o incorrectas se rechazan con código', async () => {
    const none = await ctx.request('/api/v1/auth/login', { method: 'POST', body: { identifier: 'doctora', password: 'x' } });
    assert.equal(none.status, 401);
    assert.equal(none.body.code, 'CLIENT_REQUIRED');

    const wrong = await ctx.request('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'X-Client-Id': A.clientId, 'X-Client-Secret': 'cs_incorrecto' },
      body: { identifier: 'doctora', password: 'ClaveSegura123' },
    });
    assert.equal(wrong.status, 401);
    assert.equal(wrong.body.code, 'INVALID_CLIENT');
  });

  test('cabecera Origin: solo se aceptan orígenes registrados y activos del proyecto', async () => {
    const bad = await login(ctx, A, 'doctora', 'ClaveSegura123', { Origin: 'http://evil.example' });
    assert.equal(bad.status, 403);
    assert.equal(bad.body.code, 'ORIGIN_NOT_ALLOWED');

    const good = await login(ctx, A, 'doctora', 'ClaveSegura123', { Origin: 'http://localhost:3000' });
    assert.equal(good.status, 200);
  });

  test('verify: token válido → valid:true; token inventado → 401', async () => {
    const { body } = await login(ctx, A, 'doctora', 'ClaveSegura123');
    const ok = await verifyToken(ctx, A, body.token);
    assert.equal(ok.status, 200);
    assert.equal(ok.body.valid, true);
    assert.equal(ok.body.user.username, 'doctora');

    const bad = await verifyToken(ctx, A, 'eyJhbGciOiJSUzI1NiJ9.e30.firma-falsa');
    assert.equal(bad.status, 401);
    assert.equal(bad.body.valid, false);
    assert.equal(bad.body.code, 'INVALID_TOKEN');
  });

  test('AISLAMIENTO: el token del proyecto A NO es válido en el proyecto B', async () => {
    const { body } = await login(ctx, A, 'doctora', 'ClaveSegura123');
    assert.equal((await verifyToken(ctx, A, body.token)).body.valid, true);

    const inB = await verifyToken(ctx, B, body.token);
    assert.equal(inB.status, 401);
    assert.equal(inB.body.valid, false);
  });

  test('AISLAMIENTO: un usuario del proyecto A no puede iniciar sesión en el proyecto B', async () => {
    const res = await login(ctx, B, 'doctora', 'ClaveSegura123');
    assert.equal(res.status, 401);
    assert.equal(res.body.code, 'INVALID_CREDENTIALS');
  });

  test('AISLAMIENTO: el mismo usuario puede existir en dos proyectos con claves distintas', async () => {
    const a = await createUser(ctx, admin, A, { username: 'compartido', password: 'ClaveDeA-123' });
    const b = await createUser(ctx, admin, B, { username: 'compartido', password: 'ClaveDeB-456' });
    assert.notEqual(a.id, b.id);

    assert.equal((await login(ctx, A, 'compartido', 'ClaveDeA-123')).status, 200);
    assert.equal((await login(ctx, B, 'compartido', 'ClaveDeB-456')).status, 200);
    assert.equal((await login(ctx, A, 'compartido', 'ClaveDeB-456')).status, 401);
    assert.equal((await login(ctx, B, 'compartido', 'ClaveDeA-123')).status, 401);
  });

  test('un usuario desactivado no puede entrar y su token deja de valer', async () => {
    const u = await createUser(ctx, admin, A, { username: `baja-${uid()}`, password: 'ClaveSegura123' });
    const { body } = await login(ctx, A, u.username, u.password);
    assert.equal((await verifyToken(ctx, A, body.token)).status, 200);

    const off = await ctx.request(`/api/admin/projects/${A.id}/users/${u.id}`, { method: 'PATCH', cookie: admin.cookie, body: { isActive: false } });
    assert.equal(off.status, 200);

    assert.equal((await login(ctx, A, u.username, u.password)).status, 401);
    assert.equal((await verifyToken(ctx, A, body.token)).status, 401);
  });

  test('un proyecto desactivado rechaza todo con PROJECT_DISABLED', async () => {
    const P = await createProject(ctx, admin);
    await createUser(ctx, admin, P, { username: 'x', password: 'ClaveSegura123' });
    assert.equal((await login(ctx, P, 'x', 'ClaveSegura123')).status, 200);

    await ctx.request(`/api/admin/projects/${P.id}`, { method: 'PATCH', cookie: admin.cookie, body: { isActive: false } });
    const res = await login(ctx, P, 'x', 'ClaveSegura123');
    assert.equal(res.status, 403);
    assert.equal(res.body.code, 'PROJECT_DISABLED');
  });

  test('mustChangePassword: se informa en el login y se limpia al cambiar la contraseña', async () => {
    const u = await createUser(ctx, admin, A, { username: `nuevo-${uid()}`, password: 'Inicial123', mustChangePassword: true });
    const first = await login(ctx, A, u.username, u.password);
    assert.equal(first.body.user.mustChangePassword, true);

    const weak = await authPost(ctx, A, '/change-password', { token: first.body.token, body: { currentPassword: 'Inicial123', newPassword: '123' } });
    assert.equal(weak.status, 400);
    assert.equal(weak.body.code, 'PASSWORD_POLICY');

    const wrong = await authPost(ctx, A, '/change-password', { token: first.body.token, body: { currentPassword: 'mala', newPassword: 'Nueva12345' } });
    assert.equal(wrong.status, 401);

    const ok = await authPost(ctx, A, '/change-password', { token: first.body.token, body: { currentPassword: 'Inicial123', newPassword: 'Nueva12345' } });
    assert.equal(ok.status, 200);

    assert.equal((await login(ctx, A, u.username, 'Inicial123')).status, 401);
    const second = await login(ctx, A, u.username, 'Nueva12345');
    assert.equal(second.status, 200);
    assert.equal(second.body.user.mustChangePassword, false);
  });

  test('GET /me devuelve el perfil del usuario del token', async () => {
    const { body } = await login(ctx, A, 'doctora', 'ClaveSegura123');
    const me = await ctx.request('/api/v1/auth/me', { headers: { ...A.headers, Authorization: `Bearer ${body.token}` } });
    assert.equal(me.status, 200);
    assert.equal(me.body.user.username, 'doctora');
    assert.ok(me.body.user.createdAt);
  });

  test('JWKS: el access token se puede validar localmente con la clave pública (RS256)', async () => {
    const { body } = await login(ctx, A, 'doctora', 'ClaveSegura123');
    const jwks = await ctx.request(`/api/v1/jwks/${A.clientId}`);
    assert.equal(jwks.status, 200);
    const [jwk] = jwks.body.keys;
    assert.equal(jwk.alg, 'RS256');
    assert.equal(jwk.kty, 'RSA');
    assert.ok(!('d' in jwk), 'la clave privada NUNCA debe publicarse');

    const pem = crypto.createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'pem' });
    const claims = jwt.verify(body.token, pem, { algorithms: ['RS256'], audience: A.clientId });
    assert.equal(claims.username, 'doctora');
    assert.equal(claims.pid, A.id);
    assert.ok(claims.sid);
    assert.equal(jwt.decode(body.token, { complete: true }).header.kid, jwk.kid);

    // La clave pública del proyecto B no valida tokens del proyecto A
    const jwksB = await ctx.request(`/api/v1/jwks/${B.clientId}`);
    const pemB = crypto.createPublicKey({ key: jwksB.body.keys[0], format: 'jwk' }).export({ type: 'spki', format: 'pem' });
    assert.throws(() => jwt.verify(body.token, pemB, { algorithms: ['RS256'] }));
  });

  test('la clave privada se guarda CIFRADA y no queda ningún secreto HS256 en la base de datos', async () => {
    const row = await ctx.prisma.project.findUnique({ where: { id: A.id } });
    assert.ok(row.privateKeyEnc.startsWith('v1:'));
    assert.ok(!row.privateKeyEnc.includes('PRIVATE KEY'));
    assert.ok(row.publicKeyPem.includes('BEGIN PUBLIC KEY'));
    assert.equal(row.signingSecret, null);
  });

  test('proyectos antiguos (sin claves RS256) las reciben solos en su primera petición', async () => {
    const L = await createProject(ctx, admin);
    await createUser(ctx, admin, L, { username: 'legacy', password: 'ClaveSegura123' });
    await ctx.prisma.project.update({ where: { id: L.id }, data: { keyId: null, publicKeyPem: null, privateKeyEnc: null, signingSecret: 'secreto-viejo' } });

    const res = await login(ctx, L, 'legacy', 'ClaveSegura123');
    assert.equal(res.status, 200);
    const row = await ctx.prisma.project.findUnique({ where: { id: L.id } });
    assert.ok(row.keyId && row.privateKeyEnc.startsWith('v1:'));
    assert.equal(row.signingSecret, null);
    assert.equal((await verifyToken(ctx, L, res.body.token)).status, 200);
  });
});
