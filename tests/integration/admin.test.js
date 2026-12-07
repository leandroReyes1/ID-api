import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, loginAsAdmin, createProject, createUser, login, uid } from '../helpers.js';

describe('API del panel de administración', () => {
  let ctx, admin, A, B;

  before(async () => {
    ctx = await startTestServer();
    admin = await loginAsAdmin(ctx);
    A = await createProject(ctx, admin);
    B = await createProject(ctx, admin);
  });
  after(() => ctx.cleanup());

  const adminReq = (path, opts = {}) => ctx.request(path, { cookie: admin.cookie, ...opts });

  test('sin cookie de administrador todo se rechaza con ADMIN_REQUIRED', async () => {
    for (const [method, path] of [['GET', '/api/admin/projects'], ['POST', '/api/admin/projects'], ['GET', `/api/admin/projects/${A.id}/users`], ['GET', '/api/admin/me']]) {
      const res = await ctx.request(path, { method });
      assert.equal(res.status, 401, `${method} ${path}`);
      assert.equal(res.body.code, 'ADMIN_REQUIRED');
    }
  });

  test('una cookie falsificada o con otro secreto se rechaza', async () => {
    const res = await ctx.request('/api/admin/projects', { cookie: 'admin_token=eyJhbGciOiJIUzI1NiJ9.e30.falsa' });
    assert.equal(res.status, 401);
    assert.equal(res.body.code, 'ADMIN_SESSION_INVALID');
  });

  test('un token de USUARIO de un proyecto no sirve como sesión de administrador', async () => {
    const u = await createUser(ctx, admin, A, { username: `u-${uid()}`, password: 'ClaveSegura123' });
    const { body } = await login(ctx, A, u.username, u.password);
    const res = await ctx.request('/api/admin/projects', { cookie: `admin_token=${body.token}` });
    assert.equal(res.status, 401);
  });

  test('el login del panel pone una cookie HttpOnly + SameSite=Strict', async () => {
    const res = await ctx.request('/api/admin/login', { method: 'POST', body: { email: admin.email, password: admin.password } });
    assert.equal(res.status, 200);
    const cookie = res.headers['set-cookie'][0];
    assert.match(cookie, /HttpOnly/i);
    assert.match(cookie, /SameSite=Strict/i);
  });

  test('crear proyecto muestra el clientSecret UNA vez y GET nunca expone secretos', async () => {
    const created = await adminReq('/api/admin/projects', { method: 'POST', body: { name: 'Mi Proyecto', customerName: 'Clínica Sonrisa', roles: ['ADMIN'] } });
    assert.equal(created.status, 201);
    ctx.tracked.projectIds.push(created.body.project.id);
    assert.match(created.body.clientSecret, /^cs_[0-9a-f]{64}$/);
    assert.equal(created.body.project.customerName, 'Clínica Sonrisa');

    const text = JSON.stringify([
      created.body.project,
      (await adminReq(`/api/admin/projects/${created.body.project.id}`)).body,
      (await adminReq('/api/admin/projects')).body,
    ]);
    for (const leaked of ['clientSecretHash', 'privateKeyEnc', 'publicKeyPem', 'signingSecret', created.body.clientSecret, 'BEGIN']) {
      assert.ok(!text.includes(leaked), `se filtró: ${leaked}`);
    }
    const row = await ctx.prisma.project.findUnique({ where: { id: created.body.project.id } });
    assert.notEqual(row.clientSecretHash, created.body.clientSecret);
  });

  test('crear proyecto sin roles asigna automáticamente los roles estándar superadmin, admin y staff y la política fija', async () => {
    const created = await adminReq('/api/admin/projects', { method: 'POST', body: { name: 'Proyecto Estándar' } });
    assert.equal(created.status, 201);
    ctx.tracked.projectIds.push(created.body.project.id);

    const detail = await adminReq(`/api/admin/projects/${created.body.project.id}`);
    assert.equal(detail.status, 200);
    const names = detail.body.project.roles.map((r) => r.name).sort();
    assert.deepEqual(names, ['admin', 'staff', 'superadmin']);
    assert.equal(detail.body.project.sessionHours, 24);
    assert.equal(detail.body.project.accessTokenMinutes, 15);
    assert.equal(detail.body.project.minPasswordLength, 8);
  });

  test('validación al crear proyecto: nombre obligatorio, origen y números inválidos', async () => {
    const noName = await adminReq('/api/admin/projects', { method: 'POST', body: { name: '' } });
    assert.equal(noName.status, 400);
    assert.equal(noName.body.code, 'VALIDATION_ERROR');
    assert.ok(noName.body.details.some((d) => d.field === 'name'));

    const badOrigin = await adminReq('/api/admin/projects', { method: 'POST', body: { name: 'X', origins: [{ url: 'no-es-url' }] } });
    assert.equal(badOrigin.status, 400);
    assert.equal(badOrigin.body.code, 'INVALID_ORIGIN');

    const badNumber = await adminReq('/api/admin/projects', { method: 'POST', body: { name: 'X', sessionHours: 0 } });
    assert.equal(badNumber.status, 400);
    assert.ok(badNumber.body.details.some((d) => d.field === 'sessionHours'));

    const badUrl = await adminReq('/api/admin/projects', { method: 'POST', body: { name: 'X', resetUrl: 'javascript:alert(1)' } });
    assert.equal(badUrl.status, 400);
    assert.ok(badUrl.body.details.some((d) => d.field === 'resetUrl'));
  });

  test('los ajustes del proyecto se pueden editar y vaciar (cliente, URL de reset)', async () => {
    const P = await createProject(ctx, admin, { customerName: 'Cliente X', resetUrl: 'https://x.com/reset' });
    const cleared = await adminReq(`/api/admin/projects/${P.id}`, { method: 'PATCH', body: { customerName: '', resetUrl: '', accessTokenMinutes: 30 } });
    assert.equal(cleared.status, 200);
    assert.equal(cleared.body.project.customerName, null);
    assert.equal(cleared.body.project.resetUrl, null);
    assert.equal(cleared.body.project.accessTokenMinutes, 30);
  });

  test('usuarios: validaciones y errores con código', async () => {
    const path = `/api/admin/projects/${A.id}/users`;
    const dup = `dup-${uid()}`;
    assert.equal((await adminReq(path, { method: 'POST', body: { username: dup, password: 'ClaveSegura123' } })).status, 201);

    const duplicate = await adminReq(path, { method: 'POST', body: { username: dup, password: 'ClaveSegura123' } });
    assert.equal(duplicate.status, 409);
    assert.equal(duplicate.body.code, 'DUPLICATE');

    const weak = await adminReq(path, { method: 'POST', body: { username: `u-${uid()}`, password: '123' } });
    assert.equal(weak.status, 400);
    assert.equal(weak.body.code, 'PASSWORD_POLICY');

    const atSign = await adminReq(path, { method: 'POST', body: { username: 'con@arroba', password: 'ClaveSegura123' } });
    assert.equal(atSign.status, 400);
    assert.equal(atSign.body.code, 'VALIDATION_ERROR');

    const badEmail = await adminReq(path, { method: 'POST', body: { username: `u-${uid()}`, email: 'malo', password: 'ClaveSegura123' } });
    assert.equal(badEmail.status, 400);

    const none = await adminReq(path, { method: 'POST', body: { password: 'ClaveSegura123' } });
    assert.equal(none.status, 400);

    const longPw = await adminReq(path, { method: 'POST', body: { username: `u-${uid()}`, password: 'a'.repeat(100) } });
    assert.equal(longPw.status, 400);
  });

  test('crear usuario solo con correo usa el correo como nombre de usuario', async () => {
    const email = `solo-${uid()}@test.local`;
    const res = await adminReq(`/api/admin/projects/${A.id}/users`, { method: 'POST', body: { email, password: 'ClaveSegura123' } });
    assert.equal(res.status, 201);
    assert.equal(res.body.user.username, email);
    assert.equal((await login(ctx, A, email, 'ClaveSegura123')).status, 200);
  });

  test('las respuestas de usuarios nunca incluyen hashes', async () => {
    const list = await adminReq(`/api/admin/projects/${A.id}/users`);
    const text = JSON.stringify(list.body);
    assert.ok(!text.includes('passwordHash'));
    assert.ok(!text.includes('resetTokenHash'));
    assert.ok(!text.includes('$2'), 'no debe aparecer ningún hash bcrypt');
  });

  test('el rol debe pertenecer al MISMO proyecto', async () => {
    const detailB = await adminReq(`/api/admin/projects/${B.id}`);
    const roleOfB = detailB.body.project.roles[0].id;
    const res = await adminReq(`/api/admin/projects/${A.id}/users`, { method: 'POST', body: { username: `u-${uid()}`, password: 'ClaveSegura123', roleId: roleOfB } });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'INVALID_ROLE');
  });

  test('AISLAMIENTO en el panel: no se puede tocar un usuario de A usando la ruta de B', async () => {
    const u = await createUser(ctx, admin, A, { username: `u-${uid()}`, password: 'ClaveSegura123' });
    const patch = await adminReq(`/api/admin/projects/${B.id}/users/${u.id}`, { method: 'PATCH', body: { isActive: false } });
    const del = await adminReq(`/api/admin/projects/${B.id}/users/${u.id}`, { method: 'DELETE' });
    const unlock = await adminReq(`/api/admin/projects/${B.id}/users/${u.id}/unlock`, { method: 'POST' });
    for (const res of [patch, del, unlock]) {
      assert.equal(res.status, 404);
      assert.equal(res.body.code, 'USER_NOT_FOUND');
    }
    assert.equal((await login(ctx, A, u.username, u.password)).status, 200);
  });

  test('orígenes: se validan, se pueden desactivar y entonces el origen deja de aceptarse', async () => {
    const P = await createProject(ctx, admin, { origins: [] });
    await createUser(ctx, admin, P, { username: 'x', password: 'ClaveSegura123' });

    const bad = await adminReq(`/api/admin/projects/${P.id}/origins`, { method: 'POST', body: { url: 'ftp://nope' } });
    assert.equal(bad.status, 400);
    assert.equal(bad.body.code, 'INVALID_ORIGIN');

    const added = await adminReq(`/api/admin/projects/${P.id}/origins`, { method: 'POST', body: { url: 'http://localhost:4000/ruta/ignorada', environment: 'development' } });
    assert.equal(added.status, 201);
    assert.equal(added.body.origin.url, 'http://localhost:4000'); // se normaliza a solo el origen

    assert.equal((await login(ctx, P, 'x', 'ClaveSegura123', { Origin: 'http://localhost:4000' })).status, 200);

    await adminReq(`/api/admin/projects/${P.id}/origins/${added.body.origin.id}`, { method: 'PATCH', body: { isActive: false } });
    const off = await login(ctx, P, 'x', 'ClaveSegura123', { Origin: 'http://localhost:4000' });
    assert.equal(off.status, 403);
    assert.equal(off.body.code, 'ORIGIN_NOT_ALLOWED');
  });

  test('cambio de contraseña del administrador: pide la actual y exige 10+ caracteres', async () => {
    const own = await loginAsAdmin(ctx, 'ClaveActual1234');
    const req = (body) => ctx.request('/api/admin/change-password', { method: 'POST', cookie: own.cookie, body });

    assert.equal((await req({ currentPassword: 'incorrecta', newPassword: 'NuevaClave12345' })).status, 401);
    const short = await req({ currentPassword: 'ClaveActual1234', newPassword: 'corta' });
    assert.equal(short.status, 400);
    assert.equal(short.body.code, 'VALIDATION_ERROR');

    assert.equal((await req({ currentPassword: 'ClaveActual1234', newPassword: 'NuevaClave12345' })).status, 200);
    const relogin = await ctx.request('/api/admin/login', { method: 'POST', body: { email: own.email, password: 'NuevaClave12345' } });
    assert.equal(relogin.status, 200);
    const old = await ctx.request('/api/admin/login', { method: 'POST', body: { email: own.email, password: 'ClaveActual1234' } });
    assert.equal(old.status, 401);
  });

  test('eliminar un proyecto borra en cascada sus usuarios y sesiones', async () => {
    const P = await createProject(ctx, admin);
    const u = await createUser(ctx, admin, P, { username: 'x', password: 'ClaveSegura123' });
    await login(ctx, P, 'x', 'ClaveSegura123');

    assert.equal((await adminReq(`/api/admin/projects/${P.id}`, { method: 'DELETE' })).status, 200);
    assert.equal(await ctx.prisma.user.findUnique({ where: { id: u.id } }), null);
    assert.equal(await ctx.prisma.session.count({ where: { projectId: P.id } }), 0);
    assert.equal((await login(ctx, P, 'x', 'ClaveSegura123')).body.code, 'INVALID_CLIENT');
  });

  test('activar producción genera claves live, separa orígenes desarrollo/producción y permite rotar live', async () => {
    const P = await createProject(ctx, admin, {
      origins: [{ url: 'http://localhost:3000', environment: 'development' }],
    });
    const u = await createUser(ctx, admin, P, { username: `live-${uid()}`, password: 'ClaveSegura123' });

    // Antes de activar: liveEnabled es false y no acepta dominios sin https://
    const badHttp = await adminReq(`/api/admin/projects/${P.id}/activate-production`, {
      method: 'POST',
      body: { productionOrigins: ['http://insecure.example'] },
    });
    assert.equal(badHttp.status, 400);
    assert.equal(badHttp.body.code, 'INVALID_ORIGIN');

    const empty = await adminReq(`/api/admin/projects/${P.id}/activate-production`, {
      method: 'POST',
      body: { productionOrigins: [] },
    });
    assert.equal(empty.status, 400);
    assert.equal(empty.body.code, 'PRODUCTION_ORIGIN_REQUIRED');

    // Activación válida de producción
    const activated = await adminReq(`/api/admin/projects/${P.id}/activate-production`, {
      method: 'POST',
      body: {
        productionOrigins: ['https://mistudio.example'],
        loginUrl: 'https://mistudio.example/login',
        resetUrl: 'https://mistudio.example/reset-password',
        mailFromName: 'MiStudio',
        mailFromEmail: 'hola@mistudio.example',
      },
    });
    assert.equal(activated.status, 200);
    assert.equal(activated.body.project.liveEnabled, true);
    assert.match(activated.body.liveClientId, /_live_/);
    assert.match(activated.body.liveClientSecret, /^cs_live_[0-9a-f]{64}$/);
    assert.ok(!JSON.stringify(activated.body.project).includes('liveClientSecretHash'));

    const liveProject = {
      ...P,
      headers: {
        'X-Client-Id': activated.body.liveClientId,
        'X-Client-Secret': activated.body.liveClientSecret,
      },
    };

    // Claves de producción aceptan origen https:// de producción y rechazan localhost
    assert.equal((await login(ctx, liveProject, u.username, u.password, { Origin: 'https://mistudio.example' })).status, 200);
    const liveWithLocal = await login(ctx, liveProject, u.username, u.password, { Origin: 'http://localhost:3000' });
    assert.equal(liveWithLocal.status, 403);
    assert.equal(liveWithLocal.body.code, 'ORIGIN_NOT_ALLOWED');

    // Claves de pruebas aceptan localhost y rechazan el dominio de producción
    assert.equal((await login(ctx, P, u.username, u.password, { Origin: 'http://localhost:3000' })).status, 200);
    const testWithProd = await login(ctx, P, u.username, u.password, { Origin: 'https://mistudio.example' });
    assert.equal(testWithProd.status, 403);
    assert.equal(testWithProd.body.code, 'ORIGIN_NOT_ALLOWED');

    // JWKS responde tanto para el clientId de pruebas como para liveClientId
    assert.equal((await ctx.request(`/api/v1/jwks/${activated.body.liveClientId}`)).status, 200);

    // Rotar clave de producción invalida la anterior y activa la nueva
    const rotated = await adminReq(`/api/admin/projects/${P.id}/rotate-secret`, {
      method: 'POST',
      body: { env: 'production' },
    });
    assert.equal(rotated.status, 200);
    assert.equal(rotated.body.env, 'production');
    assert.match(rotated.body.clientSecret, /^cs_live_[0-9a-f]{64}$/);
    assert.equal((await login(ctx, liveProject, u.username, u.password)).status, 401);

    const liveRotated = {
      ...P,
      headers: { 'X-Client-Id': rotated.body.clientId, 'X-Client-Secret': rotated.body.clientSecret },
    };
    assert.equal((await login(ctx, liveRotated, u.username, u.password, { Origin: 'https://mistudio.example' })).status, 200);
  });

  test('proyecto inexistente → 404 con código', async () => {
    const res = await adminReq('/api/admin/projects/no-existe');
    assert.equal(res.status, 404);
    assert.equal(res.body.code, 'PROJECT_NOT_FOUND');
  });
});
