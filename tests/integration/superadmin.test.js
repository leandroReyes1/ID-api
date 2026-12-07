import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { startTestServer, loginAsAdmin, login, authPost, verifyToken, uid } from '../helpers.js';

describe('rol exclusivo superadmin (control de plataforma MiStudio)', () => {
  let ctx, owner, project, liveHeaders, setMailSender;
  const sent = [];

  before(async () => {
    ctx = await startTestServer();
    ({ setMailSender } = await import('../../src/lib/email.js'));
    setMailSender(async (mail) => { sent.push(mail); });
    owner = await loginAsAdmin(ctx);

    // Proyecto sin enviar roles → debe crear automáticamente superadmin, admin y staff
    const created = await ctx.request('/api/admin/projects', {
      method: 'POST',
      cookie: owner.cookie,
      body: {
        name: `MiStudio-${uid()}`,
        allowApiProvisioning: true,
        origins: [{ url: 'http://localhost:3000', environment: 'development' }],
      },
    });
    assert.equal(created.status, 201);
    ctx.tracked.projectIds.push(created.body.project.id);
    project = {
      id: created.body.project.id,
      clientId: created.body.clientId,
      clientSecret: created.body.clientSecret,
      headers: { 'X-Client-Id': created.body.clientId, 'X-Client-Secret': created.body.clientSecret },
    };

    // Activar producción con https://control.mistudio.style y https://mistudio.style
    const activated = await ctx.request(`/api/admin/projects/${project.id}/activate-production`, {
      method: 'POST',
      cookie: owner.cookie,
      body: {
        productionOrigins: ['https://mistudio.style', 'https://control.mistudio.style'],
        loginUrl: 'https://control.mistudio.style/login',
      },
    });
    assert.equal(activated.status, 200);
    liveHeaders = {
      'X-Client-Id': activated.body.liveClientId,
      'X-Client-Secret': activated.body.liveClientSecret,
    };
  });

  after(async () => {
    setMailSender?.(null);
    await ctx.cleanup();
  });

  test('provision, login, JWT RS256 (JWKS), verify, refresh, me y status funcionan con rol superadmin', async () => {
    const email = `control-${uid()}@mistudio.style`;
    const password = 'SuperControl2026!';
    sent.length = 0;

    // 1. Provisión servidor-a-servidor con role: "superadmin" y loginUrl del panel de control
    const prov = await ctx.request('/api/v1/users/provision', {
      method: 'POST',
      headers: { ...liveHeaders, Origin: 'https://control.mistudio.style' },
      body: {
        email,
        name: 'Control MiStudio',
        role: 'superadmin',
        password,
        loginUrl: 'https://control.mistudio.style/login',
        sendEmail: true,
      },
    });
    assert.equal(prov.status, 201);
    assert.equal(prov.body.user.role, 'superadmin');
    assert.equal(sent.length, 1);
    assert.ok(sent[0].html.includes('https://control.mistudio.style/login'));

    const userId = prov.body.user.id;
    const liveProj = { ...project, headers: liveHeaders };

    // 2. Login con Origin https://control.mistudio.style devuelve user.role y claim JWT role = "superadmin"
    const logged = await login(ctx, liveProj, email, password, { Origin: 'https://control.mistudio.style' });
    assert.equal(logged.status, 200);
    assert.equal(logged.body.user.role, 'superadmin');

    const jwks = await ctx.request(`/api/v1/jwks/${liveHeaders['X-Client-Id']}`);
    assert.equal(jwks.status, 200);
    const pubKey = crypto.createPublicKey({ key: jwks.body.keys[0], format: 'jwk' });
    const claims = jwt.verify(logged.body.token, pubKey, { algorithms: ['RS256'], issuer: 'id' });
    assert.equal(claims.role, 'superadmin');

    // 3. Verify, /me y refresh devuelven role = "superadmin"
    const verified = await verifyToken(ctx, liveProj, logged.body.token);
    assert.equal(verified.status, 200);
    assert.equal(verified.body.user.role, 'superadmin');

    const meRes = await ctx.request('/api/v1/auth/me', {
      method: 'GET',
      headers: { ...liveHeaders, Authorization: `Bearer ${logged.body.token}` },
    });
    assert.equal(meRes.status, 200);
    assert.equal(meRes.body.user.role, 'superadmin');

    const refreshed = await authPost(ctx, liveProj, '/refresh', {
      body: { refreshToken: logged.body.refreshToken },
    });
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.body.user.role, 'superadmin');
    const refreshedClaims = jwt.verify(refreshed.body.token, pubKey, { algorithms: ['RS256'], issuer: 'id' });
    assert.equal(refreshedClaims.role, 'superadmin');

    // 4. Suspender con PATCH /api/v1/users/:id/status revoca sesiones de inmediato
    const suspended = await ctx.request(`/api/v1/users/${userId}/status`, {
      method: 'PATCH',
      headers: liveHeaders,
      body: { isActive: false },
    });
    assert.equal(suspended.status, 200);
    assert.equal(suspended.body.user.isActive, false);

    const afterSuspend = await verifyToken(ctx, liveProj, refreshed.body.token);
    assert.equal(afterSuspend.status, 401);
  });

  test('no existe auto-registro público con superadmin; sin credenciales válidas se rechaza', async () => {
    const noCreds = await ctx.request('/api/v1/users/provision', {
      method: 'POST',
      body: { email: `hack-${uid()}@evil.example`, role: 'superadmin', password: 'Password123!' },
    });
    assert.equal(noCreds.status, 401);
    assert.equal(noCreds.body.code, 'CLIENT_REQUIRED');

    const badAdmin = await ctx.request(`/api/admin/projects/${project.id}/users`, {
      method: 'POST',
      body: { email: `hack2-${uid()}@evil.example`, password: 'Password123!' },
    });
    assert.equal(badAdmin.status, 401);
    assert.equal(badAdmin.body.code, 'ADMIN_REQUIRED');
  });

  test('en la consola de administración se puede asignar y cambiar el rol de un usuario a superadmin', async () => {
    const detail = await ctx.request(`/api/admin/projects/${project.id}`, { cookie: owner.cookie });
    const rolesByName = Object.fromEntries(detail.body.project.roles.map((r) => [r.name, r.id]));
    assert.ok(rolesByName.superadmin && rolesByName.admin && rolesByName.staff);

    const created = await ctx.request(`/api/admin/projects/${project.id}/users`, {
      method: 'POST',
      cookie: owner.cookie,
      body: { email: `promo-${uid()}@mistudio.style`, password: 'Password123!', roleId: rolesByName.admin },
    });
    assert.equal(created.status, 201);
    assert.equal(created.body.user.role.name, 'admin');

    const promoted = await ctx.request(`/api/admin/projects/${project.id}/users/${created.body.user.id}`, {
      method: 'PATCH',
      cookie: owner.cookie,
      body: { roleId: rolesByName.superadmin },
    });
    assert.equal(promoted.status, 200);
    assert.equal(promoted.body.user.role.name, 'superadmin');
  });
});
