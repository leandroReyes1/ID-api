import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, loginAsAdmin, createProject, uid } from '../helpers.js';
import { setMailSender } from '../../src/lib/email.js';

describe('colaboradores del panel (owner / editor / viewer), perfil y recuperación de contraseña', () => {
  let ctx, owner, P;
  const sentEmails = [];

  before(async () => {
    ctx = await startTestServer();
    owner = await loginAsAdmin(ctx, 'OwnerClave12345');
    P = await createProject(ctx, owner);
  });

  beforeEach(() => {
    sentEmails.length = 0;
    setMailSender(async (mail) => {
      sentEmails.push(mail);
    });
  });

  after(async () => {
    setMailSender(null);
    await ctx.cleanup();
  });

  const as = (cookie) => (path, opts = {}) => ctx.request(path, { cookie, ...opts });

  const loginPanel = async (email, password) => {
    const res = await ctx.request('/api/admin/login', { method: 'POST', body: { email, password } });
    return { res, cookie: res.headers['set-cookie']?.[0]?.split(';')[0] ?? null };
  };

  test('mi perfil: un usuario autenticado puede actualizar su nombre', async () => {
    const res = await as(owner.cookie)('/api/admin/profile', { method: 'PATCH', body: { name: 'Leandro Reyes' } });
    assert.equal(res.status, 200);
    assert.equal(res.body.admin.name, 'Leandro Reyes');
    assert.equal(res.body.admin.role, 'owner');

    const me = await as(owner.cookie)('/api/admin/me');
    assert.equal(me.body.admin.name, 'Leandro Reyes');
  });

  test('recuperación de contraseña del panel: consulta AdminUser, envía enlace y permite cambiar clave', async () => {
    const targetEmail = `reset-admin-${uid()}@test.local`;
    const created = await as(owner.cookie)('/api/admin/collaborators', {
      method: 'POST',
      body: { name: 'Ana', email: targetEmail, password: 'ClaveInicial1234', role: 'editor' },
    });
    assert.equal(created.status, 201);
    ctx.tracked.adminEmails.push(targetEmail);

    // Respuesta idéntica para correo existente y no existente (sin enumeración)
    const okReq = await ctx.request('/api/admin/forgot-password', { method: 'POST', body: { email: targetEmail } });
    const missingReq = await ctx.request('/api/admin/forgot-password', { method: 'POST', body: { email: `nadie-${uid()}@test.local` } });
    assert.equal(okReq.status, 200);
    assert.equal(missingReq.status, 200);
    assert.deepEqual(okReq.body, missingReq.body);

    // Solo envió 1 correo (al existente) con enlace al panel
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, targetEmail);
    const match = sentEmails[0].html.match(/#\/reset-password\?token=([0-9a-f]+)/);
    assert.ok(match, 'el correo debe contener el enlace de restablecimiento con token');
    const token = match[1];

    // Contraseña corta rechazada
    const shortRes = await ctx.request('/api/admin/reset-password', { method: 'POST', body: { token, newPassword: 'corta' } });
    assert.equal(shortRes.status, 400);

    // Restablecer con token válido funciona
    const resetRes = await ctx.request('/api/admin/reset-password', { method: 'POST', body: { token, newPassword: 'NuevaClaveSegura2026' } });
    assert.equal(resetRes.status, 200);

    // Token es de un solo uso
    const replay = await ctx.request('/api/admin/reset-password', { method: 'POST', body: { token, newPassword: 'OtraClaveSegura2026' } });
    assert.equal(replay.status, 400);
    assert.equal(replay.body.code, 'RESET_TOKEN_INVALID');

    // Puede entrar con la nueva clave y NO con la vieja
    assert.equal((await loginPanel(targetEmail, 'ClaveInicial1234')).res.status, 401);
    assert.equal((await loginPanel(targetEmail, 'NuevaClaveSegura2026')).res.status, 200);
  });

  test('roles: viewer solo puede leer; editor puede editar pero no gestionar colaboradores ni borrar proyectos', async () => {
    const viewerEmail = `viewer-${uid()}@test.local`;
    const editorEmail = `editor-${uid()}@test.local`;

    const vCreated = await as(owner.cookie)('/api/admin/collaborators', {
      method: 'POST',
      body: { name: 'Lector', email: viewerEmail, password: 'ViewerPassword123', role: 'viewer' },
    });
    const eCreated = await as(owner.cookie)('/api/admin/collaborators', {
      method: 'POST',
      body: { name: 'Editor', email: editorEmail, password: 'EditorPassword123', role: 'editor' },
    });
    assert.equal(vCreated.status, 201);
    assert.equal(eCreated.status, 201);
    ctx.tracked.adminEmails.push(viewerEmail, editorEmail);

    const viewer = await loginPanel(viewerEmail, 'ViewerPassword123');
    const editor = await loginPanel(editorEmail, 'EditorPassword123');
    assert.equal(viewer.res.status, 200);
    assert.equal(editor.res.status, 200);

    // VIEWER: puede leer
    assert.equal((await as(viewer.cookie)('/api/admin/projects')).status, 200);
    assert.equal((await as(viewer.cookie)(`/api/admin/projects/${P.id}/users`)).status, 200);
    assert.equal((await as(viewer.cookie)(`/api/admin/projects/${P.id}/audit`)).status, 200);

    // VIEWER: NO puede crear, editar ni ver colaboradores
    for (const req of [
      as(viewer.cookie)('/api/admin/projects', { method: 'POST', body: { name: 'Intento' } }),
      as(viewer.cookie)(`/api/admin/projects/${P.id}/users`, { method: 'POST', body: { username: 'x', password: 'Password123' } }),
      as(viewer.cookie)('/api/admin/collaborators'),
    ]) {
      const r = await req;
      assert.equal(r.status, 403);
      assert.equal(r.body.code, 'ADMIN_FORBIDDEN');
    }

    // EDITOR: puede crear usuarios y actualizar proyectos
    const createdUser = await as(editor.cookie)(`/api/admin/projects/${P.id}/users`, {
      method: 'POST',
      body: { username: `by-editor-${uid()}`, password: 'Password123' },
    });
    assert.equal(createdUser.status, 201);

    // EDITOR: NO puede gestionar colaboradores, ni rotar secretos, ni eliminar proyectos
    for (const req of [
      as(editor.cookie)('/api/admin/collaborators'),
      as(editor.cookie)(`/api/admin/projects/${P.id}/rotate-secret`, { method: 'POST' }),
      as(editor.cookie)(`/api/admin/projects/${P.id}`, { method: 'DELETE' }),
    ]) {
      const r = await req;
      assert.equal(r.status, 403);
      assert.equal(r.body.code, 'ADMIN_FORBIDDEN');
    }

    // Al desactivar al editor desde owner, su sesión se rechaza DE INMEDIATO
    const off = await as(owner.cookie)(`/api/admin/collaborators/${eCreated.body.collaborator.id}`, {
      method: 'PATCH',
      body: { isActive: false },
    });
    assert.equal(off.status, 200);
    assert.equal((await as(editor.cookie)('/api/admin/projects')).status, 401);
    assert.equal((await loginPanel(editorEmail, 'EditorPassword123')).res.status, 401);
  });

  test('owner no puede degradarse, desactivarse ni eliminarse a sí mismo; listar colaboradores no filtra hashes', async () => {
    const list = await as(owner.cookie)('/api/admin/collaborators');
    assert.equal(list.status, 200);
    const text = JSON.stringify(list.body);
    assert.ok(!text.includes('passwordHash'));
    assert.ok(!text.includes('resetTokenHash'));

    const me = (await as(owner.cookie)('/api/admin/me')).body.admin;

    const demote = await as(owner.cookie)(`/api/admin/collaborators/${me.id}`, { method: 'PATCH', body: { role: 'viewer' } });
    assert.equal(demote.status, 400);
    assert.equal(demote.body.code, 'CANNOT_MODIFY_SELF');

    const disable = await as(owner.cookie)(`/api/admin/collaborators/${me.id}`, { method: 'PATCH', body: { isActive: false } });
    assert.equal(disable.status, 400);
    assert.equal(disable.body.code, 'CANNOT_MODIFY_SELF');

    const del = await as(owner.cookie)(`/api/admin/collaborators/${me.id}`, { method: 'DELETE' });
    assert.equal(del.status, 400);
    assert.equal(del.body.code, 'CANNOT_MODIFY_SELF');
  });
});
