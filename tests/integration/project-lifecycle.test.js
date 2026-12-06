import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, loginAsAdmin, createProject, createUser, login, uid } from '../helpers.js';

describe('baja lógica y alta de proyectos con OTP y protección de propietario', () => {
  let ctx, owner, editor, viewer, setMailSender;
  const sent = [];

  const loginPanel = async (email, password) => {
    const res = await ctx.request('/api/admin/login', { method: 'POST', body: { email, password } });
    assert.equal(res.status, 200, `login falló para ${email}: ${res.text}`);
    return res.headers['set-cookie'][0].split(';')[0];
  };

  const extractOtp = (mail) => {
    const match = mail.html.match(/(\d{3})\s+(\d{3})/);
    assert.ok(match, 'debe incluir un código OTP de 6 dígitos');
    return `${match[1]}${match[2]}`;
  };

  before(async () => {
    ctx = await startTestServer();
    ({ setMailSender } = await import('../../src/lib/email.js'));
    setMailSender(async (mail) => { sent.push(mail); });

    owner = await loginAsAdmin(ctx);

    const editorEmail = `editor-${uid()}@test.local`;
    const viewerEmail = `viewer-${uid()}@test.local`;
    const pw = 'ClaveColab1234';
    ctx.tracked.adminEmails.push(editorEmail, viewerEmail);

    const rEd = await ctx.request('/api/admin/collaborators', {
      method: 'POST',
      cookie: owner.cookie,
      body: { name: 'Editor Test', email: editorEmail, password: pw, role: 'editor' },
    });
    assert.equal(rEd.status, 201);
    editor = { email: editorEmail, password: pw, cookie: await loginPanel(editorEmail, pw) };

    const rVw = await ctx.request('/api/admin/collaborators', {
      method: 'POST',
      cookie: owner.cookie,
      body: { name: 'Viewer Test', email: viewerEmail, password: pw, role: 'viewer' },
    });
    assert.equal(rVw.status, 201);
    viewer = { email: viewerEmail, password: pw, cookie: await loginPanel(viewerEmail, pw) };
  });

  after(async () => {
    setMailSender?.(null);
    await ctx.cleanup();
  });

  test('propietario da de baja con código OTP (desactiva claves, oculta del panel) y luego da de alta', async () => {
    const P = await createProject(ctx, owner);
    const u = await createUser(ctx, owner, P, { username: `u-${uid()}`, password: 'ClaveSegura123' });
    assert.equal((await login(ctx, P, u.username, u.password)).status, 200);

    // 1. Solicitar código OTP para dar de baja
    sent.length = 0;
    const reqArchive = await ctx.request(`/api/admin/projects/${P.id}/request-lifecycle`, {
      method: 'POST',
      cookie: owner.cookie,
      body: { action: 'archive' },
    });
    assert.equal(reqArchive.status, 200);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, owner.email);

    const otp = extractOtp(sent[0]);

    // 2. Confirmar baja con código correcto
    const confirmArchive = await ctx.request(`/api/admin/projects/${P.id}/confirm-lifecycle`, {
      method: 'POST',
      cookie: owner.cookie,
      body: { action: 'archive', code: otp },
    });
    assert.equal(confirmArchive.status, 200);
    assert.equal(confirmArchive.body.project.isActive, false);
    assert.ok(confirmArchive.body.project.archivedAt);

    // Oculto de proyectos activos, visible en ?archived=true
    const activeList = await ctx.request('/api/admin/projects', { cookie: owner.cookie });
    assert.ok(!activeList.body.projects.some((p) => p.id === P.id));

    const archivedList = await ctx.request('/api/admin/projects?archived=true', { cookie: owner.cookie });
    assert.ok(archivedList.body.projects.some((p) => p.id === P.id));

    // Todas las claves quedan desactivadas al instante
    const blockedLogin = await login(ctx, P, u.username, u.password);
    assert.equal(blockedLogin.status, 403);
    assert.equal(blockedLogin.body.code, 'PROJECT_DISABLED');

    // 3. Dar de alta (reactivar) también requiere código OTP
    sent.length = 0;
    const reqRestore = await ctx.request(`/api/admin/projects/${P.id}/request-lifecycle`, {
      method: 'POST',
      cookie: owner.cookie,
      body: { action: 'restore' },
    });
    assert.equal(reqRestore.status, 200);
    const otpRestore = extractOtp(sent[0]);

    const confirmRestore = await ctx.request(`/api/admin/projects/${P.id}/confirm-lifecycle`, {
      method: 'POST',
      cookie: owner.cookie,
      body: { action: 'restore', code: otpRestore },
    });
    assert.equal(confirmRestore.status, 200);
    assert.equal(confirmRestore.body.project.isActive, true);
    assert.equal(confirmRestore.body.project.archivedAt, null);

    // Regresa al panel principal y sus claves vuelven a funcionar
    const activeAfter = await ctx.request('/api/admin/projects', { cookie: owner.cookie });
    assert.ok(activeAfter.body.projects.some((p) => p.id === P.id));
    assert.equal((await login(ctx, P, u.username, u.password)).status, 200);
  });

  test('protección de propietario: un editor NO puede dar de baja un proyecto del propietario ni gestionar colaboradores', async () => {
    const ownerProject = await createProject(ctx, owner);

    // Editor intenta dar de baja proyecto del propietario → 403 OWNER_PROJECT_PROTECTED
    const edArchive = await ctx.request(`/api/admin/projects/${ownerProject.id}/request-lifecycle`, {
      method: 'POST',
      cookie: editor.cookie,
      body: { action: 'archive' },
    });
    assert.equal(edArchive.status, 403);
    assert.equal(edArchive.body.code, 'OWNER_PROJECT_PROTECTED');

    // Editor intenta desactivarlo por PATCH → también bloqueado
    const edPatch = await ctx.request(`/api/admin/projects/${ownerProject.id}`, {
      method: 'PATCH',
      cookie: editor.cookie,
      body: { isActive: false },
    });
    assert.equal(edPatch.status, 403);
    assert.equal(edPatch.body.code, 'OWNER_PROJECT_PROTECTED');

    // Editor y viewer NO pueden crear colaboradores
    for (const colab of [editor, viewer]) {
      const r = await ctx.request('/api/admin/collaborators', {
        method: 'POST',
        cookie: colab.cookie,
        body: { email: `x-${uid()}@test.local`, password: 'ClaveColab1234', role: 'viewer' },
      });
      assert.equal(r.status, 403);
      assert.equal(r.body.code, 'ADMIN_FORBIDDEN');
    }

    // Editor SÍ puede dar de baja su propio proyecto (con OTP enviado a su correo)
    const editorProject = await createProject(ctx, editor);
    sent.length = 0;
    const reqOwn = await ctx.request(`/api/admin/projects/${editorProject.id}/request-lifecycle`, {
      method: 'POST',
      cookie: editor.cookie,
      body: { action: 'archive' },
    });
    assert.equal(reqOwn.status, 200);
    assert.equal(sent[0].to, editor.email);

    const otp = extractOtp(sent[0]);
    const okOwn = await ctx.request(`/api/admin/projects/${editorProject.id}/confirm-lifecycle`, {
      method: 'POST',
      cookie: editor.cookie,
      body: { action: 'archive', code: otp },
    });
    assert.equal(okOwn.status, 200);

    // Y el Propietario SÍ puede dar de alta un proyecto creado por un Editor
    sent.length = 0;
    const ownerRestore = await ctx.request(`/api/admin/projects/${editorProject.id}/request-lifecycle`, {
      method: 'POST',
      cookie: owner.cookie,
      body: { action: 'restore' },
    });
    assert.equal(ownerRestore.status, 200);
    assert.equal(sent[0].to, owner.email);
  });
});
