import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, loginAsAdmin, createProject, login, authPost, verifyToken, uid } from '../helpers.js';
import { setMailSender } from '../../src/lib/email.js';

describe('aprovisionamiento por API (registro tras pago, clave generada, idempotencia y suspensión)', () => {
  let ctx, admin, P, otherProject, closedProject;
  const sentEmails = [];

  before(async () => {
    ctx = await startTestServer();
    admin = await loginAsAdmin(ctx);
    P = await createProject(ctx, admin, {
      name: 'MiStudio Test',
      allowApiProvisioning: true,
      loginUrl: 'https://mistudio.test/login.html',
      roles: ['studio_owner', 'client'],
      requireStrongPassword: true,
    });
    otherProject = await createProject(ctx, admin, { allowApiProvisioning: true });
    closedProject = await createProject(ctx, admin, { allowApiProvisioning: false });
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

  const provision = (project, body, headers = {}) =>
    ctx.request('/api/v1/users/provision', {
      method: 'POST',
      headers: { ...project.headers, ...headers },
      body,
    });

  const setStatus = (project, userId, isActive) =>
    ctx.request(`/api/v1/users/${userId}/status`, {
      method: 'PATCH',
      headers: project.headers,
      body: { isActive },
    });

  const extractPasswordFromHtml = (html) => {
    const match = html.match(/<code[^>]*>([^<]+)<\/code>/);
    assert.ok(match, 'el correo debe contener la contraseña temporal');
    return match[1];
  };

  test('por defecto el aprovisionamiento está desactivado → 403 PROVISIONING_DISABLED', async () => {
    const res = await provision(closedProject, { email: `bloqueado-${uid()}@test.local` });
    assert.equal(res.status, 403);
    assert.equal(res.body.code, 'PROVISIONING_DISABLED');
    assert.equal(sentEmails.length, 0);
  });

  test('provision genera contraseña temporal, envía correo de bienvenida y permite iniciar sesión', async () => {
    const email = `duena-${uid()}@estetica.test`;
    const res = await provision(P, {
      email,
      name: 'María López',
      role: 'studio_owner',
      loginUrl: 'https://mistudio.test/glamour/login',
    });

    assert.equal(res.status, 201);
    assert.equal(res.body.emailSent, true);
    assert.equal(res.body.temporaryPassword, undefined, 'no debe devolver la clave en texto plano cuando se envía por correo');
    assert.equal(res.body.user.email, email);
    assert.equal(res.body.user.role, 'studio_owner');
    assert.equal(res.body.user.recommendPasswordChange, true);
    assert.equal(res.body.user.mustChangePassword, false);

    // Correo enviado con saludo, credenciales y botón de acceso
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, email);
    assert.match(sentEmails[0].html, /Hola Mar/);
    assert.match(sentEmails[0].html, /https:\/\/mistudio\.test\/glamour\/login/);

    const tempPassword = extractPasswordFromHtml(sentEmails[0].html);

    // El usuario inicia sesión con la contraseña enviada y recibe recommendPasswordChange: true
    const logged = await login(ctx, P, email, tempPassword);
    assert.equal(logged.status, 200);
    assert.equal(logged.body.user.recommendPasswordChange, true);
    assert.equal(logged.body.user.mustChangePassword, false);

    // Al cambiar su contraseña, la recomendación desaparece
    const changed = await authPost(ctx, P, '/change-password', {
      token: logged.body.token,
      body: { currentPassword: tempPassword, newPassword: 'MiClavePropia123' },
    });
    assert.equal(changed.status, 200);

    const verified = await verifyToken(ctx, P, logged.body.token);
    assert.equal(verified.status, 200);
    assert.equal(verified.body.user.recommendPasswordChange, false);
  });

  test('passwordChangeMode: "required" obliga a cambiar la contraseña en el primer acceso', async () => {
    const email = `req-${uid()}@estetica.test`;
    const res = await provision(P, { email, passwordChangeMode: 'required' });
    assert.equal(res.status, 201);
    assert.equal(res.body.user.mustChangePassword, true);
    assert.equal(res.body.user.recommendPasswordChange, false);
  });

  test('Idempotency-Key: reintentar el mismo pago devuelve la misma respuesta sin duplicar usuario ni correo', async () => {
    const email = `pago-${uid()}@estetica.test`;
    const key = `mp-payment-${uid()}`;
    const body = { email, name: 'Ana', role: 'studio_owner' };

    const first = await provision(P, body, { 'Idempotency-Key': key });
    assert.equal(first.status, 201);
    assert.equal(sentEmails.length, 1);

    const replay = await provision(P, body, { 'Idempotency-Key': key });
    assert.equal(replay.status, 201);
    assert.equal(replay.headers['x-idempotent-replayed'], 'true');
    assert.deepEqual(replay.body, first.body);
    assert.equal(sentEmails.length, 1, 'NO debe enviar un segundo correo en el reintento');

    // Misma clave con datos distintos → 422 IDEMPOTENCY_CONFLICT
    const conflict = await provision(P, { email: `otro-${uid()}@estetica.test` }, { 'Idempotency-Key': key });
    assert.equal(conflict.status, 422);
    assert.equal(conflict.body.code, 'IDEMPOTENCY_CONFLICT');
  });

  test('si falla el envío de correo, revierte el usuario para que el webhook pueda reintentar limpio', async () => {
    const email = `smtp-fail-${uid()}@estetica.test`;
    const key = `mp-retry-${uid()}`;

    setMailSender(async () => {
      throw new Error('SMTP caído');
    });

    const failed = await provision(P, { email }, { 'Idempotency-Key': key });
    assert.equal(failed.status, 502);
    assert.equal(failed.body.code, 'EMAIL_DELIVERY_FAILED');

    // El usuario no quedó a medias en la base de datos
    const orphan = await ctx.prisma.user.findFirst({ where: { projectId: P.id, email } });
    assert.equal(orphan, null);

    // Al recuperarse SMTP, el reintento con la misma Idempotency-Key funciona
    setMailSender(async (mail) => {
      sentEmails.push(mail);
    });
    const ok = await provision(P, { email }, { 'Idempotency-Key': key });
    assert.equal(ok.status, 201);
    assert.equal(sentEmails.length, 1);
  });

  test('sendEmail: false no envía correo, devuelve la clave una vez y NO la guarda en IdempotencyRecord', async () => {
    const email = `no-mail-${uid()}@estetica.test`;
    const key = `no-mail-${uid()}`;
    const res = await provision(P, { email, sendEmail: false }, { 'Idempotency-Key': key });
    assert.equal(res.status, 201);
    assert.equal(res.body.emailSent, false);
    assert.equal(typeof res.body.temporaryPassword, 'string');
    assert.equal(sentEmails.length, 0);

    // La contraseña temporal no se persiste en IdempotencyRecord
    const record = await ctx.prisma.idempotencyRecord.findUnique({ where: { projectId_key: { projectId: P.id, key } } });
    assert.ok(record);
    assert.ok(!record.responseBody.includes(res.body.temporaryPassword));
    assert.ok(!record.responseBody.includes('temporaryPassword'));

    // Y funciona para iniciar sesión
    assert.equal((await login(ctx, P, email, res.body.temporaryPassword)).status, 200);
  });

  test('rechaza roles inexistentes en el proyecto', async () => {
    const res = await provision(P, { email: `rol-${uid()}@estetica.test`, role: 'super_dios' });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'INVALID_ROLE');
  });

  test('PATCH /users/:userId/status suspende (revoca sesiones) y reactiva acceso; aislado entre proyectos', async () => {
    const email = `sus-${uid()}@estetica.test`;
    const created = await provision(P, { email });
    const tempPassword = extractPasswordFromHtml(sentEmails[0].html);
    const session = (await login(ctx, P, email, tempPassword)).body;
    assert.equal((await verifyToken(ctx, P, session.token)).status, 200);

    // Otro proyecto NO puede suspender a un usuario de P
    const cross = await setStatus(otherProject, created.body.user.id, false);
    assert.equal(cross.status, 404);
    assert.equal(cross.body.code, 'USER_NOT_FOUND');

    // Suspender desde P revoca sesiones y bloquea el login
    const suspended = await setStatus(P, created.body.user.id, false);
    assert.equal(suspended.status, 200);
    assert.equal(suspended.body.user.isActive, false);
    assert.equal((await verifyToken(ctx, P, session.token)).status, 401);
    assert.equal((await login(ctx, P, email, tempPassword)).status, 401);

    // Reactivar devuelve el acceso
    const reactivated = await setStatus(P, created.body.user.id, true);
    assert.equal(reactivated.status, 200);
    assert.equal(reactivated.body.user.isActive, true);
    assert.equal((await login(ctx, P, email, tempPassword)).status, 200);
  });

  test('correo oficial y SMTP propio por proyecto: cifra smtpPass en BD, no la expone y envía desde el correo oficial', async () => {
    const custom = await createProject(ctx, admin, {
      name: 'MiStudio Oficial',
      allowApiProvisioning: true,
      mailFromName: 'MiStudio',
      mailFromEmail: 'contacto@mistudio.com',
      smtpHost: 'smtp.hostinger.com',
      smtpPort: 465,
      smtpUser: 'contacto@mistudio.com',
      smtpPass: 'ClaveSmtpMuySecreta!',
    });

    // En la BD está cifrada (nunca en texto plano)
    const row = await ctx.prisma.project.findUnique({ where: { id: custom.id } });
    assert.ok(row.smtpPassEnc.startsWith('v1:'));
    assert.ok(!row.smtpPassEnc.includes('ClaveSmtpMuySecreta'));

    // GET en el panel nunca expone smtpPassEnc ni la contraseña
    const detail = await ctx.request(`/api/admin/projects/${custom.id}`, { cookie: admin.cookie });
    assert.equal(detail.status, 200);
    assert.equal(detail.body.project.hasSmtpPassword, true);
    assert.equal(detail.body.project.mailFromEmail, 'contacto@mistudio.com');
    const serialized = JSON.stringify(detail.body);
    assert.ok(!serialized.includes('smtpPassEnc'));
    assert.ok(!serialized.includes('ClaveSmtpMuySecreta'));

    // Al aprovisionar un usuario, el correo sale desde "MiStudio" <contacto@mistudio.com> usando el SMTP del proyecto
    const dest = `leandro-${uid()}@gmail.com`;
    const res = await provision(custom, { email: dest, name: 'Leandro' });
    assert.equal(res.status, 201);
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].from, '"MiStudio" <contacto@mistudio.com>');
    assert.equal(sentEmails[0].to, dest);
    assert.equal(sentEmails[0].smtpSource, 'project');
    assert.equal(sentEmails[0].smtpHost, 'smtp.hostinger.com');
    assert.equal(sentEmails[0].smtpPort, 465);

    // Probar correo desde el panel usa esa misma configuración
    const testRes = await ctx.request(`/api/admin/projects/${custom.id}/test-email`, {
      method: 'POST',
      cookie: admin.cookie,
      body: { to: 'prueba@gmail.com' },
    });
    assert.equal(testRes.status, 200);
    assert.equal(sentEmails.length, 2);
    assert.equal(sentEmails[1].from, '"MiStudio" <contacto@mistudio.com>');
    assert.equal(sentEmails[1].to, 'prueba@gmail.com');

    // Borrar smtpHost limpia también las credenciales SMTP propias y vuelve al SMTP global
    await ctx.request(`/api/admin/projects/${custom.id}`, {
      method: 'PATCH',
      cookie: admin.cookie,
      body: { smtpHost: '' },
    });
    const cleared = await ctx.prisma.project.findUnique({ where: { id: custom.id } });
    assert.equal(cleared.smtpHost, null);
    assert.equal(cleared.smtpPassEnc, null);
    assert.equal(cleared.mailFromEmail, 'contacto@mistudio.com'); // el correo oficial se conserva (sirve con Resend/Brevo global)
  });

  test('la contraseña temporal generada expira a las 24 horas (403 TEMP_PASSWORD_EXPIRED) y se limpia al cambiarla', async () => {
    const email = `exp-${uid()}@estetica.test`;
    const created = await provision(P, { email, name: 'Laura' });
    assert.equal(created.status, 201);
    assert.ok(created.body.user.tempPasswordExpiresAt, 'debe devolver tempPasswordExpiresAt');

    const hoursLeft = (new Date(created.body.user.tempPasswordExpiresAt).getTime() - Date.now()) / (60 * 60 * 1000);
    assert.ok(hoursLeft > 23.8 && hoursLeft <= 24.1, `vigencia inesperada: ${hoursLeft}h`);
    assert.match(sentEmails[0].html, /24 horas/);

    const tempPassword = extractPasswordFromHtml(sentEmails[0].html);
    // Antes de vencer entra normalmente
    assert.equal((await login(ctx, P, email, tempPassword)).status, 200);

    // Simulamos que ya pasaron 24 horas
    await ctx.prisma.user.update({
      where: { id: created.body.user.id },
      data: { tempPasswordExpiresAt: new Date(Date.now() - 1000) },
    });

    // Con contraseña incorrecta sigue devolviendo 401 genérico (no revela que venció)
    const wrong = await login(ctx, P, email, 'Incorrecta123');
    assert.equal(wrong.status, 401);
    assert.equal(wrong.body.code, 'INVALID_CREDENTIALS');

    // Con la temporal correcta vencida devuelve 403 TEMP_PASSWORD_EXPIRED
    const expired = await login(ctx, P, email, tempPassword);
    assert.equal(expired.status, 403);
    assert.equal(expired.body.code, 'TEMP_PASSWORD_EXPIRED');

    // Al cambiar la contraseña desde admin (o reset), se limpia el vencimiento y vuelve a entrar
    const resetByAdmin = await ctx.request(`/api/admin/projects/${P.id}/users/${created.body.user.id}`, {
      method: 'PATCH',
      cookie: admin.cookie,
      body: { password: 'NuevaClaveSegura123' },
    });
    assert.equal(resetByAdmin.status, 200);
    assert.equal(resetByAdmin.body.user.tempPasswordExpiresAt, null);
    assert.equal((await login(ctx, P, email, 'NuevaClaveSegura123')).status, 200);
  });
});
