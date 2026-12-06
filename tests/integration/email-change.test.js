import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, loginAsAdmin, createProject, createUser, login, authPost, uid } from '../helpers.js';

describe('cambio de correo con código de verificación OTP (6 dígitos)', () => {
  let ctx, admin, A, setMailSender;
  const sent = [];

  before(async () => {
    ctx = await startTestServer();
    ({ setMailSender } = await import('../../src/lib/email.js'));
    setMailSender(async (mail) => { sent.push(mail); });
    admin = await loginAsAdmin(ctx);
    A = await createProject(ctx, admin);
  });

  after(async () => {
    setMailSender?.(null);
    await ctx.cleanup();
  });

  const extractOtp = (mail) => {
    const match = mail.html.match(/(\d{3})\s+(\d{3})/);
    assert.ok(match, 'debe incluir un código OTP de 6 dígitos en el correo');
    return `${match[1]}${match[2]}`;
  };

  test('usuario de proyecto: solicita código OTP, valida 6 dígitos y actualiza correo', async () => {
    const oldEmail = `old-${uid()}@test.local`;
    const newEmail = `new-${uid()}@test.local`;
    const password = 'ClaveSegura123';
    const u = await createUser(ctx, admin, A, { email: oldEmail, password });

    const { body: logged } = await login(ctx, A, oldEmail, password);
    const token = logged.token;

    // Contraseña incorrecta → 401
    const badPw = await authPost(ctx, A, '/request-email-change', {
      token,
      body: { newEmail, currentPassword: 'incorrecta' },
    });
    assert.equal(badPw.status, 401);
    assert.equal(badPw.body.code, 'INVALID_CREDENTIALS');

    // Solicitud válida → envía código OTP al nuevo correo
    sent.length = 0;
    const reqRes = await authPost(ctx, A, '/request-email-change', {
      token,
      body: { newEmail, currentPassword: password },
    });
    assert.equal(reqRes.status, 200);
    assert.equal(reqRes.body.pendingEmail, newEmail);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, newEmail);

    const otp = extractOtp(sent[0]);

    // Código incorrecto → 400 INVALID_EMAIL_CODE
    const wrong = await authPost(ctx, A, '/confirm-email-change', {
      token,
      body: { code: '000000' === otp ? '999999' : '000000' },
    });
    assert.equal(wrong.status, 400);
    assert.equal(wrong.body.code, 'INVALID_EMAIL_CODE');

    // Código válido (incluso con espacio en medio) → actualiza correo y username
    const ok = await authPost(ctx, A, '/confirm-email-change', {
      token,
      body: { code: `${otp.slice(0, 3)} ${otp.slice(3)}` },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.user.email, newEmail);
    assert.equal(ok.body.user.username, newEmail);

    // Ya entra con el nuevo correo y no con el anterior
    assert.equal((await login(ctx, A, newEmail, password)).status, 200);
    assert.equal((await login(ctx, A, oldEmail, password)).status, 401);

    const events = (await ctx.prisma.auditLog.findMany({ where: { projectId: A.id, userId: u.id } })).map((e) => e.event);
    assert.ok(events.includes('EMAIL_CHANGE_REQUESTED'));
    assert.ok(events.includes('EMAIL_CHANGED'));
  });

  test('usuario de proyecto: tras 3 intentos fallidos del código OTP se invalida y exige pedir uno nuevo', async () => {
    const email = `otp3-${uid()}@test.local`;
    const newEmail = `otp3-new-${uid()}@test.local`;
    const password = 'ClaveSegura123';
    await createUser(ctx, admin, A, { email, password });

    const { body: logged } = await login(ctx, A, email, password);
    const token = logged.token;

    sent.length = 0;
    const reqRes = await authPost(ctx, A, '/request-email-change', {
      token,
      body: { newEmail, currentPassword: password },
    });
    assert.equal(reqRes.status, 200);
    const otp = extractOtp(sent[0]);
    const wrongCode = otp === '111111' ? '222222' : '111111';

    assert.equal((await authPost(ctx, A, '/confirm-email-change', { token, body: { code: wrongCode } })).body.code, 'INVALID_EMAIL_CODE');
    assert.equal((await authPost(ctx, A, '/confirm-email-change', { token, body: { code: wrongCode } })).body.code, 'INVALID_EMAIL_CODE');
    const third = await authPost(ctx, A, '/confirm-email-change', { token, body: { code: wrongCode } });
    assert.equal(third.status, 400);
    assert.equal(third.body.code, 'EMAIL_CODE_EXHAUSTED');

    // Incluso con el código original ya fue invalidado
    const afterExhausted = await authPost(ctx, A, '/confirm-email-change', { token, body: { code: otp } });
    assert.equal(afterExhausted.status, 400);
    assert.equal(afterExhausted.body.code, 'INVALID_EMAIL_CODE');
  });

  test('administrador del panel ID: cambia su propio correo con código OTP de 6 dígitos', async () => {
    const own = await loginAsAdmin(ctx, 'ClaveAdmin1234');
    const newAdminEmail = `admin-new-${uid()}@test.local`;
    ctx.tracked.adminEmails.push(newAdminEmail);

    sent.length = 0;
    const reqRes = await ctx.request('/api/admin/request-email-change', {
      method: 'POST',
      cookie: own.cookie,
      body: { newEmail: newAdminEmail, currentPassword: own.password },
    });
    assert.equal(reqRes.status, 200);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, newAdminEmail);

    const otp = extractOtp(sent[0]);
    const ok = await ctx.request('/api/admin/confirm-email-change', {
      method: 'POST',
      cookie: own.cookie,
      body: { code: otp },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.admin.email, newAdminEmail);
    assert.equal(ok.body.admin.pendingEmail, null);

    // Ya inicia sesión en el panel con el nuevo correo
    const relogin = await ctx.request('/api/admin/login', {
      method: 'POST',
      body: { email: newAdminEmail, password: own.password },
    });
    assert.equal(relogin.status, 200);
  });

  test('correo de recuperación: se guarda al aprovisionar, se actualiza y sirve para recuperar clave o cambiar correo', async () => {
    const P = await createProject(ctx, admin, {
      allowApiProvisioning: true,
      resetUrl: 'https://mistudio.example/reset-password',
    });
    const mainEmail = `main-${uid()}@test.local`;
    const recEmail = `rec-${uid()}@test.local`;
    const nextEmail = `next-${uid()}@test.local`;
    const password = 'ClaveSegura123';

    sent.length = 0;
    const prov = await ctx.request('/api/v1/users/provision', {
      method: 'POST',
      headers: P.headers,
      body: { email: mainEmail, recoveryEmail: recEmail, password, sendEmail: false },
    });
    assert.equal(prov.status, 201);
    assert.equal(prov.body.user.recoveryEmail, recEmail);

    // 1. Olvidé contraseña usando el correo de recuperación (useRecoveryEmail: true)
    sent.length = 0;
    const forgot1 = await authPost(ctx, P, '/forgot-password', {
      body: { email: mainEmail, useRecoveryEmail: true },
    });
    assert.equal(forgot1.status, 200);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, recEmail);

    // 2. Olvidé contraseña escribiendo directamente el correo de recuperación
    sent.length = 0;
    const forgot2 = await authPost(ctx, P, '/forgot-password', {
      body: { email: recEmail },
    });
    assert.equal(forgot2.status, 200);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, recEmail);

    // 3. Cambiar correo enviando el OTP al correo de recuperación (sendTo: 'recovery_email')
    const { body: logged } = await login(ctx, P, mainEmail, password);
    sent.length = 0;
    const reqChange = await authPost(ctx, P, '/request-email-change', {
      token: logged.token,
      body: { newEmail: nextEmail, currentPassword: password, sendTo: 'recovery_email' },
    });
    assert.equal(reqChange.status, 200);
    assert.equal(reqChange.body.sentTo, recEmail);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].to, recEmail);

    const otp = extractOtp(sent[0]);
    const confirmed = await authPost(ctx, P, '/confirm-email-change', {
      token: logged.token,
      body: { code: otp },
    });
    assert.equal(confirmed.status, 200);
    assert.equal(confirmed.body.user.email, nextEmail);

    // 4. Actualizar correo de recuperación desde el perfil autenticado
    const updatedRec = `rec2-${uid()}@test.local`;
    const patchRec = await ctx.request('/api/v1/auth/recovery-email', {
      method: 'PATCH',
      headers: { ...P.headers, Authorization: `Bearer ${logged.token}` },
      body: { recoveryEmail: updatedRec, currentPassword: password },
    });
    assert.equal(patchRec.status, 200);
    assert.equal(patchRec.body.user.recoveryEmail, updatedRec);
  });
});
