import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, loginAsAdmin, createProject, createUser, login, verifyToken, uid } from '../helpers.js';

// Por defecto: 3 intentos fallidos → bloqueo de 15 minutos (LOCKOUT_MAX_ATTEMPTS / LOCKOUT_MINUTES)
const MAX_ATTEMPTS = 3;

describe('bloqueo temporal de cuenta por intentos fallidos', () => {
  let ctx, admin, A, B;

  before(async () => {
    ctx = await startTestServer();
    admin = await loginAsAdmin(ctx);
    A = await createProject(ctx, admin);
    B = await createProject(ctx, admin);
  });
  after(() => ctx.cleanup());

  const newUser = (project = A, username = `u-${uid()}`) =>
    createUser(ctx, admin, project, { username, password: 'ClaveCorrecta123' });
  const fail = async (project, username, times) => {
    let last;
    for (let i = 0; i < times; i += 1) {
      last = await login(ctx, project, username, 'incorrecta');
      assert.ok([401, 429].includes(last.status), `status inesperado: ${last.status}`);
    }
    return last;
  };
  const dbUser = (id) => ctx.prisma.user.findUnique({ where: { id } });

  test('cada fallo suma al contador y un login correcto lo reinicia', async () => {
    const u = await newUser();
    await fail(A, u.username, MAX_ATTEMPTS - 2);
    assert.equal((await dbUser(u.id)).failedLoginCount, MAX_ATTEMPTS - 2);

    assert.equal((await login(ctx, A, u.username, u.password)).status, 200);
    const row = await dbUser(u.id);
    assert.equal(row.failedLoginCount, 0);
    assert.equal(row.lockedUntil, null);
  });

  test(`tras ${MAX_ATTEMPTS} fallos la cuenta se BLOQUEA: ni la contraseña correcta entra`, async () => {
    const u = await newUser();
    await fail(A, u.username, MAX_ATTEMPTS);

    const row = await dbUser(u.id);
    assert.ok(row.lockedUntil && row.lockedUntil > new Date(), 'lockedUntil debe estar en el futuro');
    const minutes = (row.lockedUntil.getTime() - Date.now()) / 60000;
    assert.ok(minutes > 14 && minutes <= 15, `bloqueo inesperado: ${minutes} min`);

    const withCorrect = await login(ctx, A, u.username, u.password);
    assert.equal(withCorrect.status, 429);
    assert.equal(withCorrect.body.code, 'ACCOUNT_LOCKED');
    assert.match(withCorrect.body.error, /espera \d+ minuto/i);
  });

  test('estando bloqueada, informa claramente los minutos de espera restantes', async () => {
    const u = await newUser();
    const trigger = await fail(A, u.username, MAX_ATTEMPTS);
    assert.equal(trigger.status, 429);
    assert.equal(trigger.body.code, 'ACCOUNT_LOCKED');
    assert.match(trigger.body.error, /15 minutos/);

    const locked = await login(ctx, A, u.username, u.password);
    assert.equal(locked.status, 429);
    assert.equal(locked.body.code, 'ACCOUNT_LOCKED');
    assert.match(locked.body.error, /espera \d+ minuto/i);
  });

  test('el bloqueo queda en la auditoría (ACCOUNT_LOCKED y LOGIN_BLOCKED)', async () => {
    const u = await newUser();
    await fail(A, u.username, MAX_ATTEMPTS);
    await login(ctx, A, u.username, u.password);
    const events = (await ctx.prisma.auditLog.findMany({ where: { projectId: A.id, userId: u.id } })).map((e) => e.event);
    assert.ok(events.includes('ACCOUNT_LOCKED'));
    assert.ok(events.includes('LOGIN_BLOCKED'));
  });

  test('el bloqueo expira solo cuando pasa el tiempo', async () => {
    const u = await newUser();
    await fail(A, u.username, MAX_ATTEMPTS);
    await ctx.prisma.user.update({ where: { id: u.id }, data: { lockedUntil: new Date(Date.now() - 1000) } });
    const res = await login(ctx, A, u.username, u.password);
    assert.equal(res.status, 200);
    assert.equal((await dbUser(u.id)).lockedUntil, null);
  });

  test('el administrador puede DESBLOQUEAR la cuenta desde el panel', async () => {
    const u = await newUser();
    await fail(A, u.username, MAX_ATTEMPTS);
    assert.equal((await login(ctx, A, u.username, u.password)).status, 429);

    const res = await ctx.request(`/api/admin/projects/${A.id}/users/${u.id}/unlock`, { method: 'POST', cookie: admin.cookie });
    assert.equal(res.status, 200);
    assert.equal((await login(ctx, A, u.username, u.password)).status, 200);
  });

  test('el bloqueo es por cuenta: no afecta a otros usuarios ni a otros proyectos', async () => {
    const victim = await newUser(A, 'compartido-lock');
    const other = await newUser(A);
    const sameNameInB = await newUser(B, 'compartido-lock');
    await fail(A, victim.username, MAX_ATTEMPTS);

    assert.equal((await login(ctx, A, victim.username, victim.password)).status, 429); // bloqueado
    assert.equal((await login(ctx, A, other.username, other.password)).status, 200); // otro usuario
    assert.equal((await login(ctx, B, sameNameInB.username, sameNameInB.password)).status, 200); // otro proyecto
  });

  test('bloquear una cuenta NO cierra sesiones ya abiertas, pero impide abrir nuevas', async () => {
    const u = await newUser();
    const open = (await login(ctx, A, u.username, u.password)).body;
    await fail(A, u.username, MAX_ATTEMPTS);
    assert.equal((await verifyToken(ctx, A, open.token)).status, 200);
    assert.equal((await login(ctx, A, u.username, u.password)).status, 429);
  });

  test('cambiar la contraseña desde el panel desbloquea la cuenta', async () => {
    const u = await newUser();
    await fail(A, u.username, MAX_ATTEMPTS);
    const res = await ctx.request(`/api/admin/projects/${A.id}/users/${u.id}`, { method: 'PATCH', cookie: admin.cookie, body: { password: 'ClaveNueva456' } });
    assert.equal(res.status, 200);
    assert.equal((await login(ctx, A, u.username, 'ClaveNueva456')).status, 200);
  });

  test('un usuario desactivado no suma intentos fallidos ni se bloquea', async () => {
    const u = await newUser();
    await ctx.request(`/api/admin/projects/${A.id}/users/${u.id}`, { method: 'PATCH', cookie: admin.cookie, body: { isActive: false } });
    await fail(A, u.username, 2);
    assert.equal((await dbUser(u.id)).failedLoginCount, 0);
  });
});
