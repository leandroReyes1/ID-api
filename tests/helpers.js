// Utilidades compartidas por las pruebas de integración.
// IMPORTANTE: este archivo fija las variables de entorno ANTES de cargar la aplicación,
// y rechaza cualquier base de datos que no tenga "test" en su nombre.

import crypto from 'crypto';
import http from 'http';
import { once } from 'events';
import assert from 'node:assert/strict';

const TEST_DB_URL = process.env.TEST_DATABASE_URL || 'mysql://auth_user:auth_password@127.0.0.1:3307/auth_central_test';
const dbName = new URL(TEST_DB_URL).pathname.slice(1);
if (!dbName.includes('test')) {
  throw new Error(`Las pruebas solo pueden usar una base con "test" en el nombre (recibido: "${dbName}")`);
}

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = TEST_DB_URL;
process.env.ADMIN_JWT_SECRET = 'test-admin-jwt-secret-only-for-tests';
process.env.SECRETS_KEY = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
process.env.LOG_LEVEL = 'silent';
// Las pruebas hacen muchas operaciones seguidas con los mismos proyectos: se suben los límites de tasa
// para que no interfieran. La suite de rate limit (ratelimit.test.js) conserva los valores reales.
if (!process.env.TEST_KEEP_DEFAULT_LIMITS) {
  process.env.RATE_LIMIT_LOGIN_FAILURES = '100000';
  process.env.RATE_LIMIT_RESET = '100000';
  process.env.RATE_LIMIT_ADMIN_LOGIN_FAILURES = '100000';
  process.env.RATE_LIMIT_API_PER_MINUTE = '100000';
}
// Sin SMTP: las pruebas nunca deben enviar correos reales (aunque exista un .env con SMTP)
process.env.SMTP_HOST = '';
process.env.SMTP_USER = '';
process.env.SMTP_PASS = '';

export const uid = () => crypto.randomBytes(4).toString('hex');

const rawRequest = (base, path, { method = 'GET', headers = {}, body } = {}) =>
  new Promise((resolve, reject) => {
    const url = new URL(path, base);
    // Si `body` ya es texto se envía tal cual (sirve para probar JSON roto); si no, se serializa
    const payload = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        agent: false, // sin keep-alive: el servidor puede cerrarse limpiamente
        headers: {
          ...(payload && { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }),
          ...headers,
        },
      },
      (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          let json = null;
          try {
            json = JSON.parse(data);
          } catch {
            /* respuesta no JSON */
          }
          resolve({ status: res.statusCode, body: json, text: data, headers: res.headers });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });

// Arranca la API en un puerto libre y devuelve utilidades para probarla
export async function startTestServer() {
  const { createApp } = await import('../src/app.js');
  const prisma = (await import('../src/lib/prisma.js')).default;

  const server = createApp().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;

  const tracked = { projectIds: [], adminEmails: [] };

  const request = (path, { cookie, headers = {}, ...rest } = {}) =>
    rawRequest(base, path, { ...rest, headers: { ...(cookie && { Cookie: cookie }), ...headers } });

  const cleanup = async () => {
    // Borrar proyectos elimina en cascada usuarios, roles, orígenes, sesiones y auditoría
    if (tracked.projectIds.length) await prisma.project.deleteMany({ where: { id: { in: tracked.projectIds } } });
    if (tracked.adminEmails.length) await prisma.adminUser.deleteMany({ where: { email: { in: tracked.adminEmails } } });
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    await prisma.$disconnect();
  };

  return { base, request, prisma, tracked, cleanup };
}

// Crea un administrador y devuelve su cookie de sesión
export async function loginAsAdmin(ctx, password = 'AdminPassword123') {
  const { hashPassword } = await import('../src/lib/password.js');
  const email = `admin-${uid()}@test.local`;
  await ctx.prisma.adminUser.create({ data: { email, passwordHash: await hashPassword(password) } });
  ctx.tracked.adminEmails.push(email);

  const res = await ctx.request('/api/admin/login', { method: 'POST', body: { email, password } });
  assert.equal(res.status, 200, `login de administrador falló: ${res.text}`);
  const cookie = res.headers['set-cookie'][0].split(';')[0];
  return { email, password, cookie };
}

// Crea un proyecto desde la API del panel. Devuelve credenciales listas para usar.
export async function createProject(ctx, admin, overrides = {}) {
  const res = await ctx.request('/api/admin/projects', {
    method: 'POST',
    cookie: admin.cookie,
    body: {
      name: `Proyecto ${uid()}`,
      roles: ['ADMIN', 'EDITOR'],
      origins: [{ url: 'http://localhost:3000', environment: 'development' }],
      ...overrides,
    },
  });
  assert.equal(res.status, 201, `crear proyecto falló: ${res.text}`);
  ctx.tracked.projectIds.push(res.body.project.id);
  const { clientId, clientSecret } = res.body;
  return {
    id: res.body.project.id,
    clientId,
    clientSecret,
    headers: { 'X-Client-Id': clientId, 'X-Client-Secret': clientSecret },
  };
}

// Crea un usuario desde la API del panel
export async function createUser(ctx, admin, project, { roleName, ...data } = {}) {
  let roleId = null;
  if (roleName) {
    const detail = await ctx.request(`/api/admin/projects/${project.id}`, { cookie: admin.cookie });
    roleId = detail.body.project.roles.find((r) => r.name === roleName)?.id ?? null;
  }
  const user = { username: `user-${uid()}`, password: 'ClaveSegura123', ...data };
  const res = await ctx.request(`/api/admin/projects/${project.id}/users`, {
    method: 'POST',
    cookie: admin.cookie,
    body: { ...user, roleId },
  });
  assert.equal(res.status, 201, `crear usuario falló: ${res.text}`);
  return { ...user, id: res.body.user.id };
}

export const login = (ctx, project, identifier, password, extra = {}) =>
  ctx.request('/api/v1/auth/login', { method: 'POST', headers: { ...project.headers, ...extra }, body: { identifier, password } });

export const authPost = (ctx, project, path, { token, body, headers } = {}) =>
  ctx.request(`/api/v1/auth${path}`, {
    method: 'POST',
    headers: { ...project.headers, ...(token && { Authorization: `Bearer ${token}` }), ...headers },
    body: body ?? {},
  });

export const verifyToken = (ctx, project, token) => authPost(ctx, project, '/verify', { token });
