// Prepara la base de datos de PRUEBAS (nunca toca la de desarrollo ni la de producción):
//   1. crea la base `auth_central_test` si no existe
//   2. aplica las migraciones (prisma migrate deploy)
// Se ejecuta automáticamente con `npm test`.

import mariadb from 'mariadb';
import { spawnSync } from 'child_process';

const DEFAULT_URL = 'mysql://auth_user:auth_password@127.0.0.1:3307/auth_central_test';
const url = process.env.TEST_DATABASE_URL || DEFAULT_URL;

const parsed = new URL(url);
const dbName = parsed.pathname.slice(1);
if (!dbName.includes('test')) {
  console.error(`Por seguridad, la base de pruebas debe tener "test" en su nombre (recibido: "${dbName}").`);
  process.exit(1);
}

try {
  const conn = await mariadb.createConnection({
    host: parsed.hostname,
    port: Number(parsed.port) || 3306,
    user: decodeURIComponent(parsed.username),
    password: decodeURIComponent(parsed.password),
  });
  await conn.query(`CREATE DATABASE IF NOT EXISTS \`${dbName}\``);
  await conn.end();
} catch (error) {
  console.error(`No se pudo preparar la base de pruebas "${dbName}": ${error.message}`);
  console.error('¿Está MySQL arriba (docker compose up -d) y el usuario tiene permiso para crear bases de datos?');
  process.exit(1);
}

const result = spawnSync('npx', ['prisma', 'migrate', 'deploy'], {
  stdio: 'inherit',
  shell: true,
  env: { ...process.env, DATABASE_URL: url },
});
process.exit(result.status ?? 1);
