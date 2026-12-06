// Uso: npm run create-admin -- admin@correo.com MiContraseñaSegura
import prisma from '../src/lib/prisma.js';
import { hashPassword } from '../src/lib/password.js';

const email = process.argv[2]?.trim().toLowerCase();
const password = process.argv[3];

if (!email || !password) {
  console.log('Uso: npm run create-admin -- <correo> <contraseña>');
  process.exit(1);
}
if (password.length < 10) {
  console.log('La contraseña del administrador debe tener al menos 10 caracteres.');
  process.exit(1);
}

try {
  const admin = await prisma.adminUser.create({
    data: { email, passwordHash: await hashPassword(password) },
  });
  console.log(`Administrador creado: ${admin.email}`);
} catch (error) {
  if (error.code === 'P2002') console.log('Ese administrador ya existe.');
  else console.error('Error al crear administrador:', error);
} finally {
  await prisma.$disconnect();
}
