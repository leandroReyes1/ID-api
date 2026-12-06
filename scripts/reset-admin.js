// Restablece la contraseña de un administrador del panel (por si la olvidas).
// Uso: npm run reset-admin -- admin@correo.com NuevaClaveLarga123
import prisma from '../src/lib/prisma.js';
import { hashPassword } from '../src/lib/password.js';

const email = process.argv[2]?.trim().toLowerCase();
const password = process.argv[3];

if (!email || !password) {
  console.log('Uso: npm run reset-admin -- <correo> <nueva contraseña>');
  process.exit(1);
}
if (password.length < 10) {
  console.log('La contraseña debe tener al menos 10 caracteres.');
  process.exit(1);
}

try {
  const result = await prisma.adminUser.updateMany({
    where: { email },
    data: { passwordHash: await hashPassword(password) },
  });
  console.log(result.count ? `Contraseña actualizada para ${email}` : 'No existe un administrador con ese correo.');
} catch (error) {
  console.error('Error:', error);
} finally {
  await prisma.$disconnect();
}
