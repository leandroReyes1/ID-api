// Genera un secreto aleatorio hexadecimal.
// Uso: npm run gen-secret -- 32   (32 bytes = 64 caracteres; para SECRETS_KEY)
//      npm run gen-secret -- 48   (para ADMIN_JWT_SECRET)
import crypto from 'crypto';

const bytes = Number(process.argv[2]) || 32;
console.log(crypto.randomBytes(bytes).toString('hex'));
