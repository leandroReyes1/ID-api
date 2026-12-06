// Comprueba que el servicio responde. Sale con código 0 si está sano y 1 si no.
// Sirve para Docker HEALTHCHECK, cron o monitores:  npm run healthcheck
// Uso: node scripts/healthcheck.js [url]   (por defecto http://127.0.0.1:$PORT/api/health)
import 'dotenv/config';

const url = process.argv[2] || `http://127.0.0.1:${process.env.PORT || 5001}/api/health`;

try {
  const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
  const body = await res.json().catch(() => ({}));
  if (res.ok && body.status === 'OK') {
    console.log(`OK ${url} (db: ${body.db}, uptime: ${body.uptimeSeconds}s)`);
    process.exit(0);
  }
  console.error(`FALLO ${url} → HTTP ${res.status} ${JSON.stringify(body)}`);
} catch (error) {
  console.error(`FALLO ${url} → ${error.message}`);
}
process.exit(1);
