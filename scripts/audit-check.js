// Auditoría de dependencias de PRODUCCIÓN con lista de excepciones documentadas.
//
//   npm run audit
//
// Falla (código 1) si hay algún hallazgo alto/crítico que NO esté en audit-allowlist.json
// o cuya excepción ya haya caducado. Así cualquier vulnerabilidad nueva rompe el CI,
// mientras que las conocidas y evaluadas quedan registradas con su motivo y fecha de revisión.
import { spawnSync } from 'child_process';
import fs from 'fs';

const allowlist = JSON.parse(fs.readFileSync(new URL('../audit-allowlist.json', import.meta.url), 'utf8'));

const run = spawnSync('npm', ['audit', '--omit=dev', '--json'], { shell: true, encoding: 'utf8', maxBuffer: 50 * 1024 * 1024 });
let report;
try {
  report = JSON.parse(run.stdout);
} catch {
  console.error('No se pudo interpretar la salida de `npm audit` (¿sin conexión al registro de npm?).');
  console.error(run.stderr || run.stdout);
  process.exit(2);
}
if (report.error) {
  console.error(`npm audit falló: ${report.error.summary || report.error.code}`);
  process.exit(2);
}

// Un "advisory" es un aviso concreto (GHSA-...). Los paquetes intermedios solo apuntan a otros.
const advisories = new Map();
for (const [pkg, vuln] of Object.entries(report.vulnerabilities ?? {})) {
  for (const via of vuln.via) {
    if (typeof via === 'object' && via.url) advisories.set(via.url, { pkg: via.name ?? pkg, title: via.title, severity: via.severity });
  }
}

const now = new Date();
const failing = [];
const accepted = [];
for (const [url, adv] of advisories) {
  if (!['high', 'critical'].includes(adv.severity)) continue;
  const entry = allowlist.find((e) => e.advisory === url);
  if (entry && new Date(entry.expires) > now) accepted.push({ url, adv, entry });
  else failing.push({ url, adv, expired: Boolean(entry) });
}

for (const { url, adv, entry } of accepted) {
  console.log(`ACEPTADO  [${adv.severity}] ${adv.pkg}: ${adv.title}\n          ${url}\n          Motivo: ${entry.reason}\n          Revisar antes de: ${entry.expires}`);
}
for (const { url, adv, expired } of failing) {
  console.error(`FALLA     [${adv.severity}] ${adv.pkg}: ${adv.title}\n          ${url}${expired ? '\n          (la excepción caducó: vuelve a evaluarla)' : ''}`);
}

const total = report.metadata?.vulnerabilities?.total ?? 0;
console.log(`\nProducción: ${total} paquetes afectados · ${accepted.length} avisos aceptados · ${failing.length} sin resolver`);
process.exit(failing.length ? 1 : 0);
