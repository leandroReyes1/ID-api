# Operación de ID (producción)

Guía para dejar el servicio **disponible, respaldado y vigilado** en el VPS.

## 1. Variables de entorno críticas

| Variable | Qué es | Si la pierdes |
|---|---|---|
| `SECRETS_KEY` | Clave maestra (32 bytes hex) que cifra las claves privadas RS256 de los proyectos | No se pueden descifrar las claves guardadas: hay que **rotar las credenciales de todos los proyectos** |
| `ADMIN_JWT_SECRET` | Firma la sesión del panel | Solo se cierran las sesiones del panel |
| `DATABASE_URL` | Conexión a MySQL | — |

- Genera cada una con `npm run gen-secret -- 32` (o `-- 48`) y **guárdalas en un gestor de contraseñas**, fuera del servidor.
- Usa valores **distintos** en desarrollo y producción.
- El respaldo de la base de datos NO contiene `SECRETS_KEY`: guárdala aparte. Sin ella, un respaldo restaurado en otro servidor tendría las claves privadas ilegibles (se arregla rotando credenciales).
- `.env` solo con permisos del dueño: `chmod 600 .env`.

## 2. Respaldos automáticos

Script: [`scripts/backup.sh`](../scripts/backup.sh) → `mysqldump` + gzip + verificación de integridad + rotación (14 días por defecto).

```bash
chmod +x scripts/backup.sh
./scripts/backup.sh                       # prueba manual
crontab -e                                # y agrega (cada día a las 3:00 a. m.):
0 3 * * *  cd /root/AUTH-CENTRAL && ./scripts/backup.sh >> /root/backups/auth-central/backup.log 2>&1
```

- Los archivos quedan en `~/backups/auth-central/` con permisos `600`. Cambia el destino con `BACKUP_DIR=/ruta`.
- Si MySQL corre en Docker: `USE_DOCKER_COMPOSE=1 ./scripts/backup.sh`.
- **Copia los respaldos fuera del servidor** (un respaldo en el mismo disco no sirve si el VPS se pierde). Opciones: los *snapshots* del panel de Hostinger, `rclone` hacia Google Drive/S3, o `scp` a otra máquina.
- En desarrollo (Windows + Docker): `.\scripts\backup.ps1`.

### Restaurar

```bash
# 1. (Recomendado) restaura primero en una base de PRUEBA para verificar el respaldo
mysql -u root -p -e "CREATE DATABASE auth_central_restore"
gunzip -c ~/backups/auth-central/auth_central_auth_central_YYYYMMDD_HHMMSS.sql.gz | mysql -u root -p auth_central_restore
mysql -u root -p auth_central_restore -e "SELECT COUNT(*) FROM Project; SELECT COUNT(*) FROM User;"

# 2. Restauración real (detén la API antes)
pm2 stop auth-central
gunzip -c ARCHIVO.sql.gz | mysql -u root -p auth_central
pm2 start auth-central
```

> **Un respaldo que nunca se ha restaurado no es un respaldo.** Haz una restauración de prueba al menos una vez al mes.

## 3. Monitoreo de disponibilidad

El servicio expone:

| Endpoint | Para qué | Respuesta |
|---|---|---|
| `GET /api/health` (o `/api/health/ready`) | Salud completa: comprueba la **base de datos** | `200 {"status":"OK","db":"up",...}` o `503 {"status":"DEGRADED","db":"down"}` |
| `GET /api/health/live` | Solo comprueba que el proceso responde | `200 {"status":"OK"}` |

**Monitor externo (recomendado):** crea un monitor gratuito en [UptimeRobot](https://uptimerobot.com) o BetterStack.
- URL: `https://auth.tudominio.com/api/health` · intervalo 1–5 min · palabra clave esperada: `"OK"`.
- Alertas por correo/Telegram. Como Auth Central es un punto único de fallo (si cae, ningún proyecto permite iniciar sesión), **este monitor es obligatorio**.

**Dentro del servidor:**
- `npm run healthcheck` → código de salida 0/1 (sirve para cron o scripts).
- Docker: el `Dockerfile` ya incluye `HEALTHCHECK` (marca el contenedor `unhealthy`).
- PM2 reinicia el proceso si se cae: `pm2 start ecosystem.config.cjs && pm2 save && pm2 startup` (para que arranque con el servidor).
- Vigila también disco y memoria (`df -h`, `pm2 monit`), y los certificados HTTPS (Let's Encrypt renueva solo con `certbot renew`).

## 4. Logs estructurados (JSON)

Cada evento es **una línea JSON** en stdout/stderr:

```json
{"time":"2026-11-24T21:00:00.000Z","level":"info","msg":"request","requestId":"…","method":"POST","path":"/api/v1/auth/login","status":200,"durationMs":84.2,"ip":"203.0.113.5","clientId":"mi-proyecto_ab12cd34"}
{"time":"…","level":"warn","msg":"account_locked","projectId":"…","userId":"…"}
{"time":"…","level":"warn","msg":"refresh_token_reuse_detected","projectId":"…","sessionId":"…"}
{"time":"…","level":"error","msg":"unhandled_error","requestId":"…","error":{"name":"…","message":"…"}}
```

- Nunca se registran contraseñas, tokens, cuerpos de petición ni cabeceras; los campos con nombres sensibles se redactan (`[REDACTED]`).
- Cada respuesta lleva `X-Request-Id`; si un usuario reporta un error 500, el cuerpo incluye ese `requestId` para buscarlo en los logs.
- `LOG_LEVEL=debug|info|warn|error|silent` (por defecto `info`).

Consultas útiles (con `jq`):

```bash
pm2 logs auth-central --raw --lines 500 | jq -c 'select(.level=="error")'
pm2 logs auth-central --raw --lines 2000 | jq -c 'select(.msg=="request" and .status>=500)'
pm2 logs auth-central --raw --lines 2000 | jq -c 'select(.msg=="account_locked" or .msg=="refresh_token_reuse_detected")'
```

Rotación de logs de PM2 (para que no llenen el disco): `pm2 install pm2-logrotate`.
Los eventos de seguridad también quedan en la tabla `AuditLog` (pestaña **Auditoría** del panel).

## 5. Despliegue y actualización

```bash
# primera vez
git clone <repo> AUTH-CENTRAL && cd AUTH-CENTRAL
cp .env.example .env && chmod 600 .env     # edita DATABASE_URL, ADMIN_JWT_SECRET, SECRETS_KEY, PUBLIC_API_URL, NODE_ENV=production
npm ci --omit=dev
npx prisma generate
npx prisma migrate deploy
npm run create-admin -- tu@correo.com UnaClaveLarga123
pm2 start ecosystem.config.cjs && pm2 save

# actualizar (SIEMPRE con respaldo antes)
./scripts/backup.sh
git pull
npm ci --omit=dev
npx prisma generate
npx prisma migrate deploy
pm2 reload auth-central
curl -fsS https://auth.tudominio.com/api/health
```

Notas:
- `prisma` está en `devDependencies`; si `npm ci --omit=dev` no lo instala, usa `npm ci` (o `npx prisma@7.10.1 …` con la misma versión fijada).
- La migración `security_hardening` añade tablas/columnas sin borrar datos. Los proyectos existentes reciben sus claves RS256 de forma **automática** en su primera petición; los tokens HS256 antiguos dejan de ser válidos (los usuarios simplemente vuelven a iniciar sesión).
- Con Nginx: reenvía `X-Forwarded-For` (la app usa `trust proxy = 1`), limita el tamaño de cuerpo y fuerza HTTPS.
- Con **más de una instancia** de la API, el rate limit y sus contadores (en memoria) dejarían de ser compartidos: hay que pasarlos a Redis.

## 6. Dependencias y auditoría

- Las versiones están **fijadas exactas** (sin `^`) y `.npmrc` tiene `save-exact=true`; instala siempre con `npm ci`.
- Revisión: `npm run audit` (producción, nivel alto/crítico; también corre en CI). Revisión completa: `npm audit`.
- Actualiza con un ciclo corto: `npm outdated` → subir una dependencia → `npm test` → desplegar. No uses `npm audit fix --force`.

## 7. Checklist de producción

- [ ] `NODE_ENV=production`, HTTPS activo, `PUBLIC_API_URL` con `https://`
- [ ] `SECRETS_KEY` y `ADMIN_JWT_SECRET` propios y guardados en un gestor de contraseñas
- [ ] `chmod 600 .env`; puerto 3306 de MySQL cerrado al exterior
- [ ] Respaldo diario en cron **y copia fuera del servidor**; restauración de prueba hecha
- [ ] Monitor externo sobre `/api/health` con alertas
- [ ] PM2 con `startup` y `pm2-logrotate`
- [ ] `npm test` y `npm run audit` en verde antes de cada despliegue
- [ ] Contraseña de administrador larga y única (cámbiala desde **Mi cuenta**)
