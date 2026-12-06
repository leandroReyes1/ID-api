# ID

API centralizada de autenticación y gestión de usuarios **multi-proyecto**. Un solo servicio en tu VPS (`https://id.leanjr.tech`); cada proyecto (con su propio dominio) se registra en el panel y se conecta con 3 variables.

## Cómo funciona

```
Navegador ─► Backend del proyecto ─► ID (VPS)
              (cookies propias)      X-Client-Id + X-Client-Secret
```

- Cada **proyecto** tiene su `clientId`, `clientSecret` y un **par de claves RS256 propio**. Los access tokens se firman con la clave privada del proyecto (guardada **cifrada** en la base de datos) y se pueden validar con su clave pública (**JWKS**).
- Los **usuarios** viven en una sola tabla separada por `projectId` (`@@unique([projectId, username])` y `([projectId, email])`). Una credencial de un proyecto no funciona en otro: el login exige el proyecto y el token solo es válido para su `audience`.
- El login acepta **usuario** (`admin`) o **correo** (`doc@dominio.com`). El correo es opcional.
- **Sesiones**: access token corto (15 min por defecto) + refresh token con **rotación**; las sesiones se pueden **revocar** (logout, logout en todos los dispositivos, desde el panel, al cambiar la contraseña, al rotar credenciales).
- Cada proyecto registra **orígenes** `development` (localhost) o `production` (dominio), activables/desactivables.
- La interfaz de login la pones tú en cada proyecto (plantilla en [auth-client/ui](auth-client/ui)).

## Puesta en marcha (local)

```bash
cp .env.example .env            # edita ADMIN_JWT_SECRET y SECRETS_KEY (npm run gen-secret -- 48 / -- 32)
docker compose up -d            # MySQL local en el puerto 3307 (opcional si ya tienes MySQL)
npm install
npx prisma generate
npx prisma migrate dev          # crea/actualiza las tablas
npm run create-admin -- tu@correo.com UnaClaveLarga123
npm run dev
```

Panel: `http://localhost:5001/admin/`

## Pruebas automáticas

```bash
npm test            # prepara la BD de pruebas (auth_central_test) y corre todo
npm run test:unit   # solo las unitarias (no necesitan base de datos)
```

Usan el ejecutor de pruebas nativo de Node (sin dependencias) y una base **aparte** (`TEST_DATABASE_URL`, su nombre debe contener `test`; nunca tocan la de desarrollo). Cubren: login (usuario/correo), aislamiento entre proyectos, reset de contraseña, refresh tokens con rotación y detección de reuso, revocación de sesiones, bloqueo de cuenta, rate limit, validación y códigos de error, API del panel, JWKS y cifrado de claves. Se ejecutan también en CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

## API para proyectos (`/api/v1/auth`)

Todas exigen las cabeceras `X-Client-Id` y `X-Client-Secret`.

| Método | Ruta | Cuerpo / Cabecera |
|---|---|---|
| POST | `/login` | `{ identifier, password }` → `{ token, refreshToken, expiresIn, sessionHours, user }` |
| POST | `/refresh` | `{ refreshToken }` → tokens nuevos (el refresh token **rota**) |
| POST | `/logout` | `{ refreshToken }` o `Authorization: Bearer` → revoca la sesión |
| POST | `/logout-all` | Bearer → revoca todas las sesiones del usuario |
| POST | `/verify` | Bearer → `{ valid, user }` (comprueba firma **y** que la sesión siga activa) |
| GET | `/me` | Bearer |
| POST | `/change-password` | Bearer + `{ currentPassword, newPassword }` (cierra las demás sesiones) |
| POST | `/forgot-password` | `{ email }` (respuesta genérica siempre) |
| POST | `/reset-password` | `{ token, newPassword }` (cierra todas las sesiones) |
| POST | `/api/v1/users/provision` | Crea usuario tras pago/registro (requiere `allowApiProvisioning`), genera contraseña temporal, envía correo de bienvenida; soporta `Idempotency-Key` |
| PATCH | `/api/v1/users/:userId/status` | `{ isActive }` — suspende (revoca sesiones) o reactiva el acceso de un usuario |
| GET | `/api/v1/jwks/:clientId` | Público: claves públicas para validar access tokens sin llamar a la API |

**Errores**: siempre `{ "error": "texto legible", "code": "CODIGO_ESTABLE", "details"?: [...] }`. Códigos: `VALIDATION_ERROR`, `INVALID_CREDENTIALS`, `INVALID_CLIENT`, `CLIENT_REQUIRED`, `PROJECT_DISABLED`, `ORIGIN_NOT_ALLOWED`, `INVALID_TOKEN`, `TOKEN_EXPIRED`, `INVALID_REFRESH_TOKEN`, `REFRESH_REUSE_DETECTED`, `PASSWORD_POLICY`, `RESET_TOKEN_INVALID`, `RATE_LIMITED`, `DUPLICATE`, `INTERNAL_ERROR`…

Para clientes que no sean Node, basta con replicar estas llamadas HTTP.

## Conectar un proyecto

1. En el panel: **Nuevo proyecto** → nombre, cliente, orígenes, URL de reset, roles. Copia el bloque `.env` que muestra (el secreto solo se ve una vez).
2. Copia la carpeta [auth-client](auth-client) al proyecto y pega ese `.env`.
3. En el backend del proyecto (Express):

```js
import { createAuthClient } from './auth-client/index.js';
const auth = createAuthClient();
app.use(express.json());
app.use('/auth', auth.router(express));
app.get('/panel', auth.requireAuth, auth.requireRole('ADMIN'), (req, res) => { /* req.user */ });
```

`requireAuth` renueva la sesión solo (con el refresh token) cuando el access token vence.

4. Copia las páginas de `auth-client/ui` y ajusta `theme.css` (colores, logo).
5. Crea los usuarios desde el panel.

## Seguridad incluida

- Contraseñas con bcrypt; `clientSecret` guardado solo como hash SHA-256; tokens de reset hasheados y con expiración de 15 min.
- **RS256 por proyecto**; la clave privada se cifra con **AES-256-GCM** (`SECRETS_KEY`, que nunca se guarda en la BD). "Rotar credenciales" cambia secreto y claves e invalida todas las sesiones.
- **Refresh tokens rotativos** (solo se guarda su hash) con **detección de reuso**: si se presenta un refresh token ya rotado se revoca la sesión completa.
- **Bloqueo temporal de cuenta**: 5 intentos fallidos → 15 min (configurable). La respuesta es idéntica a "credenciales inválidas" (no revela si existe o está bloqueada). El administrador puede desbloquear.
- Rate limit de login por cuenta+IP, de reset y del login del panel; límite general por proyecto.
- **Validación con esquemas** en todos los endpoints y **errores con código**.
- Respuesta idéntica en `forgot-password` exista o no el correo; tiempo constante en login.
- Panel con cookie `HttpOnly` + `SameSite=Strict`; auditoría de eventos por proyecto.
- **Logs JSON** estructurados (sin datos sensibles) con `X-Request-Id`; `/api/health` comprueba la BD (503 si cae).
- Dependencias con versión **exacta** + `npm run audit` (con excepciones documentadas en [audit-allowlist.json](audit-allowlist.json)).

## Operación (VPS)

Despliegue, respaldos automáticos, monitoreo, logs y checklist: **[docs/OPERACIONES.md](docs/OPERACIONES.md)**.

Resumen: `pm2 start ecosystem.config.cjs`, respaldo diario con `scripts/backup.sh` (cron), monitor externo sobre `/api/health`, `npx prisma migrate deploy` en cada actualización.

## Limitaciones conocidas / pendientes

- Sin MFA ni login centralizado (OIDC/SSO).
- El rate limit y sus contadores viven en memoria: con varias instancias hace falta Redis.
- La detección de reuso recuerda solo el refresh token inmediatamente anterior.
- Los usuarios sin correo no pueden usar "olvidé mi contraseña": un administrador cambia la clave desde el panel.
- Sin SDK para lenguajes distintos de Node/Express.
- Quedan avisos de `npm audit` en herramientas de desarrollo (prisma CLI, nodemon); ver `audit-allowlist.json`.
