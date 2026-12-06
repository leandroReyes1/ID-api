# Contexto del proyecto: ID

> Documento de contexto para agentes de IA y colaboradores. Describe qué es el proyecto, por qué existe, cómo está construido, qué decisiones se tomaron, cómo se usa y qué falta. Mantenerlo actualizado cuando cambie la arquitectura.

---

## 1. Qué es

**ID** (antes *Auth Central*) es una API centralizada de **autenticación y gestión de usuarios multi-proyecto** (multi-tenant). Un único servicio, desplegado en un VPS (Hostinger, `https://id.leanjr.tech`), al que se conectan varias aplicaciones web **independientes entre sí** (cada una con su propio dominio) para delegar el inicio de sesión, los roles y la gestión de usuarios.

Categoría técnica: **Authentication as a Service (IDaaS) / Identity Provider propio**, con aislamiento lógico por proyecto. Patrón de integración: **autenticación delegada servidor a servidor (backend-to-backend)**.

No es un "autenticador" estilo Google Authenticator (TOTP/MFA). No implementa todavía OAuth 2.0 / OpenID Connect ni SSO: usa un modelo propio y más simple.

## 2. Por qué existe

El autor construyó varias páginas web con login y quería **dejar de reescribir un login para cada proyecto**. Objetivos:

1. Centralizar usuarios y credenciales en un solo lugar.
2. Que ninguna credencial de un proyecto dé acceso a otro.
3. Registrar un proyecto desde un panel (nombre, cliente, dominios, roles), obtener credenciales y conectarlo copiando una plantilla.
4. Crear credenciales nuevas para los usuarios de un proyecto cuando el cliente las pida, desde el panel.

**Doble propósito**: caso de estudio de una **tesis sobre APIs y gestión de usuarios** y **uso real en producción** con clientes reales. Se trata con criterio de producción (seguridad, respaldos, no romper lo existente).

## 3. Decisiones de arquitectura (y por qué)

| Decisión | Motivo |
|---|---|
| **Una sola API en el VPS**, no una copia por proyecto | Un arreglo de seguridad se aplica una vez; gestión centralizada; núcleo de la tesis |
| **Una sola tabla `User` con `projectId`** | Prisma no soporta bien tablas dinámicas. El aislamiento: `@@unique([projectId, username])`, `@@unique([projectId, email])`, claves y tokens por proyecto |
| **El backend de cada proyecto llama a la API** (`clientId` + `clientSecret`) | Dominios distintos: una cookie de la API no la enviaría el navegador desde otro dominio. Cada proyecto pone su cookie `HttpOnly` y el secreto nunca llega al navegador |
| **La interfaz de login la pone cada proyecto** (plantilla copiable) | Consecuencia de lo anterior. "Hosted Login" estilo Auth0 queda como trabajo futuro |
| **Login por `identifier`** (usuario **o** correo; correo opcional) | Algunos clientes solo necesitan `admin`/contraseña |
| **RS256 con claves por proyecto; clave privada cifrada en BD (AES-256-GCM, `SECRETS_KEY`)** | Aislamiento criptográfico por proyecto; la clave pública se publica (JWKS) para validar sin llamar a la API; un volcado de la BD no revela claves de firma |
| **Access token corto + refresh token rotativo + tabla `Session`** | Permite revocar sesiones de verdad (logout, cambio de clave, desactivar usuario, rotar credenciales) y detectar robo de refresh tokens |
| **Errores `{ error, code, details? }`** | `error` sigue siendo texto (compatibilidad); `code` estable para que los clientes reaccionen |
| **Validación con un mini validador propio** (`lib/validate.js`) | Sin dependencias nuevas (menor superficie de ataque y sin red al instalar) |
| **Proyecto nuevo e independiente**; no toca proyectos anteriores | Evita riesgo sobre sistemas en producción: BD, puerto y subdominio propios |

## 4. Stack

- **Node.js** (ES Modules), `engines` ≥ 20.10 (en dev se usa Node 26 vía `fnm`; en el VPS 20).
- **Express 5**, `helmet`, `express-rate-limit`, `cookie-parser`, `jsonwebtoken`, `bcryptjs`, `nodemailer`, `dotenv`. (`cors` se eliminó: la API es servidor→servidor.)
- **Prisma 7** con `@prisma/adapter-mariadb` sobre **MySQL 8 / MariaDB**.
- Panel: **HTML + JS puro** en `/admin/`. Logs: JSON propio (`lib/logger.js`). Pruebas: ejecutor nativo `node:test`.
- Producción prevista: VPS Hostinger, **PM2** (`ecosystem.config.cjs`), **Nginx** + HTTPS. Alternativa: Docker (usuario no root + `HEALTHCHECK`).
- Dev local: MySQL en Docker (`docker-compose.yml`, puerto host **3307**).
- Dependencias con **versión exacta** (`.npmrc`: `save-exact=true`); auditoría con `npm run audit` (excepciones documentadas en `audit-allowlist.json`).

## 5. Estructura de carpetas

```
AUTH-CENTRAL/
├── prisma/
│   ├── schema.prisma
│   └── migrations/              # init, add_customer_name, add_must_change_password, security_hardening
├── src/
│   ├── app.js                   # createApp(): Express SIN listen (para pruebas); health, JWKS, rutas
│   ├── server.js                # arranque, limpieza de sesiones, apagado ordenado
│   ├── config/env.js            # variables (exige DATABASE_URL, ADMIN_JWT_SECRET, SECRETS_KEY)
│   ├── lib/                     # prisma, crypto, password, tokens(RS256), keys, secretBox, sessions,
│   │                            # lockout, validate, schemas, errors, logger, audit, email
│   ├── middlewares/             # client (auth del proyecto), admin, rateLimit, requestLogger, error
│   ├── controllers/             # auth.controller (API de proyectos), admin.controller (panel)
│   └── routes/                  # auth.routes (/api/v1/auth), admin.routes (/api/admin)
├── public/admin/                # panel: index.html, app.js, style.css
├── scripts/                     # create-admin, reset-admin, gen-secret, healthcheck, backup.sh/.ps1,
│                                # prepare-test-db, audit-check
├── auth-client/                 # PLANTILLA que se copia a cada proyecto cliente (index.js + ui/)
├── tests/                       # helpers.js, unit/, integration/
├── docs/OPERACIONES.md          # despliegue, respaldos, monitoreo, logs, checklist
├── .github/workflows/ci.yml, ecosystem.config.cjs, Dockerfile, docker-compose.yml
└── README.md, .env.example, audit-allowlist.json
```

## 6. Modelo de datos (Prisma)

- **Project**: `name`, `customerName?`, `slug`, `clientId` (únicos), `clientSecretHash` (SHA-256), `keyId`, `publicKeyPem`, `privateKeyEnc` (clave privada RS256 **cifrada**), `signingSecret?` (**obsoleto**, nullable, se limpia), `resetUrl?`, `loginUrl?`, `mailFromName?`, `mailFromEmail?` (correo oficial remitente, ej. `contacto@mistudio.com`), `smtpHost?`, `smtpPort?`, `smtpUser?`, `smtpPassEnc?` (contraseña SMTP **cifrada** con `SECRETS_KEY`; si falta usa SMTP global del `.env`), `allowApiProvisioning` (def. `false`), `sessionHours` (def. 24: vida de la sesión/refresh), `accessTokenMinutes` (def. 15), `minPasswordLength` (6), `requireStrongPassword`, `isActive`.
- **ProjectOrigin**: `projectId`, `url`, `environment` (`development`|`production`), `isActive`. Único `(projectId, url)`.
- **Role**: `projectId`, `name`. Único `(projectId, name)`.
- **User**: `projectId`, `username`, `email?`, `passwordHash`, `roleId?`, `isActive`, `mustChangePassword`, `recommendPasswordChange`, `failedLoginCount`, `lockedUntil?`, `resetTokenHash?`, `resetTokenExpiry?`. Únicos `(projectId, username)` y `(projectId, email)`.
- **Session**: `projectId`, `userId`, `refreshTokenHash`, `prevRefreshTokenHash?`, `expiresAt`, `revokedAt?`, `revokedReason?`, `ip?`, `userAgent?`, `createdAt`, `lastUsedAt`.
- **IdempotencyRecord**: `projectId`, `key`, `requestHash`, `responseStatus`, `responseBody`, `createdAt`. Único `(projectId, key)`.
- **AdminUser**: `name?`, `email` (único), `passwordHash`, `role` (`owner` | `editor` | `viewer`, def. `owner`), `isActive`, `resetTokenHash?`, `resetTokenExpiry?`, `createdAt`, `updatedAt`.
- **AuditLog** (`projectId?`, `userId?`, `event`, `identifier?`, `ip?`).

Relaciones de `Project` → origins/roles/users/sessions/logs en cascada; `User.role` es `SetNull`.

## 7. API para proyectos (`/api/v1/auth`)

Todas exigen **`X-Client-Id`** y **`X-Client-Secret`** (`requireClient`). Si trae `Origin`, debe estar registrado y activo. Proyecto desactivado → 403. Los proyectos sin claves RS256 (anteriores a la migración) las reciben automáticamente en su primera petición (`ensureProjectKeys`, seguro ante concurrencia).

| Método | Ruta | Descripción |
|---|---|---|
| POST | `/login` | `{ identifier, password }` → `{ token, refreshToken, tokenType, expiresIn(seg), sessionHours, sessionExpiresAt, user }` |
| POST | `/refresh` | `{ refreshToken }` → tokens nuevos; el refresh token **rota** |
| POST | `/logout` | `{ refreshToken }` o Bearer (acepta access vencido) → revoca la sesión; idempotente |
| POST | `/logout-all` | Bearer → revoca todas las sesiones del usuario |
| POST | `/verify` | Bearer o `{token}` → `{ valid, user }`; valida firma **y** sesión activa y usuario activo |
| GET | `/me` | Bearer |
| POST | `/change-password` | Bearer + `{ currentPassword, newPassword }`; cierra las **otras** sesiones |
| POST | `/forgot-password` | `{ email }`; respuesta genérica siempre |
| POST | `/reset-password` | `{ token, newPassword }`; cierra **todas** las sesiones y desbloquea |
| POST | `/api/v1/users/provision` | (requiere `allowApiProvisioning`) `{ email, name?, role?, loginUrl?, passwordChangeMode?, sendEmail? }` + `Idempotency-Key` → crea usuario, genera clave temporal y envía correo de bienvenida |
| PATCH | `/api/v1/users/:userId/status` | (requiere `allowApiProvisioning`) `{ isActive }` → suspende (revoca sesiones) o reactiva usuario |
| GET | `/api/v1/jwks/:clientId` | Público: JWK de la clave pública (RS256) del proyecto |

`user` = `{ id, username, email, role, mustChangePassword, recommendPasswordChange }`. Access token: RS256, `kid`, `sub`=userId, `aud`=clientId, `iss`=`id`, claims `pid`, `sid` (sesión), `username`, `email`, `role`.

**Errores**: `{ error, code, details? }`. Códigos: `VALIDATION_ERROR`, `INVALID_CREDENTIALS`, `INVALID_CLIENT`, `CLIENT_REQUIRED`, `PROJECT_DISABLED`, `ORIGIN_NOT_ALLOWED`, `INVALID_TOKEN`, `TOKEN_EXPIRED`, `INVALID_REFRESH_TOKEN`, `REFRESH_REUSE_DETECTED`, `PASSWORD_POLICY`, `RESET_TOKEN_INVALID`, `RATE_LIMITED`, `DUPLICATE`, `INVALID_JSON`, `PAYLOAD_TOO_LARGE`, `ROUTE_NOT_FOUND`, `INTERNAL_ERROR` (+ `*_NOT_FOUND`, `INVALID_ORIGIN`, `INVALID_ROLE`, `ADMIN_REQUIRED`, `ADMIN_SESSION_INVALID`).

## 8. API del panel (`/api/admin`)

Cookie `admin_token` (HttpOnly, SameSite=Strict, 8 h); `requireAdmin` consulta el estado/rol real en BD en cada petición. Sesión y recuperación: `POST /login`, `/logout`, `POST /forgot-password`, `POST /reset-password`, `GET /me`, `PATCH /profile`, `POST /change-password` (≥10 caracteres), `GET /connection-info`. Colaboradores (`owner`): `GET/POST /collaborators`, `PATCH/DELETE /collaborators/:adminId`. Roles del panel: `owner` (total), `editor` (gestiona proyectos/usuarios/sesiones sin colaboradores ni borrar/rotar proyectos), `viewer` (solo lectura). Proyectos: CRUD + `rotate-secret` + `test-email`. Orígenes, roles, usuarios, sesiones y auditoría con esquemas de validación (`lib/schemas.js`).

## 9. Panel (`/admin/`)

Diseño oscuro de marca **ID · Access & Identity** (paleta `#0B1320`, `#0F1B2E`, `#16A881 → #2BD09A`, fuente `Inter`, logos en `public/admin/assets/`, footer de Nagual Tech Studio — Desarrollo Tecnológico de Antequera S.A.S. de C.V.). Login con ver/ocultar contraseña y recuperación por correo; lista de proyectos con estadísticas y buscador; detalle con pestañas **Usuarios**, **Sesiones**, **Orígenes**, **Roles**, **Ajustes** (incl. correo oficial/SMTP y prueba) y **Auditoría**; **Mi perfil** con gestión de colaboradores (`owner`). La interfaz se adapta al rol (`viewer` solo lectura). DOM con `textContent` (sin `innerHTML`).

## 10. Plantilla `auth-client`

Para backends **Node ≥ 18 + Express**; 3 variables (`AUTH_API_URL`, `AUTH_CLIENT_ID`, `AUTH_CLIENT_SECRET`). `createAuthClient()` → `router(express)`, `requireAuth`, `requireRole(...)`, `authenticate`, y funciones directas (`login`, `refresh`, `logout`, `logoutAll`, …).

- Guarda **dos cookies HttpOnly** del proyecto: `session` (access) y `session_refresh`.
- `authenticate`/`requireAuth` **renuevan la sesión solos** con el refresh token cuando el access vence (una sola renovación compartida entre peticiones simultáneas, porque el refresh rota).
- `logout` revoca la sesión **en el servidor**. `requireAuth` responde 403 `MUST_CHANGE_PASSWORD` si el usuario debe cambiar su clave.
- `ui/`: login (con "¿Olvidaste tu contraseña?"), recuperar, restablecer, cambiar contraseña; personalizable con `theme.css`.
- Entre desarrollo y producción solo cambia `AUTH_API_URL`. Proyectos PHP/Python deben replicar las llamadas HTTP.

## 11. Seguridad implementada

- bcrypt (10 rondas); comparación con hash falso si el usuario no existe; `clientSecret` solo como SHA-256 con `timingSafeEqual`.
- **RS256 por proyecto**, clave privada **cifrada AES-256-GCM** (`SECRETS_KEY` nunca en la BD); algoritmo fijado en verificación (`algorithms:['RS256']`).
- **Refresh tokens rotativos** (solo hash) con **detección de reuso**: reutilizar uno ya rotado revoca la sesión (ventana de gracia de 10 s para carreras benignas).
- **Bloqueo de cuenta**: 5 intentos fallidos → 15 min (`LOCKOUT_MAX_ATTEMPTS`, `LOCKOUT_MINUTES`); respuesta idéntica a credenciales inválidas; desbloqueo por admin; se limpia al cambiar/restablecer la clave.
- Rate limit: login (10 fallos/15 min por proyecto+usuario+IP, los éxitos no cuentan), reset (10/15 min), login del panel (10/15 min por IP), general por `clientId` (600/min). No se limita solo por IP porque los backends de los proyectos comparten IP.
- Tokens de reset hasheados, 15 min, un solo uso; `forgot-password` genérico. `helmet` (CSP), `trust proxy`=1, JSON ≤ 100 kb, `x-powered-by` desactivado.
- Revocación de sesiones al: logout, logout-all, cambiar clave (otras), restablecer clave (todas), desactivar usuario/proyecto, rotar credenciales, borrar usuario/proyecto (cascada). Limpieza horaria de sesiones viejas.
- Logs JSON sin datos sensibles (redacción por nombre de campo), `X-Request-Id`; `/api/health` comprueba la BD (503 si cae), `/api/health/live`.
- Auditoría: `LOGIN_OK`, `LOGIN_FAILED`, `LOGIN_BLOCKED`, `ACCOUNT_LOCKED`, `LOGOUT_ALL`, `PASSWORD_CHANGED`, `RESET_REQUESTED`, `PASSWORD_RESET`, `REFRESH_REUSE_DETECTED`.

## 12. Pruebas automáticas

`npm test` (prepara `auth_central_test`, aplica migraciones y ejecuta todo con `node --test`); `npm run test:unit` (sin BD). Base aparte (`TEST_DATABASE_URL`, el nombre **debe** contener `test`; `tests/helpers.js` lo exige y fija variables de entorno antes de cargar la app; sin SMTP real). Suites en `tests/integration`: `auth` (login usuario/correo, aislamiento entre proyectos, JWKS, cifrado, proyectos antiguos), `reset`, `sessions` (rotación, reuso, logout, revocación, rotar credenciales, limpieza), `lockout`, `ratelimit`, `admin`, `health`; y `tests/unit` (validador, secretBox, logger, política de contraseñas, utilidades). CI en `.github/workflows/ci.yml` (MySQL + tests + `npm run audit`).

## 13. Cómo ejecutarlo en local (Windows)

Requisitos: Node (con `fnm`: `fnm env --use-on-cd --shell powershell | Out-String | Invoke-Expression; fnm use 26` en cada ventana nueva), Docker Desktop **abierto**.

```powershell
cd C:\Users\reyes\Desktop\TESIS\AUTH-CENTRAL
copy .env.example .env            # ADMIN_JWT_SECRET y SECRETS_KEY propios: npm run gen-secret -- 48 / -- 32
docker compose up -d              # MySQL en el puerto 3307
npm install
npx prisma generate
npx prisma migrate dev            # aplica security_hardening y las anteriores
npm run create-admin -- correo@dominio.com ClaveDeAlMenos10
npm run dev                       # http://localhost:5001/admin/
npm test
```

Notas de entorno ya encontradas:
- `auth_user` del contenedor necesita `GRANT ALL ON *.*` para que `migrate dev` cree la *shadow database* y para que `npm test` cree `auth_central_test` (solo dev; en el VPS `migrate deploy`).
- Si se cambia el esquema con el servidor abierto: detener **todos** los `npm run dev` y ejecutar `npx prisma generate` (si no: `Unknown argument ...`).
- Si Prisma pide confirmar un `drop` inesperado, **no confirmar** (indica un error en el esquema).
- Sin `SECRETS_KEY` válida (64 hex) el servidor no arranca (mensaje explícito).

## 14. Despliegue y operación

Ver `docs/OPERACIONES.md`: variables críticas (`SECRETS_KEY` se guarda aparte y no va en el respaldo), respaldo diario `scripts/backup.sh` (cron, rotación, verificación, **copia fuera del servidor**, restauración de prueba), monitor externo sobre `/api/health`, PM2 + `pm2-logrotate`, consultas de logs con `jq`, pasos de actualización (respaldo → `git pull` → `npm ci` → `prisma generate` → `migrate deploy` → `pm2 reload`) y checklist. Proyecto, BD, puerto y subdominio nuevos en el VPS; secretos distintos a los de desarrollo. Lo creado en local no se sube: se registran de nuevo los proyectos en el panel del VPS.

## 15. Estado actual

**Implementado:** todo lo descrito arriba (incluido aprovisionamiento por API `/api/v1/users/provision`, suspensión `/status`, idempotencia, generación de contraseña temporal, cambio recomendado opcional y correo oficial + SMTP cifrado por proyecto). **Verificado:** `npm test` → **125 pruebas, 125 en verde** (28 unitarias + 97 de integración contra MySQL real en `auth_central_test`); migración `20261205010000_project_email_smtp` aplicada a la BD de desarrollo; esquema válido; `npm run audit` sin hallazgos sin resolver.

**Pendiente de verificar a mano:** el panel en el navegador (pestaña Sesiones, desbloqueo, Mi cuenta), la integración real de `auth-client` con un backend Express (renovación automática con refresh token, logout), recuperación por correo (requiere SMTP) y el despliegue en el VPS.

**Limitaciones conocidas / trabajo futuro:**
- Sin MFA/TOTP ni login centralizado (OIDC/SSO); sin SDK para otros lenguajes.
- Rate limit y contadores en memoria (con varias instancias: Redis).
- La detección de reuso recuerda solo el refresh token anterior (no toda la familia).
- Usuarios sin correo no pueden usar "olvidé mi contraseña".
- `npm audit`: quedan avisos en herramientas de desarrollo (prisma CLI → `effect`; nodemon → `minimatch`), documentados en `audit-allowlist.json`; revisar al subir Prisma.
- Posible: tabla `Customer`, permisos finos, webhooks, filtros/paginación en auditoría, módulos por dominio, RS256 con rotación de claves sin cortar sesiones (varias `kid` activas).

## 16. Convenciones para quien edite el código

- Idioma: **español** en mensajes, panel, comentarios y documentación.
- ES Modules; sin dependencias nuevas salvo necesidad real.
- Todo acceso a datos de un proyecto filtra por `projectId`; verificar que roles/orígenes/usuarios/sesiones pertenecen al proyecto de la URL.
- Entradas siempre con `validate(schema, body)`; errores con `AppError`/helpers de `lib/errors.js` (nunca `res.status(...).json({error})` suelto) y **con `code`**.
- Nunca devolver ni registrar `clientSecretHash`, `privateKeyEnc`, `signingSecret`, `passwordHash`, `resetTokenHash`, `refreshTokenHash` ni tokens.
- Logs con `logger` (JSON), no `console`.
- Cambios de esquema: `schema.prisma` → `npx prisma migrate dev --name ...` → `npx prisma generate`; en producción `migrate deploy`, con respaldo previo y en dos pasos si se elimina algo.
- Toda funcionalidad nueva lleva sus pruebas; antes de desplegar: `npm test` y `npm run audit` en verde.
- Documentar las decisiones de seguridad: son material de la tesis.

## 17. Marco para la tesis

- **Tema:** gestión centralizada de identidades en aplicaciones web independientes mediante APIs.
- **Sistema:** Authentication as a Service multi-tenant con aislamiento lógico y criptográfico por proyecto y autenticación delegada backend-to-backend.
- **Comparar contra:** Keycloak y Auth0 (OIDC/OAuth2, SSO, MFA) y autenticación embebida en cada aplicación.
- **Dimensiones:** seguridad (aislamiento, almacenamiento de secretos, resistencia a fuerza bruta/enumeración/robo de tokens), rendimiento (latencia de login/verify/refresh, carga; validación local con JWKS vs. introspección), disponibilidad (punto único de fallo: monitoreo, reinicio, respaldos), mantenibilidad y costo de integración (líneas de código por proyecto cliente).
- Redactar con precisión lo implementado frente a lo declarado como trabajo futuro (OIDC, SSO, MFA).
