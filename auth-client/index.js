// auth-client/index.js
// Cliente para conectar el BACKEND de un proyecto con ID.
// Sin dependencias externas: requiere Node 18+ (fetch integrado) y Express.
//
// Uso rápido (ver example-server.js):
//   const auth = createAuthClient();           // lee AUTH_API_URL, AUTH_CLIENT_ID, AUTH_CLIENT_SECRET
//   app.use(express.json());
//   app.use('/auth', auth.router(express));    // /auth/login, /logout, /logout-all, /me, ...
//   app.get('/panel', auth.requireAuth, ...);  // protege rutas (renueva la sesión sola si hace falta)
//
// Cómo funciona la sesión:
//   - Al iniciar sesión se guardan DOS cookies HttpOnly: el access token (vida corta, ~15 min)
//     y el refresh token (vida de la sesión, ~24 h por defecto).
//   - Cuando el access token vence, requireAuth lo renueva solo con el refresh token (que rota en cada uso).
//   - Cerrar sesión revoca la sesión EN EL SERVIDOR: el token robado deja de servir de inmediato.

const parseCookies = (header = '') =>
  Object.fromEntries(
    header
      .split(';')
      .map((p) => p.trim().split('='))
      .filter(([k]) => k)
      .map(([k, ...v]) => [k, decodeURIComponent(v.join('='))])
  );

export function createAuthClient(options = {}) {
  const apiUrl = (options.apiUrl || process.env.AUTH_API_URL || '').replace(/\/$/, '');
  const clientId = options.clientId || process.env.AUTH_CLIENT_ID;
  const clientSecret = options.clientSecret || process.env.AUTH_CLIENT_SECRET;
  const cookieName = options.cookieName || 'session';
  const refreshCookieName = `${cookieName}_refresh`;
  const secureCookie = options.secureCookie ?? process.env.NODE_ENV === 'production';

  if (!apiUrl || !clientId || !clientSecret) {
    throw new Error('Faltan AUTH_API_URL, AUTH_CLIENT_ID o AUTH_CLIENT_SECRET en el .env');
  }

  // ---- Llamada a la API central ----
  const call = async (path, { method = 'GET', body, token, base = '/api/v1/auth', extraHeaders = {} } = {}) => {
    const headers = {
      'Content-Type': 'application/json',
      'X-Client-Id': clientId,
      'X-Client-Secret': clientSecret,
      ...extraHeaders,
    };
    if (token) headers.Authorization = `Bearer ${token}`;

    let res;
    try {
      res = await fetch(`${apiUrl}${base}${path}`, {
        method,
        headers,
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(10_000),
      });
    } catch {
      return { ok: false, status: 503, data: { error: 'No se pudo conectar con el servicio de autenticación', code: 'AUTH_UNAVAILABLE' } };
    }
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  };

  // ---- Cookies ----
  const cookieAttrs = (maxAgeHours) =>
    [
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      secureCookie ? 'Secure' : '',
      maxAgeHours ? `Max-Age=${Math.floor(maxAgeHours * 3600)}` : '',
    ]
      .filter(Boolean)
      .join('; ');

  const setSessionCookies = (res, data) => {
    res.append('Set-Cookie', `${cookieName}=${encodeURIComponent(data.token)}; ${cookieAttrs(data.sessionHours)}`);
    res.append('Set-Cookie', `${refreshCookieName}=${encodeURIComponent(data.refreshToken)}; ${cookieAttrs(data.sessionHours)}`);
  };

  const clearSessionCookies = (res) => {
    for (const name of [cookieName, refreshCookieName]) res.append('Set-Cookie', `${name}=; ${cookieAttrs()}; Max-Age=0`);
  };

  const getAccessToken = (req) => {
    const bearer = req.headers.authorization;
    if (bearer?.startsWith('Bearer ')) return bearer.slice(7);
    return parseCookies(req.headers.cookie)[cookieName] || null;
  };
  const getRefreshToken = (req) => parseCookies(req.headers.cookie)[refreshCookieName] || null;

  // ---- Funciones directas ----
  const login = (identifier, password) => call('/login', { method: 'POST', body: { identifier, password } });
  const verify = (token) => call('/verify', { method: 'POST', token });
  const me = (token) => call('/me', { token });
  const refresh = (refreshToken) => call('/refresh', { method: 'POST', body: { refreshToken } });
  const logout = ({ refreshToken, token } = {}) => call('/logout', { method: 'POST', token, body: refreshToken ? { refreshToken } : {} });
  const logoutAll = (token) => call('/logout-all', { method: 'POST', token });
  const forgotPassword = (email) => call('/forgot-password', { method: 'POST', body: { email } });
  const resetPassword = (token, newPassword) => call('/reset-password', { method: 'POST', body: { token, newPassword } });
  const changePassword = (token, currentPassword, newPassword) =>
    call('/change-password', { method: 'POST', token, body: { currentPassword, newPassword } });

  // Aprovisionamiento de usuarios (ej. tras validar un pago en Mercado Pago o crear cuenta cortesía).
  // Requiere activar "Permitir creación y suspensión de usuarios por API" en el panel de ID.
  // Pasa siempre un idempotencyKey único por evento (ej. `mp-payment-${paymentId}`) para evitar duplicados.
  const provisionUser = (data, { idempotencyKey } = {}) =>
    call('/provision', {
      base: '/api/v1/users',
      method: 'POST',
      body: data,
      extraHeaders: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {},
    });

  // Activa o suspende un usuario (al suspender revoca todas sus sesiones de inmediato)
  const setUserStatus = (userId, isActive) =>
    call(`/${encodeURIComponent(userId)}/status`, {
      base: '/api/v1/users',
      method: 'PATCH',
      body: { isActive: Boolean(isActive) },
    });

  // Varias peticiones simultáneas con el MISMO refresh token comparten una sola renovación
  // (el refresh token rota: usarlo dos veces a la vez sería interpretado como robo).
  const refreshing = new Map();
  const refreshOnce = (refreshToken) => {
    if (!refreshing.has(refreshToken)) {
      refreshing.set(refreshToken, refresh(refreshToken));
      setTimeout(() => refreshing.delete(refreshToken), 15_000).unref();
    }
    return refreshing.get(refreshToken);
  };

  // ---- Middlewares ----
  // Valida la sesión; si el access token venció, intenta renovarla con el refresh token.
  // Deja req.user = { id, username, email, role, mustChangePassword } y req.authToken.
  const authenticate = async (req, res, next) => {
    let token = getAccessToken(req);
    let result = token ? await verify(token) : null;

    if (result && result.status >= 500) {
      return res.status(503).json({ error: result.data.error, code: 'AUTH_UNAVAILABLE' });
    }

    if (!result?.ok) {
      const refreshToken = getRefreshToken(req);
      if (refreshToken) {
        const renewed = await refreshOnce(refreshToken);
        if (renewed.status >= 500) return res.status(503).json({ error: renewed.data.error, code: 'AUTH_UNAVAILABLE' });
        if (renewed.ok) {
          setSessionCookies(res, renewed.data);
          token = renewed.data.token;
          result = await verify(token);
        } else {
          clearSessionCookies(res);
        }
      }
    }

    if (!result?.ok) return res.status(401).json({ error: 'Sesión expirada o inválida.', code: 'UNAUTHORIZED' });
    req.user = result.data.user;
    req.authToken = token;
    next();
  };

  // Exige sesión válida. Si el usuario debe cambiar su contraseña (primer inicio), bloquea el acceso.
  const requireAuth = (req, res, next) =>
    authenticate(req, res, () => {
      if (req.user.mustChangePassword) {
        return res.status(403).json({ error: 'Debes cambiar tu contraseña primero.', code: 'MUST_CHANGE_PASSWORD', mustChangePassword: true });
      }
      next();
    });

  // Exige uno de los roles indicados (usar después de requireAuth)
  const requireRole =
    (...roles) =>
    (req, res, next) => {
      if (!req.user || !roles.includes(req.user.role)) {
        return res.status(403).json({ error: 'No tienes permiso para esta acción.', code: 'FORBIDDEN' });
      }
      next();
    };

  // ---- Router listo para montar: app.use('/auth', auth.router(express)) ----
  // Requiere app.use(express.json()) antes.
  const router = (express) => {
    const r = express.Router();

    r.post('/login', async (req, res) => {
      const { identifier, password } = req.body ?? {};
      const result = await login(identifier, password);
      if (!result.ok) return res.status(result.status).json(result.data);
      setSessionCookies(res, result.data);
      res.json({
        user: result.data.user,
        mustChangePassword: Boolean(result.data.user.mustChangePassword),
        recommendPasswordChange: Boolean(result.data.user.recommendPasswordChange),
      });
    });

    // Revoca la sesión en el servidor y borra las cookies (idempotente)
    r.post('/logout', async (req, res) => {
      await logout({ refreshToken: getRefreshToken(req), token: getAccessToken(req) });
      clearSessionCookies(res);
      res.json({ message: 'Sesión cerrada' });
    });

    // Cierra la sesión en TODOS los dispositivos del usuario
    r.post('/logout-all', authenticate, async (req, res) => {
      const result = await logoutAll(req.authToken);
      clearSessionCookies(res);
      res.status(result.status).json(result.data);
    });

    r.get('/me', authenticate, (req, res) => res.json({ user: req.user }));

    r.post('/forgot-password', async (req, res) => {
      const result = await forgotPassword(req.body?.email);
      res.status(result.status).json(result.data);
    });

    r.post('/reset-password', async (req, res) => {
      const result = await resetPassword(req.body?.token, req.body?.newPassword);
      res.status(result.status).json(result.data);
    });

    r.post('/change-password', authenticate, async (req, res) => {
      const result = await changePassword(req.authToken, req.body?.currentPassword, req.body?.newPassword);
      res.status(result.status).json(result.data);
    });

    return r;
  };

  return {
    login, verify, me, refresh, logout, logoutAll, forgotPassword, resetPassword, changePassword,
    provisionUser, setUserStatus,
    authenticate, requireAuth, requireRole, router, getToken: getAccessToken,
  };
}
