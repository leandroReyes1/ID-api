// Panel de administración de ID · Access & Identity (JS puro, sin dependencias).
// Se construye el DOM con textContent (sin innerHTML de datos) para evitar XSS.

const app = document.getElementById('app');
const topbar = document.getElementById('topbar');
let authApiUrl = location.origin;
let currentAdmin = null;

const ROLE_LABELS = {
  owner: 'Propietario',
  editor: 'Editor',
  viewer: 'Solo ver',
};

const isOwner = () => currentAdmin?.role === 'owner';
const canEdit = () => currentAdmin?.role === 'owner' || currentAdmin?.role === 'editor';

// ---------- utilidades DOM ----------
const h = (tag, props = {}, ...children) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null) el.append(c.nodeType ? c : document.createTextNode(c));
  return el;
};

// Íconos SVG seguros para ver/ocultar contraseña
const svgIcon = (paths) => {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  for (const d of paths) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
  }
  return svg;
};

const eyeOpenIcon = () =>
  svgIcon([
    'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z',
    'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z',
  ]);

const eyeOffIcon = () =>
  svgIcon([
    'M9.88 9.88a3 3 0 1 0 4.24 4.24',
    'M10.73 5.08A10.43 10.43 0 0 1 12 5c6.5 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68',
    'M6.61 6.61A13.52 13.52 0 0 0 2 12s3.5 7 10 7a9.74 9.74 0 0 0 5.39-1.61',
    'M2 2l20 20',
  ]);

// Campo de contraseña con botón de mostrar / ocultar
function passwordField(attrs = {}) {
  const input = h('input', { type: 'password', ...attrs });
  let visible = false;
  const btn = h('button', {
    type: 'button',
    class: 'pw-toggle',
    tabindex: '-1',
    'aria-label': 'Mostrar contraseña',
    title: 'Mostrar / ocultar contraseña',
  });
  const syncIcon = () => {
    btn.replaceChildren(visible ? eyeOffIcon() : eyeOpenIcon());
    btn.setAttribute('aria-label', visible ? 'Ocultar contraseña' : 'Mostrar contraseña');
  };
  syncIcon();
  btn.addEventListener('click', () => {
    visible = !visible;
    input.type = visible ? 'text' : 'password';
    syncIcon();
  });
  return { input, wrap: h('div', { class: 'pw-wrap' }, input, btn) };
}

const generateStrongPassword = () => {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
  const bytes = new Uint8Array(14);
  crypto.getRandomValues(bytes);
  const raw = Array.from(bytes, (b) => chars[b % chars.length]).join('');
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12)}9A`;
};

const api = async (path, method = 'GET', body) => {
  const res = await fetch(`/api/admin${path}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  const publicPaths = ['/login', '/forgot-password', '/reset-password'];
  if (res.status === 401 && !publicPaths.includes(path)) {
    currentAdmin = null;
    showLogin();
    throw new Error('Sesión expirada');
  }
  if (!res.ok) throw new Error(data.error || `Error ${res.status}`);
  return data;
};

const msg = (type, text) => h('div', { class: `alert ${type}` }, text);
const render = (...nodes) => app.replaceChildren(...nodes);
const fmt = (d) => new Date(d).toLocaleString();

const guard = (container, fn) => async (e) => {
  e?.preventDefault?.();
  container.querySelector('.alert')?.remove();
  try {
    await fn(e);
  } catch (err) {
    container.prepend(msg('error', err.message));
  }
};

function closeAccountMenu() {
  const menu = document.getElementById('accountMenu');
  const btn = document.getElementById('accountMenuBtn');
  const dropdown = document.getElementById('accountDropdown');
  if (!menu || !btn || !dropdown) return;
  dropdown.hidden = true;
  menu.classList.remove('open');
  btn.setAttribute('aria-expanded', 'false');
}

function updateTopbar(admin) {
  currentAdmin = admin;
  const nameEl = document.getElementById('accountMenuName');
  if (nameEl) nameEl.textContent = admin.name || 'Mi cuenta';
  const roleEl = document.getElementById('adminRoleBadge');
  if (roleEl) roleEl.textContent = ROLE_LABELS[admin.role] || admin.role;
  const collabItem = document.getElementById('collaboratorsMenuItem');
  if (collabItem) collabItem.hidden = !isOwner();
  topbar.hidden = false;
}

// ---------- Vistas públicas de acceso (Login / Olvidé / Restablecer) ----------
function authHeader(subtitle) {
  return h('div', { class: 'auth-header' },
    h('div', { class: 'auth-brand' },
      h('img', { src: 'assets/ID2-icono.png', alt: 'ID', class: 'auth-icon' }),
      h('div', { class: 'brand-lockup' },
        h('div', { class: 'brand-title-row' },
          h('span', { class: 'brand-title auth-title' }, 'ID'),
          h('span', { class: 'status-dot', title: 'Servicio en línea' })),
        h('span', { class: 'brand-sub auth-brand-sub' }, 'ACCESS & IDENTITY'))),
    h('p', { class: 'auth-sub' }, subtitle));
}

function showLogin() {
  topbar.hidden = true;
  const email = h('input', { type: 'email', required: true, autocomplete: 'username', placeholder: 'tu@correo.com' });
  const pass = passwordField({ required: true, autocomplete: 'current-password', placeholder: 'Tu contraseña' });
  const form = h('form', { class: 'card auth-shell' },
    authHeader('Inicia sesión en la consola de administración'),
    h('label', {}, 'Correo electrónico'), email,
    h('label', {}, 'Contraseña'), pass.wrap,
    h('div', { style: 'margin-top:20px' }, h('button', { class: 'btn full', type: 'submit' }, 'Entrar al panel')),
    h('div', { class: 'auth-links' },
      h('a', { href: '#/forgot-password' }, '¿Olvidaste tu contraseña?')));

  form.addEventListener('submit', guard(form, async () => {
    await api('/login', 'POST', { email: email.value, password: pass.input.value });
    location.hash = '#/';
    await start();
  }));
  render(form);
}

function showForgotPassword() {
  topbar.hidden = true;
  const email = h('input', { type: 'email', required: true, autocomplete: 'email', placeholder: 'tu@correo.com' });
  const form = h('form', { class: 'card auth-shell' },
    authHeader('Recuperar acceso al panel'),
    h('p', { class: 'muted' }, 'Ingresa tu correo registrado. Te enviaremos un enlace seguro válido por 15 minutos para establecer una nueva contraseña.'),
    h('label', {}, 'Correo electrónico'), email,
    h('div', { style: 'margin-top:20px' }, h('button', { class: 'btn full', type: 'submit' }, 'Enviar enlace de recuperación')),
    h('div', { class: 'auth-links' }, h('a', { href: '#/login' }, '← Volver a iniciar sesión')));

  form.addEventListener('submit', guard(form, async () => {
    const res = await api('/forgot-password', 'POST', { email: email.value });
    form.reset();
    form.prepend(msg('ok', res.message));
  }));
  render(form);
}

function showResetPassword(token) {
  topbar.hidden = true;
  const nextPw = passwordField({ required: true, autocomplete: 'new-password', minlength: '10', placeholder: 'Mínimo 10 caracteres' });
  const confirmPw = passwordField({ required: true, autocomplete: 'new-password', minlength: '10', placeholder: 'Repite tu nueva contraseña' });

  const form = h('form', { class: 'card auth-shell' },
    authHeader('Establecer nueva contraseña'),
    !token ? msg('error', 'El enlace de recuperación no es válido o está incompleto.') : null,
    h('label', {}, 'Nueva contraseña'), nextPw.wrap,
    h('label', {}, 'Confirmar nueva contraseña'), confirmPw.wrap,
    h('div', { style: 'margin-top:20px' }, h('button', { class: 'btn full', type: 'submit', disabled: !token }, 'Guardar nueva contraseña')),
    h('div', { class: 'auth-links' }, h('a', { href: '#/login' }, '← Ir a iniciar sesión')));

  form.addEventListener('submit', guard(form, async () => {
    if (!token) throw new Error('Token de recuperación faltante');
    if (nextPw.input.value !== confirmPw.input.value) throw new Error('Las contraseñas no coinciden');
    const res = await api('/reset-password', 'POST', { token, newPassword: nextPw.input.value });
    form.reset();
    form.prepend(msg('ok', res.message));
  }));
  render(form);
}

// ---------- Lista de proyectos ----------
async function showProjects() {
  const { projects } = await api('/projects');
  const root = h('div', {});
  const totalUsers = projects.reduce((acc, p) => acc + (p._count?.users || 0), 0);
  const activeCount = projects.filter((p) => p.isActive).length;

  const search = h('input', { placeholder: 'Buscar por proyecto, cliente o Client ID…', style: 'max-width:340px' });
  const tbody = h('tbody', {});

  const drawRows = () => {
    const q = search.value.trim().toLowerCase();
    const filtered = q
      ? projects.filter((p) =>
          [p.name, p.customerName, p.clientId].some((v) => String(v || '').toLowerCase().includes(q)))
      : projects;

    tbody.replaceChildren(
      ...(filtered.length === 0
        ? [h('tr', {}, h('td', { colspan: '6', class: 'muted' }, 'No hay proyectos que coincidan.'))]
        : filtered.map((p) =>
            h('tr', {},
              h('td', {}, p.customerName || '—'),
              h('td', {}, h('strong', {}, p.name)),
              h('td', {}, h('code', {}, p.clientId)),
              h('td', {}, String(p._count.users)),
              h('td', {}, h('span', { class: `badge ${p.isActive ? 'ok' : 'off'}` }, p.isActive ? 'Activo' : 'Desactivado')),
              h('td', {}, h('a', { href: `#/p/${p.id}`, class: 'btn small ghost' }, 'Abrir')))))
    );
  };
  search.addEventListener('input', drawRows);
  drawRows();

  root.append(
    !canEdit() ? msg('info', 'Tu cuenta tiene rol "Solo ver": puedes consultar todos los datos, pero no realizar modificaciones.') : null,
    h('div', { class: 'row between', style: 'margin-bottom:18px' },
      h('div', {}, h('h1', { style: 'margin:0' }, 'Proyectos'), h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Aplicaciones conectadas a ID')),
      canEdit() ? h('a', { href: '#/new', class: 'btn' }, '+ Nuevo proyecto') : null),
    h('div', { class: 'stats-grid' },
      h('div', { class: 'stat-card' }, h('div', { class: 'stat-label' }, 'Proyectos'), h('div', { class: 'stat-value' }, String(projects.length))),
      h('div', { class: 'stat-card' }, h('div', { class: 'stat-label' }, 'Activos'), h('div', { class: 'stat-value accent' }, String(activeCount))),
      h('div', { class: 'stat-card' }, h('div', { class: 'stat-label' }, 'Usuarios totales'), h('div', { class: 'stat-value' }, String(totalUsers)))),
    h('div', { class: 'card' },
      projects.length === 0
        ? h('p', { class: 'muted' }, 'Aún no hay proyectos registrados. Crea el primero para comenzar.')
        : [
            h('div', { class: 'row between', style: 'margin-bottom:14px' },
              h('h3', { style: 'margin:0' }, 'Listado de proyectos'),
              search),
            h('div', { class: 'table-wrap' },
              h('table', {},
                h('thead', {}, h('tr', {}, ['Cliente', 'Proyecto', 'Client ID', 'Usuarios', 'Estado', ''].map((t) => h('th', {}, t)))),
                tbody)),
          ])
  );
  render(root);
}

// ---------- Nuevo proyecto ----------
function showNewProject() {
  if (!canEdit()) { location.hash = '#/'; return; }
  const smtpPass = passwordField({ autocomplete: 'new-password', placeholder: 'Contraseña SMTP (se guarda cifrada)' });
  const f = {
    name: h('input', { required: true, placeholder: 'Ej. MiStudio' }),
    customer: h('input', { placeholder: 'Ej. Nagual Tech Studio (opcional)' }),
    local: h('input', { placeholder: 'http://localhost:3000 (opcional, separa varios con coma)' }),
    prod: h('input', { placeholder: 'https://miproyecto.com (opcional, separa varios con coma)' }),
    loginUrl: h('input', { placeholder: 'https://miproyecto.com/login.html' }),
    resetUrl: h('input', { placeholder: 'https://miproyecto.com/reset-password.html' }),
    mailFromName: h('input', { placeholder: 'Ej. MiStudio' }),
    mailFromEmail: h('input', { type: 'email', placeholder: 'contacto@miproyecto.com (opcional)' }),
    smtpHost: h('input', { placeholder: 'smtp.hostinger.com (opcional; vacío = SMTP global)' }),
    smtpPort: h('input', { type: 'number', placeholder: '465 o 587' }),
    smtpUser: h('input', { placeholder: 'contacto@miproyecto.com' }),
    roles: h('input', { placeholder: 'studio_owner, ADMIN (separados por coma)' }),
    hours: h('input', { type: 'number', value: '24', min: '1' }),
    access: h('input', { type: 'number', value: '15', min: '1' }),
    minPw: h('input', { type: 'number', value: '6', min: '1' }),
    strong: h('input', { type: 'checkbox' }),
    provisioning: h('input', { type: 'checkbox' }),
  };
  const list = (v) => v.value.split(',').map((s) => s.trim()).filter(Boolean);
  const form = h('form', { class: 'card' },
    h('div', { class: 'row between', style: 'margin-bottom:8px' },
      h('h1', { style: 'margin:0' }, 'Nuevo proyecto'),
      h('a', { href: '#/', class: 'btn small ghost' }, '← Volver')),
    h('label', {}, 'Nombre del proyecto'), f.name,
    h('label', {}, 'Cliente (dueño del proyecto)'), f.customer,
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Orígenes de desarrollo (localhost)'), f.local),
      h('div', { class: 'grow' }, h('label', {}, 'Dominios de producción'), f.prod)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'URL de inicio de sesión (botón en correos)'), f.loginUrl),
      h('div', { class: 'grow' }, h('label', {}, 'URL de restablecer contraseña'), f.resetUrl)),
    h('div', { class: 'section-divider' }),
    h('h3', {}, 'Correo oficial del proyecto (opcional)'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre del remitente'), f.mailFromName),
      h('div', { class: 'grow' }, h('label', {}, 'Correo oficial remitente'), f.mailFromEmail)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'SMTP Host propio'), f.smtpHost),
      h('div', { class: 'grow' }, h('label', {}, 'Puerto SMTP'), f.smtpPort)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Usuario SMTP'), f.smtpUser),
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña SMTP'), smtpPass.wrap)),
    h('div', { class: 'section-divider' }),
    h('label', {}, 'Roles del proyecto'), f.roles,
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Duración de la sesión (horas)'), f.hours),
      h('div', { class: 'grow' }, h('label', {}, 'Vida del access token (minutos)'), f.access),
      h('div', { class: 'grow' }, h('label', {}, 'Largo mínimo de contraseña'), f.minPw)),
    h('label', { class: 'check-label' }, f.strong, 'Exigir letras y números en la contraseña'),
    h('label', { class: 'check-label' }, f.provisioning, 'Permitir creación y suspensión de usuarios por API (ej. tras pago)'),
    h('div', { style: 'margin-top:20px' }, h('button', { class: 'btn', type: 'submit' }, 'Crear proyecto')));

  form.addEventListener('submit', guard(form, async () => {
    const origins = [
      ...list(f.local).map((url) => ({ url, environment: 'development' })),
      ...list(f.prod).map((url) => ({ url, environment: 'production' })),
    ];
    const data = await api('/projects', 'POST', {
      name: f.name.value, customerName: f.customer.value, origins, roles: list(f.roles),
      loginUrl: f.loginUrl.value, resetUrl: f.resetUrl.value,
      mailFromName: f.mailFromName.value, mailFromEmail: f.mailFromEmail.value,
      smtpHost: f.smtpHost.value, smtpPort: f.smtpPort.value, smtpUser: f.smtpUser.value,
      ...(smtpPass.input.value ? { smtpPass: smtpPass.input.value } : {}),
      sessionHours: f.hours.value, accessTokenMinutes: f.access.value, minPasswordLength: f.minPw.value,
      requireStrongPassword: f.strong.checked, allowApiProvisioning: f.provisioning.checked,
    });
    showCredentials(data.project.id, data.clientId, data.clientSecret, 'Proyecto creado');
  }));
  render(form);
}

function envBlock(clientId, clientSecret) {
  return `AUTH_API_URL=${authApiUrl}\nAUTH_CLIENT_ID=${clientId}\nAUTH_CLIENT_SECRET=${clientSecret}`;
}

function showCredentials(projectId, clientId, clientSecret, title) {
  const block = envBlock(clientId, clientSecret);
  const copyBtn = h('button', { type: 'button', class: 'btn ghost' }, 'Copiar .env');
  copyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(block);
      copyBtn.textContent = 'Copiado ✓';
      setTimeout(() => { copyBtn.textContent = 'Copiar .env'; }, 2000);
    } catch {
      copyBtn.textContent = 'Selecciona y copia manualmente';
    }
  });
  render(h('div', { class: 'card' },
    h('h1', {}, title),
    msg('ok', 'Guarda el Client Secret ahora: no se volverá a mostrar. Si lo pierdes, tendrás que rotarlo.'),
    h('p', { class: 'muted' }, 'Pega estas 3 variables en el archivo .env del backend de tu proyecto:'),
    h('pre', {}, block),
    h('div', { class: 'row', style: 'margin-top:14px' },
      copyBtn,
      h('a', { href: `#/p/${projectId}`, class: 'btn' }, 'Ir al proyecto'))));
}

// ---------- Detalle de proyecto ----------
async function showProject(id, tab = 'users') {
  const { project } = await api(`/projects/${id}`);
  const root = h('div', {});
  const tabs = h('div', { class: 'tabs' },
    [['users', 'Usuarios'], ['sessions', 'Sesiones'], ['origins', 'Orígenes'], ['roles', 'Roles'], ['settings', 'Ajustes'], ['audit', 'Auditoría']]
      .map(([key, label]) => h('a', { href: `#/p/${id}/${key}`, class: `tab ${tab === key ? 'active' : ''}` }, label)));

  root.append(
    h('div', { class: 'row between', style: 'margin-bottom:10px' },
      h('div', { class: 'row' },
        h('a', { href: '#/', class: 'btn small ghost' }, '← Proyectos'),
        h('h1', { style: 'margin:0' }, project.name)),
      h('span', { class: `badge ${project.isActive ? 'ok' : 'off'}` }, project.isActive ? 'Activo' : 'Desactivado')),
    h('p', { class: 'muted', style: 'margin:0 0 16px' },
      project.customerName ? `Cliente: ${project.customerName} · ` : '',
      'Client ID: ', h('code', {}, project.clientId)),
    tabs);

  const body = h('div', {});
  root.append(body);
  render(root);
  const views = { users: tabUsers, sessions: tabSessions, origins: tabOrigins, roles: tabRoles, settings: tabSettings, audit: tabAudit };
  await (views[tab] || tabUsers)(body, project);
}

async function tabUsers(body, project) {
  const [{ users }, { project: full }] = await Promise.all([api(`/projects/${project.id}/users`), api(`/projects/${project.id}`)]);
  const refresh = () => showProject(project.id, 'users');

  if (canEdit()) {
    const pw = passwordField({ required: true, placeholder: 'Contraseña inicial' });
    const f = {
      username: h('input', { placeholder: 'admin' }),
      email: h('input', { type: 'email', placeholder: 'opcional@correo.com' }),
      mustChange: h('input', { type: 'checkbox' }),
      role: h('select', {}, h('option', { value: '' }, '— sin rol —'), full.roles.map((r) => h('option', { value: r.id }, r.name))),
    };
    const form = h('form', { class: 'card' },
      h('h3', {}, 'Crear usuario'),
      h('p', { class: 'muted' }, 'Puede ser solo usuario (ej. admin), solo correo, o ambos. Entra con cualquiera de los dos.'),
      h('div', { class: 'row' },
        h('div', { class: 'grow' }, h('label', {}, 'Usuario'), f.username),
        h('div', { class: 'grow' }, h('label', {}, 'Correo'), f.email),
        h('div', { class: 'grow' }, h('label', {}, 'Contraseña'), pw.wrap),
        h('div', { class: 'grow' }, h('label', {}, 'Rol'), f.role)),
      h('label', { class: 'check-label' }, f.mustChange, 'Obligar a cambiar la contraseña en el primer inicio de sesión'),
      h('div', { style: 'margin-top:14px' }, h('button', { class: 'btn', type: 'submit' }, 'Crear usuario')));
    form.addEventListener('submit', guard(form, async () => {
      await api(`/projects/${project.id}/users`, 'POST', {
        username: f.username.value, email: f.email.value, password: pw.input.value, roleId: f.role.value || null,
        mustChangePassword: f.mustChange.checked,
      });
      await refresh();
    }));
    body.append(form);
  }

  const search = h('input', { placeholder: 'Filtrar usuarios…', style: 'max-width:260px' });
  const tbody = h('tbody', {});

  const drawUsers = () => {
    const q = search.value.trim().toLowerCase();
    const list = q ? users.filter((u) => [u.username, u.email, u.role?.name].some((v) => String(v || '').toLowerCase().includes(q))) : users;

    tbody.replaceChildren(
      ...(list.length === 0
        ? [h('tr', {}, h('td', { colspan: '5', class: 'muted' }, 'No hay usuarios que coincidan.'))]
        : list.map((u) => {
            const locked = u.lockedUntil && new Date(u.lockedUntil) > new Date();
            return h('tr', {},
              h('td', {}, h('strong', {}, u.username)),
              h('td', {}, u.email || '—'),
              h('td', {}, u.role ? h('span', { class: 'badge' }, u.role.name) : '—'),
              h('td', {},
                h('span', { class: `badge ${u.isActive ? 'ok' : 'off'}` }, u.isActive ? 'Activo' : 'Inactivo'),
                u.mustChangePassword ? h('span', { class: 'badge warn', style: 'margin-left:6px' }, 'Debe cambiar clave') : null,
                u.recommendPasswordChange ? h('span', { class: 'badge', style: 'margin-left:6px' }, 'Clave temporal') : null,
                locked ? h('span', { class: 'badge off', style: 'margin-left:6px' }, `Bloqueado hasta ${new Date(u.lockedUntil).toLocaleTimeString()}`) : null),
              canEdit()
                ? h('td', { class: 'row' },
                    locked
                      ? h('button', { class: 'btn small', onclick: guard(body, async () => { await api(`/projects/${project.id}/users/${u.id}/unlock`, 'POST'); await refresh(); }) }, 'Desbloquear')
                      : null,
                    h('button', { class: 'btn small ghost', onclick: guard(body, async () => {
                      if (!confirm(`¿Cerrar todas las sesiones abiertas de ${u.username}?`)) return;
                      const r = await api(`/projects/${project.id}/users/${u.id}/sessions`, 'DELETE');
                      alert(`Sesiones cerradas: ${r.revoked}`);
                    }) }, 'Cerrar sesiones'),
                    h('button', { class: 'btn small ghost', onclick: guard(body, async () => {
                      const nextPw = prompt(`Nueva contraseña para ${u.username}:`);
                      if (!nextPw) return;
                      const must = confirm('¿Obligar al usuario a cambiar esta contraseña en su próximo inicio de sesión?\n\nAceptar = sí, Cancelar = no');
                      await api(`/projects/${project.id}/users/${u.id}`, 'PATCH', { password: nextPw, mustChangePassword: must });
                      alert('Contraseña actualizada');
                      await refresh();
                    }) }, 'Cambiar clave'),
                    h('button', { class: 'btn small ghost', onclick: guard(body, async () => {
                      await api(`/projects/${project.id}/users/${u.id}`, 'PATCH', { isActive: !u.isActive });
                      await refresh();
                    }) }, u.isActive ? 'Desactivar' : 'Activar'),
                    h('button', { class: 'btn small danger', onclick: guard(body, async () => {
                      if (!confirm(`¿Eliminar a ${u.username}?`)) return;
                      await api(`/projects/${project.id}/users/${u.id}`, 'DELETE');
                      await refresh();
                    }) }, 'Eliminar'))
                : h('td', {}));
          }))
    );
  };
  search.addEventListener('input', drawUsers);
  drawUsers();

  body.append(h('div', { class: 'card' },
    h('div', { class: 'row between', style: 'margin-bottom:14px' },
      h('h3', { style: 'margin:0' }, `Usuarios (${users.length})`),
      users.length > 0 ? search : null),
    users.length === 0
      ? h('p', { class: 'muted' }, 'Sin usuarios todavía.')
      : h('div', { class: 'table-wrap' },
          h('table', {},
            h('thead', {}, h('tr', {}, ['Usuario', 'Correo', 'Rol', 'Estado', canEdit() ? 'Acciones' : ''].map((t) => h('th', {}, t)))),
            tbody))));
}

async function tabOrigins(body, project) {
  const { project: full } = await api(`/projects/${project.id}`);
  const refresh = () => showProject(project.id, 'origins');

  if (canEdit()) {
    const url = h('input', { required: true, placeholder: 'https://miproyecto.com o http://localhost:3000' });
    const env = h('select', {}, h('option', { value: 'development' }, 'Desarrollo'), h('option', { value: 'production' }, 'Producción'));
    const form = h('form', { class: 'card' },
      h('h3', {}, 'Agregar origen'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, url), env, h('button', { class: 'btn', type: 'submit' }, 'Agregar')));
    form.addEventListener('submit', guard(form, async () => {
      await api(`/projects/${project.id}/origins`, 'POST', { url: url.value, environment: env.value });
      await refresh();
    }));
    body.append(form);
  }

  body.append(h('div', { class: 'card' },
    h('p', { class: 'muted' }, 'Si una petición trae cabecera Origin, debe estar en esta lista y activa. Al pasar a producción puedes desactivar los de desarrollo.'),
    full.origins.length === 0
      ? h('p', { class: 'muted' }, 'Sin orígenes registrados.')
      : h('div', { class: 'table-wrap' },
          h('table', {}, h('tbody', {}, full.origins.map((o) => h('tr', {},
            h('td', {}, h('code', {}, o.url)),
            h('td', {}, h('span', { class: 'badge' }, o.environment === 'development' ? 'Desarrollo' : 'Producción')),
            h('td', {}, h('span', { class: `badge ${o.isActive ? 'ok' : 'off'}` }, o.isActive ? 'Activo' : 'Inactivo')),
            canEdit()
              ? h('td', { class: 'row' },
                  h('button', { class: 'btn small ghost', onclick: guard(body, async () => { await api(`/projects/${project.id}/origins/${o.id}`, 'PATCH', { isActive: !o.isActive }); await refresh(); }) }, o.isActive ? 'Desactivar' : 'Activar'),
                  h('button', { class: 'btn small danger', onclick: guard(body, async () => { await api(`/projects/${project.id}/origins/${o.id}`, 'DELETE'); await refresh(); }) }, 'Eliminar'))
              : h('td', {}))))))));
}

async function tabRoles(body, project) {
  const { project: full } = await api(`/projects/${project.id}`);
  const refresh = () => showProject(project.id, 'roles');

  if (canEdit()) {
    const name = h('input', { required: true, placeholder: 'Nombre del rol (ej. studio_owner)' });
    const form = h('form', { class: 'card' }, h('h3', {}, 'Agregar rol'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, name), h('button', { class: 'btn', type: 'submit' }, 'Agregar')));
    form.addEventListener('submit', guard(form, async () => { await api(`/projects/${project.id}/roles`, 'POST', { name: name.value }); await refresh(); }));
    body.append(form);
  }

  body.append(h('div', { class: 'card' }, full.roles.length === 0 ? h('p', { class: 'muted' }, 'Sin roles.') :
    h('table', {}, h('tbody', {}, full.roles.map((r) => h('tr', {},
      h('td', {}, h('span', { class: 'badge' }, r.name)),
      canEdit()
        ? h('td', {}, h('button', { class: 'btn small danger', onclick: guard(body, async () => { await api(`/projects/${project.id}/roles/${r.id}`, 'DELETE'); await refresh(); }) }, 'Eliminar'))
        : h('td', {})))))));
}

async function tabSettings(body, project) {
  const readonly = !canEdit();
  const smtpPass = passwordField({
    autocomplete: 'new-password',
    disabled: readonly,
    placeholder: project.hasSmtpPassword ? 'Ya configurada (déjala vacía para mantenerla)' : 'Contraseña SMTP',
  });
  const f = {
    name: h('input', { value: project.name, disabled: readonly }),
    customer: h('input', { value: project.customerName || '', disabled: readonly }),
    loginUrl: h('input', { value: project.loginUrl || '', disabled: readonly }),
    resetUrl: h('input', { value: project.resetUrl || '', disabled: readonly }),
    mailFromName: h('input', { value: project.mailFromName || '', disabled: readonly }),
    mailFromEmail: h('input', { type: 'email', value: project.mailFromEmail || '', placeholder: 'contacto@miproyecto.com', disabled: readonly }),
    smtpHost: h('input', { value: project.smtpHost || '', placeholder: 'smtp.hostinger.com (vacío = SMTP global)', disabled: readonly }),
    smtpPort: h('input', { type: 'number', value: project.smtpPort || '', placeholder: '465 o 587', disabled: readonly }),
    smtpUser: h('input', { value: project.smtpUser || '', placeholder: 'contacto@miproyecto.com', disabled: readonly }),
    hours: h('input', { type: 'number', value: project.sessionHours, min: '1', disabled: readonly }),
    access: h('input', { type: 'number', value: project.accessTokenMinutes, min: '1', disabled: readonly }),
    minPw: h('input', { type: 'number', value: project.minPasswordLength, min: '1', disabled: readonly }),
    strong: h('input', { type: 'checkbox', checked: project.requireStrongPassword, disabled: readonly }),
    provisioning: h('input', { type: 'checkbox', checked: project.allowApiProvisioning, disabled: readonly }),
    active: h('input', { type: 'checkbox', checked: project.isActive, disabled: readonly }),
  };

  const form = h('form', { class: 'card' },
    h('h3', {}, 'Ajustes del proyecto'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre'), f.name),
      h('div', { class: 'grow' }, h('label', {}, 'Cliente (dueño del proyecto)'), f.customer)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'URL de inicio de sesión'), f.loginUrl),
      h('div', { class: 'grow' }, h('label', {}, 'URL de restablecer contraseña'), f.resetUrl)),
    h('div', { class: 'section-divider' }),
    h('h3', {}, 'Correo saliente'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre del remitente'), f.mailFromName),
      h('div', { class: 'grow' }, h('label', {}, 'Correo oficial remitente'), f.mailFromEmail)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'SMTP Host propio (vacío = global)'), f.smtpHost),
      h('div', { class: 'grow' }, h('label', {}, 'Puerto SMTP'), f.smtpPort)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Usuario SMTP'), f.smtpUser),
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña SMTP (cifrada en BD)'), smtpPass.wrap)),
    h('div', { class: 'section-divider' }),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Duración de la sesión (horas)'), f.hours),
      h('div', { class: 'grow' }, h('label', {}, 'Vida del access token (minutos)'), f.access),
      h('div', { class: 'grow' }, h('label', {}, 'Largo mínimo de contraseña'), f.minPw)),
    h('label', { class: 'check-label' }, f.strong, 'Exigir letras y números'),
    h('label', { class: 'check-label' }, f.provisioning, 'Permitir creación y suspensión de usuarios por API (ej. tras pago)'),
    h('label', { class: 'check-label' }, f.active, 'Proyecto activo'),
    h('p', { class: 'muted', style: 'margin-top:14px' }, 'Clave pública (JWKS): ', h('code', {}, project.jwksUrl || '')),
    !readonly ? h('div', { style: 'margin-top:16px' }, h('button', { class: 'btn', type: 'submit' }, 'Guardar cambios')) : null);

  if (!readonly) {
    form.addEventListener('submit', guard(form, async () => {
      await api(`/projects/${project.id}`, 'PATCH', {
        name: f.name.value, customerName: f.customer.value, loginUrl: f.loginUrl.value, resetUrl: f.resetUrl.value,
        mailFromName: f.mailFromName.value, mailFromEmail: f.mailFromEmail.value,
        smtpHost: f.smtpHost.value, smtpPort: f.smtpPort.value, smtpUser: f.smtpUser.value,
        ...(smtpPass.input.value ? { smtpPass: smtpPass.input.value } : {}),
        sessionHours: f.hours.value, accessTokenMinutes: f.access.value, minPasswordLength: f.minPw.value,
        requireStrongPassword: f.strong.checked, allowApiProvisioning: f.provisioning.checked, isActive: f.active.checked,
      });
      smtpPass.input.value = '';
      form.prepend(msg('ok', 'Cambios guardados correctamente'));
    }));
  }
  body.append(form);

  if (canEdit()) {
    const testTo = h('input', { type: 'email', required: true, placeholder: 'tu-correo@gmail.com' });
    const testMailForm = h('form', { class: 'card' },
      h('h3', {}, 'Probar correo saliente'),
      h('p', { class: 'muted' }, 'Envía un correo de prueba con el remitente oficial y el SMTP configurado arriba (guarda cambios antes de probar).'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, testTo), h('button', { class: 'btn', type: 'submit' }, 'Enviar prueba')));
    testMailForm.addEventListener('submit', guard(testMailForm, async () => {
      const r = await api(`/projects/${project.id}/test-email`, 'POST', { to: testTo.value });
      testMailForm.prepend(msg('ok', r.message));
    }));
    body.append(testMailForm);
  }

  if (isOwner()) {
    const danger = h('div', { class: 'card' }, h('h3', {}, 'Zona de riesgo'),
      h('p', { class: 'muted' }, 'Rotar credenciales genera un nuevo Client Secret y NUEVAS CLAVES RS256, e invalida TODAS las sesiones del proyecto.'),
      h('div', { class: 'row' },
        h('button', { class: 'btn ghost', onclick: guard(body, async () => {
          if (!confirm('¿Rotar credenciales? Deberás actualizar el .env del proyecto.')) return;
          const d = await api(`/projects/${project.id}/rotate-secret`, 'POST');
          showCredentials(project.id, d.clientId, d.clientSecret, 'Credenciales rotadas');
        }) }, 'Rotar credenciales'),
        h('button', { class: 'btn danger', onclick: guard(body, async () => {
          if (prompt(`Escribe "${project.name}" para eliminar el proyecto y TODOS sus usuarios:`) !== project.name) return;
          await api(`/projects/${project.id}`, 'DELETE');
          location.hash = '#/';
        }) }, 'Eliminar proyecto')));
    body.append(danger);
  }
}

async function tabSessions(body, project) {
  const { sessions } = await api(`/projects/${project.id}/sessions`);
  const refresh = () => showProject(project.id, 'sessions');
  body.append(h('div', { class: 'card' },
    h('h3', {}, `Sesiones activas (${sessions.length})`),
    h('p', { class: 'muted' }, 'Cada fila es un dispositivo con sesión abierta. Revocar una sesión la cierra de inmediato.'),
    sessions.length === 0 ? h('p', { class: 'muted' }, 'No hay sesiones activas.') :
      h('div', { class: 'table-wrap' },
        h('table', {}, h('thead', {}, h('tr', {}, ['Usuario', 'IP', 'Inicio', 'Último uso', 'Vence', canEdit() ? '' : ''].map((t) => h('th', {}, t)))),
          h('tbody', {}, sessions.map((s) => h('tr', {},
            h('td', {}, s.user?.username || '—'), h('td', {}, s.ip || '—'),
            h('td', {}, fmt(s.createdAt)), h('td', {}, fmt(s.lastUsedAt)), h('td', {}, fmt(s.expiresAt)),
            canEdit()
              ? h('td', {}, h('button', { class: 'btn small danger', onclick: guard(body, async () => {
                  await api(`/projects/${project.id}/sessions/${s.id}`, 'DELETE');
                  await refresh();
                }) }, 'Revocar'))
              : h('td', {}))))))));
}

async function tabAudit(body, project) {
  const { logs } = await api(`/projects/${project.id}/audit`);
  body.append(h('div', { class: 'card' },
    h('h3', {}, 'Registro de auditoría'),
    logs.length === 0 ? h('p', { class: 'muted' }, 'Sin eventos registrados.') :
      h('div', { class: 'table-wrap' },
        h('table', {}, h('thead', {}, h('tr', {}, ['Fecha', 'Evento', 'Identificador', 'IP'].map((t) => h('th', {}, t)))),
          h('tbody', {}, logs.map((l) => h('tr', {},
            h('td', {}, fmt(l.createdAt)),
            h('td', {}, h('code', {}, l.event)),
            h('td', {}, l.identifier || '—'),
            h('td', {}, l.ip || '—'))))))));
}

// ---------- Editar Perfil ----------
async function showProfile() {
  const root = h('div', {});
  root.append(
    h('div', { class: 'row between', style: 'margin-bottom:18px' },
      h('div', {},
        h('h1', { style: 'margin:0' }, 'Editar perfil'),
        h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Actualiza tus datos personales y tu contraseña de acceso')),
      h('a', { href: '#/', class: 'btn small ghost' }, '← Proyectos')));

  // 1. Datos personales
  const nameInput = h('input', { value: currentAdmin.name || '', placeholder: 'Tu nombre completo' });
  const profileForm = h('form', { class: 'card' },
    h('h3', {}, 'Información de la cuenta'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre'), nameInput),
      h('div', { class: 'grow' }, h('label', {}, 'Correo electrónico'), h('input', { value: currentAdmin.email, disabled: true })),
      h('div', { class: 'grow' }, h('label', {}, 'Rol en el panel'), h('input', { value: ROLE_LABELS[currentAdmin.role] || currentAdmin.role, disabled: true }))),
    h('div', { style: 'margin-top:14px' }, h('button', { class: 'btn', type: 'submit' }, 'Guardar nombre')));

  profileForm.addEventListener('submit', guard(profileForm, async () => {
    const res = await api('/profile', 'PATCH', { name: nameInput.value });
    updateTopbar(res.admin);
    profileForm.prepend(msg('ok', 'Perfil actualizado'));
  }));

  // 2. Cambiar contraseña (con ojo)
  const currentPw = passwordField({ required: true, autocomplete: 'current-password', placeholder: 'Contraseña actual' });
  const nextPw = passwordField({ required: true, autocomplete: 'new-password', minlength: '10', placeholder: 'Mínimo 10 caracteres' });
  const confirmPw = passwordField({ required: true, autocomplete: 'new-password', minlength: '10', placeholder: 'Repite la nueva contraseña' });
  const pwForm = h('form', { class: 'card' },
    h('h3', {}, 'Cambiar contraseña'),
    h('p', { class: 'muted' }, 'Usa una contraseña única de al menos 10 caracteres.'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña actual'), currentPw.wrap),
      h('div', { class: 'grow' }, h('label', {}, 'Nueva contraseña'), nextPw.wrap),
      h('div', { class: 'grow' }, h('label', {}, 'Confirmar nueva contraseña'), confirmPw.wrap)),
    h('div', { style: 'margin-top:16px' }, h('button', { class: 'btn', type: 'submit' }, 'Actualizar contraseña')));

  pwForm.addEventListener('submit', guard(pwForm, async () => {
    if (nextPw.input.value !== confirmPw.input.value) throw new Error('Las contraseñas no coinciden');
    await api('/change-password', 'POST', { currentPassword: currentPw.input.value, newPassword: nextPw.input.value });
    pwForm.reset();
    pwForm.prepend(msg('ok', 'Contraseña actualizada correctamente'));
  }));

  root.append(profileForm, pwForm);
  render(root);
}

// ---------- Agregar Colaborador + Lista de Colaboradores ----------
async function showCollaborators() {
  const root = h('div', {});
  root.append(
    h('div', { class: 'row between', style: 'margin-bottom:18px' },
      h('div', {},
        h('h1', { style: 'margin:0' }, 'Agregar colaborador'),
        h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Otorga acceso al panel con rol de Editor o Solo ver y administra a tu equipo')),
      h('a', { href: '#/', class: 'btn small ghost' }, '← Proyectos')));

  if (!isOwner()) {
    root.append(msg('info', 'Solo los propietarios pueden agregar o administrar colaboradores.'));
    render(root);
    return;
  }

  const collabSection = h('div', {});
  root.append(collabSection);
  render(root);
  await renderCollaborators(collabSection);
}

async function renderCollaborators(container) {
  const { collaborators } = await api('/collaborators');
  const reload = () => renderCollaborators(container);

  const pw = passwordField({ required: true, autocomplete: 'new-password', minlength: '10', placeholder: 'Mínimo 10 caracteres' });
  const genBtn = h('button', { type: 'button', class: 'btn small ghost', style: 'margin-top:6px' }, 'Generar clave segura');
  genBtn.addEventListener('click', () => {
    pw.input.value = generateStrongPassword();
    pw.input.type = 'text';
  });

  const f = {
    name: h('input', { placeholder: 'Nombre del colaborador' }),
    email: h('input', { type: 'email', required: true, placeholder: 'colaborador@empresa.com' }),
    role: h('select', {},
      h('option', { value: 'editor' }, 'Editor (crear y editar proyectos/usuarios)'),
      h('option', { value: 'viewer' }, 'Solo ver (solo lectura)'),
      h('option', { value: 'owner' }, 'Propietario (acceso total)')),
  };

  const addForm = h('form', { class: 'card' },
    h('h3', {}, 'Agregar colaborador'),
    h('p', { class: 'muted' }, 'Da acceso al panel de ID a tu equipo asignando su nivel de permisos: Editor o Solo ver.'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre'), f.name),
      h('div', { class: 'grow' }, h('label', {}, 'Correo'), f.email),
      h('div', { class: 'grow' }, h('label', {}, 'Rol'), f.role)),
    h('div', { style: 'max-width:360px' }, h('label', {}, 'Contraseña inicial'), pw.wrap, genBtn),
    h('div', { style: 'margin-top:16px' }, h('button', { class: 'btn', type: 'submit' }, '+ Agregar colaborador')));

  addForm.addEventListener('submit', guard(addForm, async () => {
    await api('/collaborators', 'POST', {
      name: f.name.value,
      email: f.email.value,
      password: pw.input.value,
      role: f.role.value,
    });
    await reload();
  }));

  const rows = collaborators.map((c) => {
    const isSelf = c.id === currentAdmin.id;
    const roleSelect = h('select', { class: 'inline-select', disabled: isSelf },
      h('option', { value: 'owner', selected: c.role === 'owner' }, 'Propietario'),
      h('option', { value: 'editor', selected: c.role === 'editor' }, 'Editor'),
      h('option', { value: 'viewer', selected: c.role === 'viewer' }, 'Solo ver'));

    roleSelect.addEventListener('change', guard(container, async () => {
      await api(`/collaborators/${c.id}`, 'PATCH', { role: roleSelect.value });
      await reload();
    }));

    return h('tr', {},
      h('td', {}, h('strong', {}, c.name || '—'), isSelf ? h('span', { class: 'badge role', style: 'margin-left:8px' }, 'Tú') : null),
      h('td', {}, c.email),
      h('td', {}, roleSelect),
      h('td', {}, h('span', { class: `badge ${c.isActive ? 'ok' : 'off'}` }, c.isActive ? 'Activo' : 'Inactivo')),
      h('td', { class: 'row' },
        !isSelf
          ? [
              h('button', { class: 'btn small ghost', onclick: guard(container, async () => {
                const newPw = prompt(`Nueva contraseña para ${c.email} (mínimo 10 caracteres):`);
                if (!newPw) return;
                await api(`/collaborators/${c.id}`, 'PATCH', { password: newPw });
                alert('Contraseña actualizada');
              }) }, 'Cambiar clave'),
              h('button', { class: 'btn small ghost', onclick: guard(container, async () => {
                await api(`/collaborators/${c.id}`, 'PATCH', { isActive: !c.isActive });
                await reload();
              }) }, c.isActive ? 'Desactivar' : 'Activar'),
              h('button', { class: 'btn small danger', onclick: guard(container, async () => {
                if (!confirm(`¿Eliminar al colaborador ${c.email}?`)) return;
                await api(`/collaborators/${c.id}`, 'DELETE');
                await reload();
              }) }, 'Eliminar'),
            ]
          : h('span', { class: 'subtle' }, 'Tu cuenta')));
  });

  const listCard = h('div', { class: 'card' },
    h('h3', {}, `Lista de colaboradores (${collaborators.length})`),
    h('div', { class: 'table-wrap' },
      h('table', {},
        h('thead', {}, h('tr', {}, ['Nombre', 'Correo', 'Rol', 'Estado', 'Acciones'].map((t) => h('th', {}, t)))),
        h('tbody', {}, rows))));

  container.replaceChildren(addForm, listCard);
}

// ---------- Router ----------
function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [pathPart, queryPart] = raw.split('?');
  const parts = (pathPart || '').split('/').filter(Boolean);
  const query = new URLSearchParams(queryPart || '');
  return { parts, query };
}

async function route() {
  closeAccountMenu();
  const { parts, query } = parseHash();

  // Rutas públicas (accesibles sin sesión)
  if (parts[0] === 'forgot-password') return showForgotPassword();
  if (parts[0] === 'reset-password') return showResetPassword(query.get('token'));
  if (parts[0] === 'login' && !currentAdmin) return showLogin();

  if (!currentAdmin) return showLogin();

  try {
    if (parts.length === 0) return await showProjects();
    if (parts[0] === 'new') return showNewProject();
    if (parts[0] === 'profile' || parts[0] === 'account') return await showProfile();
    if (parts[0] === 'collaborators') return await showCollaborators();
    if (parts[0] === 'p' && parts[1]) return await showProject(parts[1], parts[2]);
    await showProjects();
  } catch (err) {
    if (err.message !== 'Sesión expirada') render(msg('error', err.message));
  }
}

async function start() {
  const { parts } = parseHash();
  if (parts[0] === 'forgot-password' || parts[0] === 'reset-password') {
    await route();
    return;
  }
  try {
    const { admin } = await api('/me');
    updateTopbar(admin);
    api('/connection-info').then((d) => { authApiUrl = d.authApiUrl; }).catch(() => {});
    await route();
  } catch {
    currentAdmin = null;
    showLogin();
  }
}

// ---------- Modal legal (Privacidad / Términos) ----------
const LEGAL_CONTENT = {
  privacy: {
    title: 'Política de privacidad',
    paragraphs: [
      'ID · Access & Identity es un servicio de autenticación y gestión de identidades operado tecnológicamente por DESARROLLO TECNOLÓGICO DE ANTEQUERA S.A.S. DE C.V. (Nagual Tech Studio).',
      'Los datos personales y credenciales tratados por esta plataforma (correos electrónicos, nombres, registros de auditoría e identificadores de sesión) se utilizan exclusivamente para autenticar accesos, proteger cuentas y administrar los proyectos autorizados.',
      'Las contraseñas se almacenan únicamente mediante hash criptográfico irreversible, las llaves privadas de firma y credenciales SMTP se protegen cifradas en reposo y toda comunicación se transmite bajo cifrado HTTPS.',
    ],
  },
  terms: {
    title: 'Términos y condiciones',
    paragraphs: [
      'El acceso a la consola de administración de ID · Access & Identity está restringido a personal autorizado y colaboradores con permisos asignados.',
      'Cada administrador es responsable de resguardar sus credenciales, mantener activa su contraseña segura y utilizar los roles (Propietario, Editor, Solo ver) conforme a las políticas internas de DESARROLLO TECNOLÓGICO DE ANTEQUERA S.A.S. DE C.V. (Nagual Tech Studio).',
      'Todas las acciones administrativas relevantes quedan registradas en la bitácora de auditoría con fines de seguridad, trazabilidad y cumplimiento operativo.',
    ],
  },
};

const legalDialog = document.getElementById('legalDialog');
if (legalDialog) {
  const titleEl = document.getElementById('legalDialogTitle');
  const bodyEl = document.getElementById('legalDialogBody');
  document.querySelectorAll('[data-legal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const doc = LEGAL_CONTENT[btn.dataset.legal];
      if (!doc) return;
      titleEl.textContent = doc.title;
      bodyEl.replaceChildren(...doc.paragraphs.map((text) => h('p', {}, text)));
      legalDialog.showModal();
    });
  });
  document.getElementById('legalDialogClose')?.addEventListener('click', () => legalDialog.close());
  legalDialog.addEventListener('click', (e) => {
    if (e.target === legalDialog) legalDialog.close();
  });
}

// ---------- Menú desplegable de cuenta ----------
const accountMenu = document.getElementById('accountMenu');
const accountMenuBtn = document.getElementById('accountMenuBtn');
const accountDropdown = document.getElementById('accountDropdown');

if (accountMenu && accountMenuBtn && accountDropdown) {
  accountMenuBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const isOpen = !accountDropdown.hidden;
    if (isOpen) {
      closeAccountMenu();
    } else {
      accountDropdown.hidden = false;
      accountMenu.classList.add('open');
      accountMenuBtn.setAttribute('aria-expanded', 'true');
    }
  });
  accountDropdown.addEventListener('click', (e) => {
    if (e.target.closest('a, button')) closeAccountMenu();
  });
  document.addEventListener('click', (e) => {
    if (!accountMenu.contains(e.target)) closeAccountMenu();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeAccountMenu();
  });
}

document.getElementById('logoutBtn').addEventListener('click', async () => {
  closeAccountMenu();
  await api('/logout', 'POST').catch(() => {});
  currentAdmin = null;
  location.hash = '#/login';
  showLogin();
});
window.addEventListener('hashchange', route);
start();
