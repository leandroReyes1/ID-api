// Panel de administración de ID · Access & Identity (JS puro, sin dependencias).
// Se construye el DOM con textContent (sin innerHTML de datos) para evitar XSS.

const app = document.getElementById('app');
const topbar = document.getElementById('topbar');
let authApiUrl = location.origin;
let currentAdmin = null;
// Cache temporal en memoria de Client Secrets recién generados/rotados para mostrarlos al instante
const freshSecrets = new Map();

const ROLE_LABELS = {
  owner: 'Propietario',
  editor: 'Editor',
  viewer: 'Solo ver',
};

const PROJECT_ROLE_INFO = {
  superadmin: { label: 'SuperAdmin · Control', desc: 'Control total de plataforma (gestión global, suscripciones y panel privado)' },
  admin: { label: 'Administrador', desc: 'Control total de su negocio/estudio y gestión de su equipo' },
  staff: { label: 'Personal operativo (Staff)', desc: 'Acceso limitado para trabajadores (recepción, atención, caja, etc.)' },
};

const ROLE_ORDER = { superadmin: 0, admin: 1, staff: 2 };
const sortProjectRoles = (roles = []) =>
  [...roles].sort((a, b) => (ROLE_ORDER[a.name] ?? 99) - (ROLE_ORDER[b.name] ?? 99) || a.name.localeCompare(b.name));

const formatProjectRole = (name) => {
  const info = PROJECT_ROLE_INFO[name];
  return info ? `${name} — ${info.label}` : name;
};

const renderRoleBadge = (roleName) => {
  if (!roleName) return h('span', { class: 'subtle' }, '—');
  if (roleName === 'superadmin') {
    return h('span', { class: 'badge superadmin', title: PROJECT_ROLE_INFO.superadmin.desc }, '★ SuperAdmin · Control');
  }
  if (roleName === 'admin') {
    return h('span', { class: 'badge role', title: PROJECT_ROLE_INFO.admin.desc }, 'admin');
  }
  return h('span', { class: 'badge', title: PROJECT_ROLE_INFO[roleName]?.desc || roleName }, roleName);
};

const securityPolicyBox = (title = 'Regla de seguridad estándar (automática)') =>
  h('div', { class: 'default-roles-box' },
    h('div', { class: 'default-roles-title' }, title),
    h('div', { class: 'role-pill-row' },
      h('div', { class: 'role-pill' }, h('code', {}, '24 h'), h('span', {}, 'Sesión')),
      h('div', { class: 'role-pill' }, h('code', {}, '15 min'), h('span', {}, 'Access token')),
      h('div', { class: 'role-pill' }, h('code', {}, '3 intentos'), h('span', {}, 'Bloqueo 15 min')),
      h('div', { class: 'role-pill' }, h('code', {}, 'Mín. 8 chars'), h('span', {}, 'Contraseña')),
      h('div', { class: 'role-pill' }, h('code', {}, '24 h'), h('span', {}, 'Clave temporal'))));

const isOwner = () => currentAdmin?.role === 'owner';
const canEdit = () => currentAdmin?.role === 'owner' || currentAdmin?.role === 'editor';
// Todo proyecto creado por un Propietario (o legacy sin creador) solo puede ser dado de baja/alta por un Propietario
const canManageLifecycle = (project) => isOwner() || (canEdit() && project?.createdByRole === 'editor');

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

const copyButton = (text, label = 'Copiar') => {
  const btn = h('button', { type: 'button', class: 'btn small ghost' }, label);
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'Copiado ✓';
      setTimeout(() => { btn.textContent = label; }, 1800);
    } catch {
      btn.textContent = 'Copia manualmente';
    }
  });
  return btn;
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
  const archivedItem = document.getElementById('archivedMenuItem');
  if (archivedItem) archivedItem.hidden = !canEdit();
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
              h('td', {}, h('code', {}, p.liveEnabled && p.liveClientId ? p.liveClientId : p.clientId)),
              h('td', {}, String(p._count.users)),
              h('td', {},
                h('span', { class: `badge ${p.liveEnabled ? 'ok' : 'warn'}` }, p.liveEnabled ? 'Producción' : 'Pruebas'),
                !p.isActive ? h('span', { class: 'badge off', style: 'margin-left:6px' }, 'Desactivado') : null),
              h('td', {}, h('a', { href: `#/p/${p.id}/integration`, class: 'btn small ghost' }, 'Abrir')))))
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

// ---------- Nuevo proyecto (Modo Pruebas) ----------
function showNewProject() {
  if (!canEdit()) { location.hash = '#/'; return; }
  const f = {
    name: h('input', { required: true, placeholder: 'Ej. MiStudio' }),
    customer: h('input', { placeholder: 'Ej. Nagual Tech Studio (opcional)' }),
    localOrigins: h('input', { placeholder: 'Ej. http://localhost:3000, http://localhost:5173 (opcional)' }),
    provisioning: h('input', { type: 'checkbox', checked: true }),
  };
  const list = (v) => v.value.split(',').map((s) => s.trim()).filter(Boolean);

  const form = h('form', { class: 'card' },
    h('div', { class: 'row between', style: 'margin-bottom:8px' },
      h('div', {},
        h('h1', { style: 'margin:0' }, 'Nuevo proyecto'),
        h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Inicia en Modo Pruebas al instante. El dominio de producción y el correo los configuras cuando termines el registro.')),
      h('a', { href: '#/', class: 'btn small ghost' }, '← Volver')),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre del proyecto'), f.name),
      h('div', { class: 'grow' }, h('label', {}, 'Cliente (opcional)'), f.customer)),
    h('label', {}, 'Origen de pruebas (localhost, opcional)'),
    f.localOrigins,
    h('p', { class: 'subtle', style: 'margin:6px 0 0' }, 'Se guarda automáticamente en el entorno de Pruebas para que puedas conectar tu app local de inmediato.'),
    h('div', { class: 'default-roles-box' },
      h('div', { class: 'default-roles-title' }, 'Roles incluidos automáticamente'),
      h('div', { class: 'role-pill-row' },
        h('div', { class: 'role-pill' }, h('span', { class: 'badge superadmin' }, '★ SuperAdmin · Control'), h('span', {}, 'superadmin')),
        h('div', { class: 'role-pill' }, h('code', {}, 'admin'), h('span', {}, 'Administrador — negocio/estudio')),
        h('div', { class: 'role-pill' }, h('code', {}, 'staff'), h('span', {}, 'Personal operativo — panel limitado')))),
    securityPolicyBox('Regla de seguridad fija para ambos roles'),
    h('label', { class: 'check-label', style: 'margin-top:16px' }, f.provisioning, 'Permitir creación y suspensión de usuarios por API (ej. altas tras pago o creación de personal staff)'),
    h('div', { style: 'margin-top:20px' }, h('button', { class: 'btn', type: 'submit' }, 'Crear proyecto y obtener claves de prueba')));

  form.addEventListener('submit', guard(form, async () => {
    const origins = list(f.localOrigins).map((url) => ({ url, environment: 'development' }));
    const data = await api('/projects', 'POST', {
      name: f.name.value,
      customerName: f.customer.value,
      origins,
      allowApiProvisioning: f.provisioning.checked,
    });
    freshSecrets.set(data.project.id, { test: data.clientSecret });
    location.hash = `#/p/${data.project.id}/integration?env=test`;
  }));
  render(form);
}

function envBlock(clientId, clientSecret, envLabel) {
  return [
    `# ID · Access & Identity (${envLabel})`,
    `AUTH_API_URL=${authApiUrl}`,
    `AUTH_CLIENT_ID=${clientId}`,
    `AUTH_CLIENT_SECRET=${clientSecret || '<TU_CLIENT_SECRET>'}`,
  ].join('\n');
}

function loginSnippet(clientId, clientSecret) {
  return `// Ejemplo en tu backend (Node.js / Express) → Login contra ID
const res = await fetch('${authApiUrl}/api/v1/auth/login', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-Client-Id': '${clientId}',
    'X-Client-Secret': '${clientSecret || '<TU_CLIENT_SECRET>'}',
  },
  body: JSON.stringify({
    identifier: email, // correo o usuario
    password,
  }),
});

const data = await res.json();
// Respuesta 200 OK:
// {
//   token: "eyJ...",           // Access token JWT (15 min)
//   refreshToken: "uuid.hex",  // Refresh token (24 horas)
//   expiresIn: 900,
//   user: { id, username, email, role } // role: "superadmin" | "admin" | "staff"
// }`;
}

function provisionSnippet(clientId, clientSecret) {
  return `// Crear cuenta (admin o staff) desde el backend de tu proyecto
const res = await fetch('${authApiUrl}/api/v1/users/provision', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-Client-Id': '${clientId}',
    'X-Client-Secret': '${clientSecret || '<TU_CLIENT_SECRET>'}',
    'Idempotency-Key': 'alta-' + Date.now(),
  },
  body: JSON.stringify({
    email: 'recepcion@miempresa.com',
    recoveryEmail: 'respaldo@gmail.com', // opcional: correo de recuperación
    name: 'Ana Recepción',
    role: 'staff',                       // 'superadmin' | 'admin' | 'staff'
    sendEmail: true,                     // envía clave temporal por correo
    passwordChangeMode: 'recommended',   // 'recommended' | 'required' | 'none'
  }),
});`;
}

function getMissingProductionFields(project) {
  const missing = [];
  const hasProdOrigin = (project.origins || []).some((o) => o.environment === 'production' && o.isActive);
  if (!hasProdOrigin) missing.push('Dominio de producción');
  if (!project.loginUrl) missing.push('URL de inicio de sesión');
  if (!project.resetUrl) missing.push('URL de restablecer contraseña');
  if (!project.mailFromName) missing.push('Nombre del remitente');
  if (!project.mailFromEmail) missing.push('Correo oficial remitente');
  if (!project.smtpHost) missing.push('SMTP Host');
  if (!project.smtpPort) missing.push('Puerto SMTP');
  if (!project.smtpUser) missing.push('Usuario SMTP');
  if (!project.hasSmtpPassword) missing.push('Contraseña SMTP');
  return missing;
}

// ---------- Detalle de proyecto ----------
async function showProject(id, tab = 'integration', query = new URLSearchParams()) {
  const { project } = await api(`/projects/${id}`);
  const missingProd = getMissingProductionFields(project);
  const registrationComplete = Boolean(project.liveEnabled) && missingProd.length === 0;
  const root = h('div', {});
  const tabs = h('div', { class: 'tabs' },
    [
      ['integration', 'Claves e integración'],
      ['prompt', 'Instrucciones IA'],
      ['users', 'Usuarios'],
    ].map(([key, label]) => h('a', { href: `#/p/${id}/${key}`, class: `tab ${tab === key ? 'active' : ''}` }, label)));

  const headerRight = h('div', { class: 'row' },
    !project.isActive ? h('span', { class: 'badge off' }, 'De baja') : null,
    !project.archivedAt && registrationComplete && canEdit() && tab !== 'activate'
      ? h('a', { href: `#/p/${id}/activate`, class: 'btn small ghost' }, 'Editar registro')
      : null,
    !project.archivedAt && canManageLifecycle(project)
      ? h('button', {
          type: 'button',
          class: 'btn small danger',
          onclick: () => openLifecycleModal(project, 'archive', () => { location.hash = '#/'; }),
        }, 'Dar de baja')
      : null,
    project.archivedAt && canManageLifecycle(project)
      ? h('button', {
          type: 'button',
          class: 'btn small',
          onclick: () => openLifecycleModal(project, 'restore', () => showProject(id, tab, query)),
        }, 'Dar de alta')
      : null);

  root.append(
    h('div', { class: 'row between', style: 'margin-bottom:10px' },
      h('div', { class: 'row' },
        h('a', { href: project.archivedAt ? '#/archived' : '#/', class: 'btn small ghost' }, project.archivedAt ? '← De baja' : '← Proyectos'),
        h('h1', { style: 'margin:0' }, project.name)),
      headerRight),
    project.customerName
      ? h('p', { class: 'muted', style: 'margin:0 0 14px' }, `Cliente: ${project.customerName}`)
      : null,
    project.archivedAt
      ? msg('error', 'Este proyecto está dado de baja: todas sus claves (Pruebas y Producción) están desactivadas. Puedes reactivarlo con verificación por correo.')
      : null,
    !project.archivedAt && !registrationComplete && canEdit() && tab !== 'activate'
      ? h('div', { class: 'setup-banner' },
          h('p', { class: 'setup-banner-text' },
            h('strong', {}, 'Registro de producción pendiente: '),
            !project.liveEnabled
              ? 'Ya puedes integrar tu login con las claves de prueba. Cuando tengas tu dominio https:// y correo listos, termina el registro para activar las claves de producción.'
              : `Aún faltan campos por completar (${missingProd.join(', ')}). Complétalos para finalizar el registro.`),
          h('a', { href: `#/p/${id}/activate`, class: 'btn small' }, 'Terminar registro →'))
      : null,
    tabs);

  const body = h('div', {});
  root.append(body);
  render(root);
  const views = {
    integration: tabIntegration,
    prompt: tabAiPrompt,
    activate: tabActivateProduction,
    users: tabUsers,
    sessions: tabSessions,
    origins: tabOrigins,
    roles: tabRoles,
    settings: tabSettings,
    audit: tabAudit,
  };
  await (views[tab] || tabIntegration)(body, project, query);
}

// ---------- Pestaña: Claves e integración (Submenú Pruebas / Producción) ----------
async function tabIntegration(body, project, query = new URLSearchParams()) {
  const activeEnv =
    query.get('env') === 'test'
      ? 'test'
      : query.get('env') === 'production'
        ? 'production'
        : project.liveEnabled
          ? 'production'
          : 'test';

  const switcher = h('div', { class: 'env-switcher' },
    h('a', { href: `#/p/${project.id}/integration?env=test`, class: `env-tab test ${activeEnv === 'test' ? 'active' : ''}` },
      'Pruebas',
      h('span', { class: 'badge warn' }, 'Activo')),
    h('a', { href: `#/p/${project.id}/integration?env=production`, class: `env-tab ${activeEnv === 'production' ? 'active' : ''}` },
      'Producción',
      h('span', { class: `badge ${project.liveEnabled ? 'ok' : ''}` }, project.liveEnabled ? 'Activo' : 'Pendiente')));
  body.append(switcher);

  if (activeEnv === 'production' && !project.liveEnabled) {
    body.append(h('div', { class: 'card' },
      h('h2', {}, 'Claves de Producción aún no activadas'),
      h('p', { class: 'muted' }, 'Para generar y activar tus claves de producción (Live), completa el registro con tu dominio real https://, URLs de acceso y correo saliente del proyecto.'),
      canEdit()
        ? h('div', { style: 'margin-top:16px' },
            h('a', { href: `#/p/${project.id}/activate`, class: 'btn' }, 'Terminar registro y activar producción →'))
        : msg('info', 'Solicita a un propietario o editor que complete el registro de producción.')));
    return;
  }

  const isProd = activeEnv === 'production';
  const envLabel = isProd ? 'Producción' : 'Pruebas';
  const activeClientId = isProd ? project.liveClientId : project.clientId;
  const cached = freshSecrets.get(project.id) || {};
  const activeSecret = isProd ? cached.production : cached.test;
  const envText = envBlock(activeClientId, activeSecret, envLabel);

  const credCard = h('div', { class: 'card' },
    h('div', { class: 'row between', style: 'margin-bottom:10px' },
      h('div', {},
        h('h2', { style: 'margin:0' }, `Credenciales de ${envLabel}`),
        h('p', { class: 'muted', style: 'margin:4px 0 0' },
          isProd
            ? 'Usar únicamente en tu servidor y dominio real https://.'
            : 'Úsalas para implementar y probar el login en tu entorno local (localhost).')),
      h('span', { class: `badge ${isProd ? 'ok' : 'warn'}` }, isProd ? 'LIVE · Producción' : 'SANDBOX · Pruebas')),
    activeSecret
      ? msg('ok', 'Guarda este Client Secret ahora: por seguridad solo se muestra una vez al crear o rotar.')
      : msg('info', 'El Client Secret está cifrado/hasheado en la base de datos. Si lo necesitas de nuevo, puedes rotarlo abajo.'),
    h('div', { class: 'code-head' },
      h('strong', {}, 'Variables de entorno (.env)'),
      h('div', { class: 'row' },
        copyButton(activeClientId, 'Copiar Client ID'),
        copyButton(envText, 'Copiar .env'),
        isOwner()
          ? h('button', {
              type: 'button',
              class: 'btn small ghost',
              onclick: guard(body, async () => {
                if (!confirm(`¿Rotar la clave secreta de ${envLabel}? Deberás actualizar el .env de tu proyecto.`)) return;
                const d = await api(`/projects/${project.id}/rotate-secret`, 'POST', { env: isProd ? 'production' : 'test' });
                const prev = freshSecrets.get(project.id) || {};
                freshSecrets.set(project.id, { ...prev, [isProd ? 'production' : 'test']: d.clientSecret });
                await showProject(project.id, 'integration', new URLSearchParams(`env=${activeEnv}`));
              }),
            }, `Rotar clave de ${envLabel}`)
          : null)),
    h('pre', {}, envText));

  const endpoints = [
    ['POST', 'post', `${authApiUrl}/api/v1/auth/login`, 'Iniciar sesión (superadmin, admin o staff)'],
    ['POST', 'post', `${authApiUrl}/api/v1/auth/refresh`, 'Renovar access token (15 min)'],
    ['POST', 'post', `${authApiUrl}/api/v1/auth/verify`, 'Verificar access token'],
    ['POST', 'post', `${authApiUrl}/api/v1/auth/logout`, 'Cerrar sesión'],
    ['POST', 'post', `${authApiUrl}/api/v1/auth/change-password`, 'Cambiar contraseña (requiere actual)'],
    ['POST', 'post', `${authApiUrl}/api/v1/auth/request-email-change`, 'Solicitar cambio de correo (envía código OTP)'],
    ['POST', 'post', `${authApiUrl}/api/v1/auth/confirm-email-change`, 'Confirmar cambio de correo con código OTP'],
    ['PATCH', 'patch', `${authApiUrl}/api/v1/auth/recovery-email`, 'Registrar o cambiar correo de recuperación'],
    ['POST', 'post', `${authApiUrl}/api/v1/auth/forgot-password`, 'Enviar enlace de recuperación (principal o respaldo)'],
    ['POST', 'post', `${authApiUrl}/api/v1/users/provision`, 'Crear usuario / staff desde tu backend'],
    ['PATCH', 'patch', `${authApiUrl}/api/v1/users/:userId/status`, 'Activar o suspender usuario por API'],
    ['GET', 'get', `${authApiUrl}/api/v1/jwks/${activeClientId}`, 'Clave pública RS256 (JWKS)'],
  ];

  const allEndpointsText = [
    `# Endpoints ID · Access & Identity — ${project.name} (${envLabel})`,
    ...endpoints.map(([method, , url, desc]) => `${method.padEnd(5)} ${url}  # ${desc}`),
  ].join('\n');

  const endpointsCard = h('div', { class: 'card' },
    h('div', { class: 'row between', style: 'margin-bottom:10px' },
      h('div', {},
        h('h3', { style: 'margin:0' }, `Endpoints de API (${envLabel})`),
        h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Envía siempre las cabeceras X-Client-Id y X-Client-Secret desde tu backend.')),
      copyButton(allEndpointsText, 'Copiar todos')),
    h('div', { class: 'table-wrap' },
      h('table', {},
        h('thead', {}, h('tr', {}, ['Método', 'Endpoint', 'Uso', ''].map((t) => h('th', {}, t)))),
        h('tbody', {}, endpoints.map(([method, cls, url, desc]) =>
          h('tr', {},
            h('td', {}, h('span', { class: `method-badge ${cls}` }, method)),
            h('td', {}, h('code', {}, url)),
            h('td', { class: 'muted' }, desc),
            h('td', {}, copyButton(url, 'Copiar'))))))));

  const loginCode = loginSnippet(activeClientId, activeSecret);
  const provCode = provisionSnippet(activeClientId, activeSecret);
  const structureCard = h('div', { class: 'card' },
    h('h3', {}, 'Estructura lista para tu Login e Integración'),
    h('div', { class: 'code-head' },
      h('span', { class: 'muted' }, '1. Petición de Login y respuesta esperada'),
      copyButton(loginCode, 'Copiar login')),
    h('pre', {}, loginCode),
    h('div', { class: 'code-head' },
      h('span', { class: 'muted' }, '2. Crear cuentas (admin / staff) desde el panel de tu proyecto'),
      copyButton(provCode, 'Copiar provisión')),
    h('pre', {}, provCode));

  body.append(credCard, endpointsCard, structureCard);
}

// ---------- Pestaña: Instrucciones IA (Prompt listo para agente de IA) ----------
function buildAiPrompt(project, { env, scope, stack }) {
  const isProd = env === 'production' && project.liveEnabled && project.liveClientId;
  const envLabel = isProd ? 'Producción (Live)' : 'Pruebas (Sandbox)';
  const clientId = isProd ? project.liveClientId : project.clientId;
  const jwksUrl = `${authApiUrl}/api/v1/jwks/${clientId}`;
  const rolesList = (project.roles || []).map((r) => r.name);
  const rolesText = rolesList.length ? rolesList.join(', ') : 'superadmin, admin, staff';

  const includeAuth = scope === 'full' || scope === 'auth';
  const includeProvision = scope === 'full' || scope === 'provision';

  const lines = [
    `Actúa como un ingeniero de software senior full-stack especialista en seguridad e identidad.`,
    `Implementa en el proyecto "${project.name}" la integración completa con nuestro servidor centralizado de autenticación **ID · Access & Identity**, desde la estructura del Login y protección de roles hasta el perfil del usuario, cambio de correo con código OTP y recuperación de acceso.`,
    '',
    `## 1. Credenciales y entorno (${envLabel})`,
    `- **URL base de ID:** ${authApiUrl}`,
    `- **Entorno:** ${envLabel}`,
    `- **AUTH_CLIENT_ID:** \`${clientId}\``,
    `- **JWKS público (RS256):** ${jwksUrl}`,
    `- **Roles del proyecto:** \`${rolesText}\``,
    ...(stack ? [`- **Stack / contexto del proyecto:** ${stack}`] : []),
    '',
    `Configura estas variables en el \`.env\` del backend (NUNCA expongas \`AUTH_CLIENT_SECRET\` al navegador ni lo subas a Git):`,
    '```env',
    `AUTH_API_URL=${authApiUrl}`,
    `AUTH_CLIENT_ID=${clientId}`,
    `AUTH_CLIENT_SECRET=<PEGAR_AQUI_TU_CLIENT_SECRET>`,
    '```',
    '',
    `## 2. Reglas de arquitectura obligatorias`,
    `1. **Cero contraseñas locales:** NO guardes contraseñas ni construyas tablas propias de login/sesiones en la BD de "${project.name}". Toda autenticación, hash bcrypt, sesiones rotativas, bloqueo por fuerza bruta y correos de verificación los gestiona **ID**.`,
    `2. **Comunicación servidor → servidor:** Todas las peticiones a \`${authApiUrl}\` deben salir desde el backend de "${project.name}" incluyendo siempre:`,
    `   - \`Content-Type: application/json\``,
    `   - \`X-Client-Id: process.env.AUTH_CLIENT_ID\``,
    `   - \`X-Client-Secret: process.env.AUTH_CLIENT_SECRET\``,
    `3. **Regla fija de seguridad en ID:**`,
    `   - Access token JWT (RS256): **15 minutos**.`,
    `   - Refresh token rotativo: **24 horas**.`,
    `   - Bloqueo temporal automático tras **3 intentos fallidos** (15 minutos).`,
    `   - Contraseña mínima: **8 caracteres**.`,
    `   - Contraseña temporal (provisión): **expira en 24 horas** si no se cambia (\`403 TEMP_PASSWORD_EXPIRED\`; se recupera vía \`/forgot-password\`).`,
    `4. **Roles y separación de permisos (\`superadmin\`, \`admin\` y \`staff\`):**`,
    `   - \`superadmin\`: rol exclusivo del panel privado de control de plataforma (gestión global, suscripciones y soporte). Nunca debe poder auto-registrarse públicamente; solo se asigna desde la consola de ID o vía API servidor-a-servidor.`,
    `   - \`admin\`: acceso total al panel de su negocio/estudio dentro de "${project.name}" y gestión de su personal \`staff\`.`,
    `   - \`staff\`: panel operativo limitado (recepción/atención/caja). Oculta módulos administrativos en UI **y protege cada ruta restringida en el backend devolviendo \`403 Forbidden\`**.`,
    `   - En la BD de "${project.name}" guarda únicamente el \`auth_user_id\` (\`user.id\` / \`sub\` devuelto por ID) enlazado al registro de negocio (sucursal/estudio/perfil interno).`,
    '',
  ];

  if (includeAuth) {
    lines.push(
      `## 3. Estructura completa del Login y Sesiones`,
      `### 3.1 Pantalla \`/login\``,
      `- Campos: **Correo electrónico o usuario** (\`identifier\`) y **Contraseña** (\`password\`) con botón de ver/ocultar contraseña (ícono de ojo).`,
      `- Enlace visible **¿Olvidaste tu contraseña?** → \`/forgot-password\`.`,
      `- Manejo claro de errores: \`401\` ("Credenciales inválidas o cuenta bloqueada temporalmente") y \`429\` ("Demasiados intentos, espera 15 minutos").`,
      `- Al iniciar sesión con éxito:`,
      `  - Si \`user.mustChangePassword === true\` → redirigir obligatoriamente a \`/change-password?first=1\`.`,
      `  - Si \`user.recommendPasswordChange === true\` → mostrar un banner no bloqueante sugiriendo cambiar la contraseña temporal.`,
      `  - Redirigir según \`user.role\` (\`admin\` → panel completo; \`staff\` → vista operativa limitada).`,
      '',
      `### 3.2 Rutas proxy y cookies en el backend de "${project.name}"`,
      `- \`POST /api/auth/login\` → reenvía \`{ identifier, password }\` a \`POST ${authApiUrl}/api/v1/auth/login\`.`,
      `  - Respuesta de ID: \`{ token, refreshToken, tokenType, expiresIn, sessionExpiresAt, user: { id, username, email, recoveryEmail, role, mustChangePassword, recommendPasswordChange } }\`.`,
      `  - Guarda \`token\` (15 min) y \`refreshToken\` (24 h) en cookies \`HttpOnly\`, \`SameSite=Lax\` y \`Secure\` en producción. Devuelve solo \`{ user }\` al frontend.`,
      `- \`POST /api/auth/refresh\` → toma el \`refreshToken\` de la cookie, llama a \`POST ${authApiUrl}/api/v1/auth/refresh\` y reemplaza ambas cookies con los tokens nuevos (rotación). Si ID devuelve \`401\`, borra cookies y redirige a \`/login\`.`,
      `- \`POST /api/auth/logout\` → llama a \`POST ${authApiUrl}/api/v1/auth/logout\` con \`{ refreshToken }\` y borra cookies.`,
      `- \`POST /api/auth/logout-all\` → llama a \`POST ${authApiUrl}/api/v1/auth/logout-all\` (Header \`Authorization: Bearer <token>\`) para cerrar todos los dispositivos.`,
      `- \`GET /api/auth/me\` → consulta \`GET ${authApiUrl}/api/v1/auth/me\` (Header \`Authorization: Bearer <token>\`) para hidratar la sesión actual.`,
      `- **Middlewares obligatorios:**`,
      `  - \`requireAuth\`: lee \`token\` de la cookie, valida contra \`POST ${authApiUrl}/api/v1/auth/verify\` (o firma RS256 con \`${jwksUrl}\`). Si expiró pero existe \`refreshToken\`, intenta refrescar automáticamente una vez.`,
      `  - \`requireRole(...roles)\`: verifica que \`req.user.role\` esté permitido (ej. \`requireRole('admin')\`); si no, responde \`403 Forbidden\`.`,
      '',
      `## 4. Editar perfil: Contraseña, Cambio de correo (OTP) y Correo de recuperación`,
      `- **Cambiar contraseña (\`/change-password\` y pestaña en Perfil):**`,
      `  - Pide contraseña actual, nueva contraseña (mín. 8 chars) y confirmación (con ojito).`,
      `  - Backend llama a \`POST ${authApiUrl}/api/v1/auth/change-password\` con \`Authorization: Bearer <token>\` y \`{ currentPassword, newPassword }\` (cierra otras sesiones activas automáticamente).`,
      `- **Cambiar correo electrónico en 2 pasos (verificación por código de 6 dígitos):**`,
      `  - **Paso 1 (solicitar código):** formulario con \`Nuevo correo\`, \`Contraseña actual\` y opción de destino (\`sendTo: "new_email"\` por defecto, o \`"recovery_email"\` si el usuario elige recibir el código en su correo de recuperación).`,
      `    - Backend llama a \`POST ${authApiUrl}/api/v1/auth/request-email-change\` con \`Authorization: Bearer <token>\` y \`{ newEmail, currentPassword, sendTo }\`.`,
      `    - ID envía un código OTP de 6 dígitos (válido 15 min) y responde \`{ message, pendingEmail, sentTo, expiresInMinutes: 15 }\`.`,
      `  - **Paso 2 (ingresar código):** al recibir \`200 OK\`, mostrar el campo numérico de 6 dígitos para que el usuario ingrese el código recibido.`,
      `    - Backend llama a \`POST ${authApiUrl}/api/v1/auth/confirm-email-change\` con \`Authorization: Bearer <token>\` y \`{ code }\`.`,
      `    - Máximo 3 intentos fallidos (si falla 3 veces devuelve \`EMAIL_CODE_EXHAUSTED\` y debe solicitar uno nuevo). Al confirmar devuelve \`{ message, user }\` con el correo actualizado.`,
      `- **Correo de recuperación en el perfil:**`,
      `  - Mostrar \`user.recoveryEmail\` actual y permitir agregarlo o actualizarlo llamando a \`PATCH ${authApiUrl}/api/v1/auth/recovery-email\` con \`Authorization: Bearer <token>\` y \`{ recoveryEmail, currentPassword }\`.`,
      '',
      `## 5. Recuperación de contraseña (\`/forgot-password\` y \`/reset-password\`)`,
      `- **Pantalla \`/forgot-password\`:**`,
      `  - Formulario con campo de correo electrónico y opción **"¿Perdiste acceso a tu correo principal? Enviar a mi correo de recuperación"** (\`useRecoveryEmail: true\`).`,
      `  - Backend llama a \`POST ${authApiUrl}/api/v1/auth/forgot-password\` con \`{ email, useRecoveryEmail }\`.`,
      `  - Nota: ID acepta tanto el correo principal (con \`useRecoveryEmail: true\` lo redirige al correo de respaldo) como escribir directamente el correo de recuperación.`,
      `  - Mostrar siempre mensaje genérico al usuario ("Si el correo está registrado, enviamos un enlace de recuperación válido por 15 minutos").`,
      `- **Pantalla \`/reset-password\`:**`,
      `  - Lee \`?token=...\` de la URL, pide \`Nueva contraseña\` y \`Confirmar contraseña\` (mín. 8 chars, con ojito).`,
      `  - Backend llama a \`POST ${authApiUrl}/api/v1/auth/reset-password\` con \`{ token, newPassword }\`.`,
      `  - Al responder \`200 OK\`, mostrar confirmación y redirigir a \`/login\`.`,
      ''
    );
  }

  if (includeProvision) {
    lines.push(
      `## ${includeAuth ? '6' : '3'}. Suscripción / Alta de clientes y gestión de personal \`staff\` por API`,
      `- **Al suscribirse un cliente (\`role: "admin"\`):**`,
      `  - En el formulario de suscripción/registro pide **correo principal** y **correo de recuperación (\`recoveryEmail\`)** para que quede guardado desde el inicio.`,
      `  - Desde el backend (ej. tras confirmar pago) llama a \`POST ${authApiUrl}/api/v1/users/provision\` con cabecera \`Idempotency-Key: <id-unico-pago>\`:`,
      '```json',
      '{',
      '  "email": "dueno@negocio.com",',
      '  "recoveryEmail": "respaldo@gmail.com",',
      '  "name": "Nombre del cliente",',
      '  "role": "admin",',
      '  "sendEmail": true,',
      '  "passwordChangeMode": "recommended"',
      '}',
      '```',
      `  - Guarda el \`user.id\` devuelto como \`auth_user_id\` en la BD de "${project.name}".`,
      `- **Panel del \`admin\` para dar de alta y suspender personal \`staff\` (recepcionistas/trabajadores):**`,
      `  - Solo visible y permitido para \`role === 'admin'\`.`,
      `  - Alta: llama a \`POST ${authApiUrl}/api/v1/users/provision\` con \`role: "staff"\`, \`email\`, \`recoveryEmail\` (opcional) y \`name\`, guardando \`auth_user_id\` ligado al negocio del admin.`,
      `  - Suspender / reactivar: llama a \`PATCH ${authApiUrl}/api/v1/users/:userId/status\` con \`{ "isActive": false }\` (ID revoca todas las sesiones activas de ese trabajador al instante).`,
      ''
    );
  }

  lines.push(
    `## Plan de ejecución y verificación`,
    `1. Antes de editar archivos, inspecciona la estructura del repositorio de "${project.name}" y preséntame un plan conciso de archivos a crear/modificar.`,
    `2. Implementa el servicio cliente hacia ID, las rutas del backend, los middlewares \`requireAuth\` / \`requireRole\` y todas las pantallas de UI descritas arriba.`,
    `3. Verifica al final: login como \`admin\` y \`staff\`, refresco de sesión, bloqueo de rutas admin para \`staff\` (\`403\`), cambio de contraseña, flujo de cambio de correo con código de 6 dígitos, actualización de correo de recuperación y flujo completo de \`/forgot-password\` → \`/reset-password\`.`
  );

  return lines.join('\n');
}

async function tabAiPrompt(body, project, query = new URLSearchParams()) {
  const activeEnv =
    query.get('env') === 'production' && project.liveEnabled
      ? 'production'
      : query.get('env') === 'test'
        ? 'test'
        : project.liveEnabled
          ? 'production'
          : 'test';

  const envSelect = h('select', {},
    h('option', { value: 'test', selected: activeEnv === 'test' }, 'Pruebas (Sandbox)'),
    h('option', { value: 'production', selected: activeEnv === 'production', disabled: !project.liveEnabled },
      project.liveEnabled ? 'Producción (Live)' : 'Producción (activa tras terminar registro)'));

  const scopeSelect = h('select', {},
    h('option', { value: 'full' }, 'Integración completa (Login + Roles admin/staff + Provisión por API)'),
    h('option', { value: 'auth' }, 'Solo Login, sesiones, recuperación y roles (admin/staff)'),
    h('option', { value: 'provision' }, 'Solo creación y suspensión de usuarios / staff por API'));

  const stackInput = h('input', {
    placeholder: 'Ej. Next.js 15 + Prisma + PostgreSQL (opcional)',
  });

  const pre = h('pre', { class: 'prompt-pre' });
  const copyWrap = h('div', {});

  const refreshPrompt = () => {
    const text = buildAiPrompt(project, {
      env: envSelect.value,
      scope: scopeSelect.value,
      stack: stackInput.value.trim(),
    });
    pre.textContent = text;
    const btn = copyButton(text, 'Copiar prompt para IA');
    btn.className = 'btn';
    copyWrap.replaceChildren(btn);
  };

  envSelect.addEventListener('change', refreshPrompt);
  scopeSelect.addEventListener('change', refreshPrompt);
  stackInput.addEventListener('input', refreshPrompt);
  refreshPrompt();

  body.append(h('div', { class: 'card' },
    h('div', { class: 'row between', style: 'margin-bottom:10px' },
      h('div', {},
        h('h2', { style: 'margin:0' }, 'Prompt de implementación para tu agente de IA'),
        h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Copia estas instrucciones y pégalas en el chat de tu agente de IA dentro del repositorio del proyecto para integrar ID en minutos.')),
      copyWrap),
    msg('info', 'Por seguridad, este prompt NO incluye tu AUTH_CLIENT_SECRET. Pega tu secreto directamente en el archivo .env local o de producción.'),
    h('div', { class: 'row', style: 'margin-bottom:14px' },
      h('div', { class: 'grow' }, h('label', {}, 'Entorno'), envSelect),
      h('div', { class: 'grow' }, h('label', {}, 'Qué vas a implementar'), scopeSelect),
      h('div', { class: 'grow' }, h('label', {}, 'Stack / contexto extra (opcional)'), stackInput)),
    pre));
}

// ---------- Pantalla: Terminar registro (Activar Producción) ----------
async function tabActivateProduction(body, project) {
  if (!canEdit()) {
    body.append(msg('info', 'Tu rol es "Solo ver". Solicita a un propietario o editor completar el registro de producción.'));
    return;
  }

  const prodExisting = (project.origins || []).filter((o) => o.environment === 'production').map((o) => o.url).join(', ');
  const smtpPass = passwordField({
    autocomplete: 'new-password',
    placeholder: project.hasSmtpPassword ? 'Ya configurada (déjala vacía para mantenerla)' : 'Contraseña del correo SMTP (se guarda cifrada)',
  });

  const f = {
    prodOrigins: h('input', { required: true, value: prodExisting, placeholder: 'https://miproyecto.com (separa varios con coma)' }),
    loginUrl: h('input', { value: project.loginUrl || '', placeholder: 'https://miproyecto.com/login' }),
    resetUrl: h('input', { value: project.resetUrl || '', placeholder: 'https://miproyecto.com/reset-password' }),
    mailFromName: h('input', { value: project.mailFromName || project.name || '', placeholder: 'Ej. MiStudio' }),
    mailFromEmail: h('input', { type: 'email', value: project.mailFromEmail || '', placeholder: 'contacto@miproyecto.com' }),
    smtpHost: h('input', { value: project.smtpHost || '', placeholder: 'smtp.hostinger.com (vacío = SMTP global de ID)' }),
    smtpPort: h('input', { type: 'number', value: project.smtpPort || '', placeholder: '465 o 587' }),
    smtpUser: h('input', { value: project.smtpUser || '', placeholder: 'contacto@miproyecto.com' }),
  };

  // Autocompleta loginUrl y resetUrl a partir del primer dominio https:// si aún están vacíos
  f.prodOrigins.addEventListener('blur', () => {
    const first = f.prodOrigins.value.split(',').map((s) => s.trim()).find((u) => /^https:\/\//i.test(u));
    if (!first) return;
    const base = first.replace(/\/+$/, '');
    if (!f.loginUrl.value.trim()) f.loginUrl.value = `${base}/login`;
    if (!f.resetUrl.value.trim()) f.resetUrl.value = `${base}/reset-password`;
  });

  const isComplete = Boolean(project.liveEnabled) && getMissingProductionFields(project).length === 0;
  const heading = isComplete ? 'Editar registro de producción' : 'Terminar registro — Activar Producción';
  const subheading = isComplete
    ? 'Actualiza los dominios de producción, URLs de acceso o credenciales SMTP del proyecto.'
    : 'Completa todos los campos (dominios https://, URLs y correo SMTP) para finalizar el registro y activar tus claves de Producción.';
  const submitLabel = isComplete
    ? 'Guardar cambios'
    : project.liveEnabled
      ? 'Guardar y completar registro'
      : 'Guardar y activar claves de producción';

  const form = h('form', { class: 'card' },
    h('div', { class: 'row between', style: 'margin-bottom:8px' },
      h('div', {},
        h('h2', { style: 'margin:0' }, heading),
        h('p', { class: 'muted', style: 'margin:4px 0 0' }, subheading)),
      h('a', { href: `#/p/${project.id}/integration`, class: 'btn small ghost' }, '← Volver a claves')),
    h('label', {}, 'Dominio(s) de producción (https:// obligatorio)'),
    f.prodOrigins,
    h('p', { class: 'subtle', style: 'margin:6px 0 0' }, 'Las claves de producción solo aceptarán peticiones provenientes de estos dominios https://.'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'URL de inicio de sesión (botón en correos)'), f.loginUrl),
      h('div', { class: 'grow' }, h('label', {}, 'URL de restablecer contraseña'), f.resetUrl)),
    h('div', { class: 'section-divider' }),
    h('h3', {}, 'Correo oficial y SMTP del proyecto'),
    h('p', { class: 'muted', style: 'margin-top:0' }, 'Completa los datos del correo oficial para que desaparezca el aviso de registro pendiente.'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre del remitente'), f.mailFromName),
      h('div', { class: 'grow' }, h('label', {}, 'Correo oficial remitente'), f.mailFromEmail)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'SMTP Host propio'), f.smtpHost),
      h('div', { class: 'grow' }, h('label', {}, 'Puerto SMTP'), f.smtpPort)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Usuario SMTP'), f.smtpUser),
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña del correo (SMTP)'), smtpPass.wrap)),
    h('div', { class: 'row', style: 'margin-top:20px' },
      h('button', { class: 'btn', type: 'submit' }, submitLabel),
      h('a', { href: `#/p/${project.id}/integration`, class: 'btn ghost' }, 'Cancelar')));

  form.addEventListener('submit', guard(form, async () => {
    const productionOrigins = f.prodOrigins.value.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await api(`/projects/${project.id}/activate-production`, 'POST', {
      productionOrigins,
      loginUrl: f.loginUrl.value,
      resetUrl: f.resetUrl.value,
      mailFromName: f.mailFromName.value,
      mailFromEmail: f.mailFromEmail.value,
      smtpHost: f.smtpHost.value,
      smtpPort: f.smtpPort.value,
      smtpUser: f.smtpUser.value,
      ...(smtpPass.input.value ? { smtpPass: smtpPass.input.value } : {}),
    });
    if (res.liveClientSecret) {
      const prev = freshSecrets.get(project.id) || {};
      freshSecrets.set(project.id, { ...prev, production: res.liveClientSecret });
    }
    location.hash = `#/p/${project.id}/integration?env=production`;
  }));

  body.append(form);

  if (canEdit()) {
    const testTo = h('input', { type: 'email', required: true, placeholder: 'tu-correo@gmail.com' });
    const testMailForm = h('form', { class: 'card' },
      h('h3', {}, 'Probar correo saliente'),
      h('p', { class: 'muted' }, 'Envía un correo de prueba con el remitente oficial y el SMTP configurado arriba (guarda los cambios primero).'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, testTo), h('button', { class: 'btn', type: 'submit' }, 'Enviar prueba')));
    testMailForm.addEventListener('submit', guard(testMailForm, async () => {
      const r = await api(`/projects/${project.id}/test-email`, 'POST', { to: testTo.value });
      testMailForm.prepend(msg('ok', r.message));
    }));
    body.append(testMailForm);
  }

  if (!project.archivedAt && canManageLifecycle(project)) {
    body.append(h('div', { class: 'card' },
      h('h3', {}, 'Dar de baja proyecto'),
      h('p', { class: 'muted' }, 'El proyecto no se elimina: se desactivan todas sus claves (Pruebas y Producción), se cierran las sesiones activas y se mueve a la sección "De baja" en tu menú de perfil. Requiere confirmación por código enviado a tu correo.'),
      h('button', {
        type: 'button',
        class: 'btn danger',
        onclick: () => openLifecycleModal(project, 'archive', () => { location.hash = '#/'; }),
      }, 'Dar de baja proyecto')));
  }
}

async function tabUsers(body, project) {
  const [{ users }, { project: full }] = await Promise.all([api(`/projects/${project.id}/users`), api(`/projects/${project.id}`)]);
  const refresh = () => showProject(project.id, 'users');

  const sortedRoles = sortProjectRoles(full.roles);

  if (canEdit()) {
    const pw = passwordField({ required: true, placeholder: 'Contraseña inicial' });
    const f = {
      username: h('input', { placeholder: 'admin' }),
      email: h('input', { type: 'email', placeholder: 'principal@correo.com' }),
      recoveryEmail: h('input', { type: 'email', placeholder: 'respaldo@correo.com (opcional)' }),
      mustChange: h('input', { type: 'checkbox' }),
      role: h('select', {}, h('option', { value: '' }, '— sin rol —'), sortedRoles.map((r) => h('option', { value: r.id }, formatProjectRole(r.name)))),
    };
    const form = h('form', { class: 'card' },
      h('h3', {}, 'Crear usuario'),
      h('p', { class: 'muted' }, 'Puede ser solo usuario (ej. admin), solo correo, o ambos. Entra con cualquiera de los dos.'),
      h('div', { class: 'row' },
        h('div', { class: 'grow' }, h('label', {}, 'Usuario'), f.username),
        h('div', { class: 'grow' }, h('label', {}, 'Correo principal'), f.email),
        h('div', { class: 'grow' }, h('label', {}, 'Correo de recuperación'), f.recoveryEmail)),
      h('div', { class: 'row' },
        h('div', { class: 'grow' }, h('label', {}, 'Contraseña'), pw.wrap),
        h('div', { class: 'grow' }, h('label', {}, 'Rol'), f.role)),
      h('label', { class: 'check-label' }, f.mustChange, 'Obligar a cambiar la contraseña en el primer inicio de sesión'),
      h('div', { style: 'margin-top:14px' }, h('button', { class: 'btn', type: 'submit' }, 'Crear usuario')));
    form.addEventListener('submit', guard(form, async () => {
      await api(`/projects/${project.id}/users`, 'POST', {
        username: f.username.value,
        email: f.email.value,
        recoveryEmail: f.recoveryEmail.value,
        password: pw.input.value,
        roleId: f.role.value || null,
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
            const tempExpired = u.tempPasswordExpiresAt && new Date(u.tempPasswordExpiresAt) <= new Date();
            let roleCell;
            if (canEdit()) {
              const roleSelect = h('select', { class: 'inline-select', 'aria-label': `Rol de ${u.username}` },
                h('option', { value: '', selected: !u.roleId }, '— sin rol —'),
                sortedRoles.map((r) => h('option', { value: r.id, selected: u.roleId === r.id }, formatProjectRole(r.name))));
              roleSelect.addEventListener('change', guard(body, async () => {
                await api(`/projects/${project.id}/users/${u.id}`, 'PATCH', { roleId: roleSelect.value || null });
                await refresh();
              }));
              roleCell = h('td', {}, h('div', { class: 'role-cell' }, renderRoleBadge(u.role?.name), roleSelect));
            } else {
              roleCell = h('td', {}, renderRoleBadge(u.role?.name));
            }
            return h('tr', {},
              h('td', {}, h('strong', {}, u.username)),
              h('td', {}, u.email || '—'),
              roleCell,
              h('td', {},
                h('span', { class: `badge ${u.isActive ? 'ok' : 'off'}` }, u.isActive ? 'Activo' : 'Inactivo'),
                u.mustChangePassword ? h('span', { class: 'badge warn', style: 'margin-left:6px' }, 'Debe cambiar clave') : null,
                tempExpired
                  ? h('span', { class: 'badge off', style: 'margin-left:6px' }, 'Clave temporal vencida')
                  : u.recommendPasswordChange
                    ? h('span', { class: 'badge', style: 'margin-left:6px' }, 'Clave temporal (24 h)')
                    : null,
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

  const buildOriginCard = (env, title, badgeText, badgeCls, placeholder, helper) => {
    const items = full.origins.filter((o) => o.environment === env);
    const card = h('div', { class: 'card' },
      h('div', { class: 'row between', style: 'margin-bottom:8px' },
        h('h3', { style: 'margin:0' }, title),
        h('span', { class: `badge ${badgeCls}` }, badgeText)),
      h('p', { class: 'muted', style: 'margin-top:0' }, helper));

    if (canEdit()) {
      const url = h('input', { required: true, placeholder });
      const addForm = h('form', { class: 'row', style: 'margin-bottom:14px' },
        h('div', { class: 'grow' }, url),
        h('button', { class: 'btn small', type: 'submit' }, '+ Agregar'));
      addForm.addEventListener('submit', guard(card, async () => {
        await api(`/projects/${project.id}/origins`, 'POST', { url: url.value, environment: env });
        await refresh();
      }));
      card.append(addForm);
    }

    card.append(
      items.length === 0
        ? h('p', { class: 'subtle' }, 'Sin dominios registrados en este entorno.')
        : h('div', { class: 'table-wrap' },
            h('table', {},
              h('tbody', {}, items.map((o) => h('tr', {},
                h('td', {}, h('code', {}, o.url)),
                h('td', {}, h('span', { class: `badge ${o.isActive ? 'ok' : 'off'}` }, o.isActive ? 'Activo' : 'Inactivo')),
                canEdit()
                  ? h('td', { class: 'row' },
                      h('button', { class: 'btn small ghost', onclick: guard(card, async () => { await api(`/projects/${project.id}/origins/${o.id}`, 'PATCH', { isActive: !o.isActive }); await refresh(); }) }, o.isActive ? 'Desactivar' : 'Activar'),
                      h('button', { class: 'btn small danger', onclick: guard(card, async () => { await api(`/projects/${project.id}/origins/${o.id}`, 'DELETE'); await refresh(); }) }, 'Eliminar'))
                  : h('td', {})))))));
    return card;
  };

  body.append(h('div', { class: 'split-grid' },
    buildOriginCard(
      'development',
      'Dominios de Pruebas',
      'Pruebas',
      'warn',
      'http://localhost:3000',
      'Autorizados para tus claves de Pruebas mientras desarrollas en local.'
    ),
    buildOriginCard(
      'production',
      'Dominios de Producción',
      'Producción',
      'ok',
      'https://miproyecto.com',
      'Autorizados exclusivamente para tus claves de Producción (https://).'
    )));
}

async function tabRoles(body, project) {
  const { project: full } = await api(`/projects/${project.id}`);

  body.append(h('div', { class: 'card' },
    h('h3', {}, 'Roles estándar del proyecto'),
    h('p', { class: 'muted' }, 'Cada proyecto incluye estos 3 roles técnicos por defecto para diferenciar control de plataforma (superadmin), dueños/administradores (admin) y personal operativo (staff) dentro del token JWT.'),
    full.roles.length === 0
      ? h('p', { class: 'muted' }, 'Sin roles.')
      : h('div', { class: 'table-wrap' },
          h('table', {},
            h('thead', {}, h('tr', {}, ['Rol (JWT)', 'Nivel', 'Descripción'].map((t) => h('th', {}, t)))),
            h('tbody', {}, sortProjectRoles(full.roles).map((r) => {
              const info = PROJECT_ROLE_INFO[r.name];
              return h('tr', {},
                h('td', {}, h('code', {}, r.name)),
                h('td', {}, renderRoleBadge(r.name)),
                h('td', { class: 'muted' }, info?.desc || 'Rol personalizado del proyecto'));
            })))),
    securityPolicyBox('Regla de seguridad aplicada a los roles')));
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
    securityPolicyBox('Regla de seguridad estándar de ID'),
    h('label', { class: 'check-label', style: 'margin-top:16px' }, f.provisioning, 'Permitir creación y suspensión de usuarios por API (ej. altas tras pago o creación de personal staff)'),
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
        allowApiProvisioning: f.provisioning.checked, isActive: f.active.checked,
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
          if (!confirm('¿Rotar clave secreta de Pruebas? Deberás actualizar tu .env local.')) return;
          const d = await api(`/projects/${project.id}/rotate-secret`, 'POST', { env: 'test' });
          const prev = freshSecrets.get(project.id) || {};
          freshSecrets.set(project.id, { ...prev, test: d.clientSecret });
          location.hash = `#/p/${project.id}/integration?env=test`;
        }) }, 'Rotar clave de Pruebas'),
        project.liveEnabled
          ? h('button', { class: 'btn ghost', onclick: guard(body, async () => {
              if (!confirm('¿Rotar clave secreta de Producción? Deberás actualizar el .env en producción.')) return;
              const d = await api(`/projects/${project.id}/rotate-secret`, 'POST', { env: 'production' });
              const prev = freshSecrets.get(project.id) || {};
              freshSecrets.set(project.id, { ...prev, production: d.clientSecret });
              location.hash = `#/p/${project.id}/integration?env=production`;
            }) }, 'Rotar clave de Producción')
          : null,
        !project.archivedAt && canManageLifecycle(project)
          ? h('button', {
              type: 'button',
              class: 'btn danger',
              onclick: () => openLifecycleModal(project, 'archive', () => { location.hash = '#/'; }),
            }, 'Dar de baja proyecto')
          : null));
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
  const emailDisplay = h('input', { value: currentAdmin.email, disabled: true });
  const profileForm = h('form', { class: 'card' },
    h('h3', {}, 'Información de la cuenta'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre'), nameInput),
      h('div', { class: 'grow' }, h('label', {}, 'Correo electrónico actual'), emailDisplay),
      h('div', { class: 'grow' }, h('label', {}, 'Rol en el panel'), h('input', { value: ROLE_LABELS[currentAdmin.role] || currentAdmin.role, disabled: true }))),
    h('div', { style: 'margin-top:14px' }, h('button', { class: 'btn', type: 'submit' }, 'Guardar nombre')));

  profileForm.addEventListener('submit', guard(profileForm, async () => {
    const res = await api('/profile', 'PATCH', { name: nameInput.value });
    updateTopbar(res.admin);
    profileForm.prepend(msg('ok', 'Perfil actualizado'));
  }));

  // 2. Cambiar correo con código de verificación (OTP de 6 dígitos)
  const emailCard = h('div', { class: 'card' });
  const newEmailInput = h('input', { type: 'email', required: true, autocomplete: 'email', placeholder: 'nuevo@correo.com' });
  const emailCurrentPw = passwordField({ required: true, autocomplete: 'current-password', placeholder: 'Tu contraseña actual' });
  const reqEmailForm = h('form', {},
    h('h3', {}, 'Cambiar correo electrónico'),
    h('p', { class: 'muted' }, 'Por seguridad enviaremos un código de verificación de 6 dígitos al nuevo correo antes de aplicar el cambio.'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nuevo correo electrónico'), newEmailInput),
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña actual'), emailCurrentPw.wrap)),
    h('div', { style: 'margin-top:14px' }, h('button', { class: 'btn', type: 'submit' }, 'Enviar código de verificación')));

  const otpInput = h('input', {
    required: true,
    inputmode: 'numeric',
    autocomplete: 'one-time-code',
    maxlength: '7',
    placeholder: 'Ej. 482915',
    style: 'max-width:220px;letter-spacing:0.2em;font-weight:600',
  });
  const pendingLabel = h('p', { class: 'muted', style: 'margin:0 0 10px' });
  const confirmEmailForm = h('form', { hidden: !currentAdmin.pendingEmail },
    h('div', { class: 'section-divider' }),
    h('h3', {}, 'Confirmar código de verificación'),
    pendingLabel,
    h('div', { class: 'row' },
      otpInput,
      h('button', { class: 'btn', type: 'submit' }, 'Confirmar cambio de correo')));

  const syncPendingLabel = (targetEmail) => {
    if (!targetEmail) {
      confirmEmailForm.hidden = true;
      return;
    }
    pendingLabel.replaceChildren(
      'Ingresa el código de 6 dígitos que enviamos a ',
      h('strong', {}, targetEmail),
      ' (válido por 15 minutos, máx. 3 intentos):'
    );
    confirmEmailForm.hidden = false;
  };
  syncPendingLabel(currentAdmin.pendingEmail);

  reqEmailForm.addEventListener('submit', guard(emailCard, async () => {
    const res = await api('/request-email-change', 'POST', {
      newEmail: newEmailInput.value,
      currentPassword: emailCurrentPw.input.value,
    });
    currentAdmin.pendingEmail = res.pendingEmail;
    emailCurrentPw.input.value = '';
    syncPendingLabel(res.pendingEmail);
    otpInput.focus();
    emailCard.prepend(msg('ok', res.message));
  }));

  confirmEmailForm.addEventListener('submit', guard(emailCard, async () => {
    const res = await api('/confirm-email-change', 'POST', { code: otpInput.value });
    updateTopbar(res.admin);
    emailDisplay.value = res.admin.email;
    reqEmailForm.reset();
    confirmEmailForm.reset();
    syncPendingLabel(null);
    emailCard.prepend(msg('ok', res.message));
  }));

  emailCard.append(reqEmailForm, confirmEmailForm);

  // 3. Cambiar contraseña (con ojo)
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

  root.append(profileForm, emailCard, pwForm);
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

// ---------- Modal de confirmación OTP para Dar de baja / Dar de alta ----------
function openLifecycleModal(project, action, onDone) {
  const dialog = document.getElementById('lifecycleDialog');
  const titleEl = document.getElementById('lifecycleDialogTitle');
  const bodyEl = document.getElementById('lifecycleDialogBody');
  if (!dialog || !titleEl || !bodyEl) return;

  const isArchive = action === 'archive';
  titleEl.textContent = isArchive ? `Dar de baja "${project.name}"` : `Dar de alta "${project.name}"`;

  const renderStep1 = () => {
    const sendBtn = h('button', { type: 'button', class: `btn ${isArchive ? 'danger' : ''}` }, 'Confirmar y enviar código');
    const cancelBtn = h('button', { type: 'button', class: 'btn ghost' }, 'Cancelar');
    cancelBtn.addEventListener('click', () => dialog.close());

    const wrap = h('div', {},
      h('p', {}, isArchive
        ? `¿Seguro que deseas dar de baja "${project.name}"? Se desactivarán de inmediato todas sus claves (Pruebas y Producción), se cerrarán las sesiones abiertas y se moverá a la sección "De baja".`
        : `¿Deseas reactivar "${project.name}"? Volverá al panel principal y sus claves quedarán activas de nuevo.`),
      h('p', { class: 'muted' }, 'Para confirmar, enviaremos un código de verificación de 6 dígitos a tu correo: ', h('strong', { style: 'color:var(--id-white)' }, currentAdmin.email)),
      h('div', { class: 'row', style: 'margin-top:18px' }, sendBtn, cancelBtn));

    sendBtn.addEventListener('click', guard(wrap, async () => {
      sendBtn.disabled = true;
      sendBtn.textContent = 'Enviando código…';
      try {
        const res = await api(`/projects/${project.id}/request-lifecycle`, 'POST', { action });
        renderStep2(res.sentTo || currentAdmin.email, res.message);
      } finally {
        sendBtn.disabled = false;
        sendBtn.textContent = 'Confirmar y enviar código';
      }
    }));

    bodyEl.replaceChildren(wrap);
  };

  const renderStep2 = (sentTo, infoMsg) => {
    const codeInput = h('input', {
      required: true,
      inputmode: 'numeric',
      autocomplete: 'one-time-code',
      maxlength: '7',
      placeholder: 'Ej. 482915',
      style: 'max-width:220px;letter-spacing:0.2em;font-weight:600',
    });
    const confirmBtn = h('button', { type: 'submit', class: `btn ${isArchive ? 'danger' : ''}` }, isArchive ? 'Confirmar baja' : 'Confirmar alta');
    const resendBtn = h('button', { type: 'button', class: 'btn ghost' }, 'Reenviar código');

    const form = h('form', {},
      msg('ok', infoMsg || `Enviamos un código de 6 dígitos a ${sentTo}`),
      h('p', {}, 'Ingresa el código de 6 dígitos enviado a ', h('strong', { style: 'color:var(--id-white)' }, sentTo), ' (válido 15 min, máx. 3 intentos):'),
      h('div', { class: 'row', style: 'margin-top:12px' }, codeInput),
      h('div', { class: 'row', style: 'margin-top:18px' }, confirmBtn, resendBtn));

    resendBtn.addEventListener('click', guard(form, async () => {
      resendBtn.disabled = true;
      try {
        const res = await api(`/projects/${project.id}/request-lifecycle`, 'POST', { action });
        form.prepend(msg('ok', res.message));
      } finally {
        resendBtn.disabled = false;
      }
    }));

    form.addEventListener('submit', guard(form, async () => {
      confirmBtn.disabled = true;
      try {
        await api(`/projects/${project.id}/confirm-lifecycle`, 'POST', { action, code: codeInput.value });
        dialog.close();
        if (onDone) await onDone();
      } finally {
        confirmBtn.disabled = false;
      }
    }));

    bodyEl.replaceChildren(form);
    codeInput.focus();
  };

  renderStep1();
  dialog.showModal();
}

// ---------- Sección: Proyectos dados de baja ----------
async function showArchivedProjects() {
  if (!canEdit()) { location.hash = '#/'; return; }
  const { projects } = await api('/projects?archived=true');
  const root = h('div', {});

  root.append(
    h('div', { class: 'row between', style: 'margin-bottom:18px' },
      h('div', {},
        h('h1', { style: 'margin:0' }, 'Proyectos de baja'),
        h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Proyectos ocultos con todas sus claves desactivadas. Puedes reactivarlos con verificación por correo.')),
      h('a', { href: '#/', class: 'btn small ghost' }, '← Proyectos activos')),
    h('div', { class: 'card' },
      projects.length === 0
        ? h('p', { class: 'muted' }, 'No hay proyectos dados de baja.')
        : h('div', { class: 'table-wrap' },
            h('table', {},
              h('thead', {}, h('tr', {}, ['Cliente', 'Proyecto', 'Fecha de baja', 'Creado por', 'Acciones'].map((t) => h('th', {}, t)))),
              h('tbody', {}, projects.map((p) => {
                const allowed = canManageLifecycle(p);
                const creatorLabel = p.createdByRole === 'editor' ? 'Editor' : 'Propietario';
                return h('tr', {},
                  h('td', {}, p.customerName || '—'),
                  h('td', {}, h('strong', {}, p.name)),
                  h('td', { class: 'muted' }, p.archivedAt ? fmt(p.archivedAt) : '—'),
                  h('td', {}, h('span', { class: `badge ${creatorLabel === 'Propietario' ? 'role' : ''}` }, creatorLabel)),
                  h('td', { class: 'row' },
                    allowed
                      ? h('button', {
                          type: 'button',
                          class: 'btn small',
                          onclick: () => openLifecycleModal(p, 'restore', showArchivedProjects),
                        }, 'Dar de alta')
                      : h('span', { class: 'subtle' }, 'Solo propietario'),
                    h('a', { href: `#/p/${p.id}/integration`, class: 'btn small ghost' }, 'Ver')));
              }))))));

  render(root);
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
    if (parts[0] === 'archived') return await showArchivedProjects();
    if (parts[0] === 'p' && parts[1]) return await showProject(parts[1], parts[2], query);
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

const lifecycleDialog = document.getElementById('lifecycleDialog');
if (lifecycleDialog) {
  document.getElementById('lifecycleDialogClose')?.addEventListener('click', () => lifecycleDialog.close());
  lifecycleDialog.addEventListener('click', (e) => {
    if (e.target === lifecycleDialog) lifecycleDialog.close();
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
