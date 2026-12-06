// Panel de administración de ID (JS puro, sin dependencias).
// Se construye el DOM con textContent para evitar inyección de HTML.
const app = document.getElementById('app');
const topbar = document.getElementById('topbar');
let authApiUrl = location.origin;

// ---------- utilidades ----------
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

const api = async (path, method = 'GET', body) => {
  const res = await fetch(`/api/admin${path}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/login') { showLogin(); throw new Error('Sesión expirada'); }
  if (!res.ok) throw new Error(data.error || `Error ${res.status}`);
  return data;
};

const msg = (type, text) => h('div', { class: `alert ${type}` }, text);
const render = (...nodes) => app.replaceChildren(...nodes);
const fmt = (d) => new Date(d).toLocaleString();

const guard = (container, fn) => async (e) => {
  e?.preventDefault?.();
  container.querySelector('.alert')?.remove();
  try { await fn(e); } catch (err) { container.prepend(msg('error', err.message)); }
};

// ---------- login ----------
function showLogin() {
  topbar.hidden = true;
  const email = h('input', { type: 'email', required: true, autocomplete: 'username' });
  const pass = h('input', { type: 'password', required: true, autocomplete: 'current-password' });
  const form = h('form', { class: 'card login' },
    h('h2', {}, 'Panel de administración'),
    h('label', {}, 'Correo'), email,
    h('label', {}, 'Contraseña'), pass,
    h('div', { style: 'margin-top:16px' }, h('button', { class: 'btn', type: 'submit' }, 'Entrar')));
  form.addEventListener('submit', guard(form, async () => {
    await api('/login', 'POST', { email: email.value, password: pass.value });
    await start();
  }));
  render(form);
}

// ---------- lista de proyectos ----------
async function showProjects() {
  const { projects } = await api('/projects');
  const root = h('div', {});
  root.append(
    h('div', { class: 'row', style: 'margin-bottom:16px' },
      h('h1', { class: 'grow' }, 'Proyectos'),
      h('a', { href: '#/new', class: 'btn' }, '+ Nuevo proyecto')),
    h('div', { class: 'card' },
      projects.length === 0
        ? h('p', { class: 'muted' }, 'Aún no hay proyectos. Crea el primero.')
        : h('table', {},
            h('thead', {}, h('tr', {}, ['Cliente', 'Proyecto', 'Client ID', 'Usuarios', 'Estado', ''].map((t) => h('th', {}, t)))),
            h('tbody', {}, projects.map((p) => h('tr', {},
              h('td', {}, p.customerName || '—'),
              h('td', {}, p.name),
              h('td', {}, h('code', {}, p.clientId)),
              h('td', {}, String(p._count.users)),
              h('td', {}, h('span', { class: `badge ${p.isActive ? 'ok' : 'off'}` }, p.isActive ? 'Activo' : 'Desactivado')),
              h('td', {}, h('a', { href: `#/p/${p.id}`, class: 'btn small ghost' }, 'Abrir'))))))));
  render(root);
}

// ---------- nuevo proyecto ----------
function showNewProject() {
  const f = {
    name: h('input', { required: true, placeholder: 'Ej. Sistema de citas' }),
    customer: h('input', { placeholder: 'Ej. Clínica Dental Sonrisa (opcional)' }),
    local: h('input', { placeholder: 'http://localhost:3000 (opcional, separa varios con coma)' }),
    prod: h('input', { placeholder: 'https://miproyecto.com (opcional, separa varios con coma)' }),
    resetUrl: h('input', { placeholder: 'https://miproyecto.com/reset-password.html' }),
    loginUrl: h('input', { placeholder: 'https://miproyecto.com/login.html' }),
    mailFromName: h('input', { placeholder: 'Ej. MiStudio' }),
    mailFromEmail: h('input', { type: 'email', placeholder: 'contacto@miproyecto.com (opcional)' }),
    smtpHost: h('input', { placeholder: 'smtp.hostinger.com (opcional; si falta usa el global)' }),
    smtpPort: h('input', { type: 'number', placeholder: '465 o 587' }),
    smtpUser: h('input', { placeholder: 'contacto@miproyecto.com' }),
    smtpPass: h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'Contraseña SMTP (se guarda cifrada)' }),
    roles: h('input', { placeholder: 'ADMIN, EDITOR (separados por coma)' }),
    hours: h('input', { type: 'number', value: '24', min: '1' }),
    access: h('input', { type: 'number', value: '15', min: '1' }),
    minPw: h('input', { type: 'number', value: '6', min: '1' }),
    strong: h('input', { type: 'checkbox' }),
    provisioning: h('input', { type: 'checkbox' }),
  };
  const list = (v) => v.value.split(',').map((s) => s.trim()).filter(Boolean);
  const form = h('form', { class: 'card' },
    h('h1', {}, 'Nuevo proyecto'),
    h('label', {}, 'Nombre del proyecto'), f.name,
    h('label', {}, 'Cliente (dueño del proyecto)'), f.customer,
    h('label', {}, 'Orígenes de desarrollo (localhost)'), f.local,
    h('label', {}, 'Dominios de producción'), f.prod,
    h('label', {}, 'URL de inicio de sesión (botón en correos de bienvenida)'), f.loginUrl,
    h('label', {}, 'URL de restablecer contraseña (para los correos)'), f.resetUrl,
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre remitente en correos'), f.mailFromName),
      h('div', { class: 'grow' }, h('label', {}, 'Correo oficial remitente'), f.mailFromEmail)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'SMTP Host propio (opcional)'), f.smtpHost),
      h('div', { class: 'grow' }, h('label', {}, 'Puerto SMTP'), f.smtpPort)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Usuario SMTP'), f.smtpUser),
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña SMTP'), f.smtpPass)),
    h('label', {}, 'Roles'), f.roles,
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Duración de la sesión (horas)'), f.hours),
      h('div', { class: 'grow' }, h('label', {}, 'Vida del access token (minutos)'), f.access),
      h('div', { class: 'grow' }, h('label', {}, 'Largo mínimo de contraseña'), f.minPw)),
    h('label', {}, h('span', {}, f.strong, ' Exigir letras y números en la contraseña')),
    h('label', {}, h('span', {}, f.provisioning, ' Permitir creación y suspensión de usuarios por API (ej. tras pago)')),
    h('div', { style: 'margin-top:16px' }, h('button', { class: 'btn', type: 'submit' }, 'Crear proyecto')));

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
      ...(f.smtpPass.value ? { smtpPass: f.smtpPass.value } : {}),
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
  render(h('div', { class: 'card' },
    h('h1', {}, title),
    msg('ok', 'Guarda el Client Secret ahora: no se volverá a mostrar. Si lo pierdes, tendrás que rotarlo.'),
    h('p', {}, 'Pega esto en el .env del backend de tu proyecto:'),
    h('pre', {}, envBlock(clientId, clientSecret)),
    h('a', { href: `#/p/${projectId}`, class: 'btn' }, 'Ir al proyecto')));
}

// ---------- detalle de proyecto ----------
async function showProject(id, tab = 'users') {
  const { project } = await api(`/projects/${id}`);
  const root = h('div', {});
  const tabs = h('div', { class: 'tabs' }, [['users', 'Usuarios'], ['sessions', 'Sesiones'], ['origins', 'Orígenes'], ['roles', 'Roles'], ['settings', 'Ajustes'], ['audit', 'Auditoría']]
    .map(([key, label]) => h('a', { href: `#/p/${id}/${key}`, class: `tab ${tab === key ? 'active' : ''}` }, label)));
  root.append(
    h('div', { class: 'row', style: 'margin-bottom:12px' },
      h('a', { href: '#/', class: 'btn small ghost' }, '← Proyectos'),
      h('h1', { class: 'grow', style: 'margin:0' }, project.name),
      h('span', { class: `badge ${project.isActive ? 'ok' : 'off'}` }, project.isActive ? 'Activo' : 'Desactivado')),
    h('p', { class: 'muted' }, project.customerName ? `Cliente: ${project.customerName} · ` : '', 'Client ID: ', h('code', {}, project.clientId)),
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

  const f = {
    username: h('input', { placeholder: 'admin' }),
    email: h('input', { type: 'email', placeholder: 'opcional@correo.com' }),
    password: h('input', { type: 'text', required: true, placeholder: 'Contraseña inicial' }),
    mustChange: h('input', { type: 'checkbox' }),
    role: h('select', {}, h('option', { value: '' }, '— sin rol —'), full.roles.map((r) => h('option', { value: r.id }, r.name))),
  };
  const form = h('form', { class: 'card' },
    h('h3', {}, 'Crear usuario'),
    h('p', { class: 'muted' }, 'Puede ser solo usuario (ej. admin), solo correo, o ambos. Entra con cualquiera de los dos.'),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Usuario'), f.username),
      h('div', { class: 'grow' }, h('label', {}, 'Correo'), f.email),
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña'), f.password),
      h('div', { class: 'grow' }, h('label', {}, 'Rol'), f.role)),
    h('label', {}, h('span', {}, f.mustChange, ' Obligar a cambiar la contraseña en el primer inicio de sesión')),
    h('div', { style: 'margin-top:12px' }, h('button', { class: 'btn', type: 'submit' }, 'Crear')));
  form.addEventListener('submit', guard(form, async () => {
    await api(`/projects/${project.id}/users`, 'POST', {
      username: f.username.value, email: f.email.value, password: f.password.value, roleId: f.role.value || null,
      mustChangePassword: f.mustChange.checked,
    });
    await refresh();
  }));

  const rows = users.map((u) => h('tr', {},
    h('td', {}, u.username), h('td', {}, u.email || '—'), h('td', {}, u.role?.name || '—'),
    h('td', {}, h('span', { class: `badge ${u.isActive ? 'ok' : 'off'}` }, u.isActive ? 'Activo' : 'Inactivo'),
      u.mustChangePassword ? h('span', { class: 'badge', style: 'margin-left:6px' }, 'Debe cambiar clave') : null,
      u.recommendPasswordChange ? h('span', { class: 'badge', style: 'margin-left:6px' }, 'Clave temporal') : null,
      u.lockedUntil && new Date(u.lockedUntil) > new Date() ? h('span', { class: 'badge off', style: 'margin-left:6px' }, `Bloqueado hasta ${new Date(u.lockedUntil).toLocaleTimeString()}`) : null),
    h('td', { class: 'row' },
      u.lockedUntil && new Date(u.lockedUntil) > new Date()
        ? h('button', { class: 'btn small', onclick: guard(body, async () => {
            await api(`/projects/${project.id}/users/${u.id}/unlock`, 'POST');
            await refresh();
          }) }, 'Desbloquear')
        : null,
      h('button', { class: 'btn small ghost', onclick: guard(body, async () => {
        if (!confirm(`¿Cerrar todas las sesiones abiertas de ${u.username}?`)) return;
        const r = await api(`/projects/${project.id}/users/${u.id}/sessions`, 'DELETE');
        alert(`Sesiones cerradas: ${r.revoked}`);
      }) }, 'Cerrar sesiones'),
      h('button', { class: 'btn small ghost', onclick: guard(body, async () => {
        const pw = prompt(`Nueva contraseña para ${u.username}:`);
        if (!pw) return;
        const must = confirm('¿Obligar al usuario a cambiar esta contraseña en su próximo inicio de sesión?\n\nAceptar = sí, Cancelar = no');
        await api(`/projects/${project.id}/users/${u.id}`, 'PATCH', { password: pw, mustChangePassword: must });
        alert('Contraseña actualizada');
      }) }, 'Cambiar clave'),
      h('button', { class: 'btn small ghost', onclick: guard(body, async () => {
        await api(`/projects/${project.id}/users/${u.id}`, 'PATCH', { isActive: !u.isActive });
        await refresh();
      }) }, u.isActive ? 'Desactivar' : 'Activar'),
      h('button', { class: 'btn small danger', onclick: guard(body, async () => {
        if (!confirm(`¿Eliminar a ${u.username}?`)) return;
        await api(`/projects/${project.id}/users/${u.id}`, 'DELETE');
        await refresh();
      }) }, 'Eliminar'))));

  body.append(form, h('div', { class: 'card' }, h('h3', {}, `Usuarios (${users.length})`),
    users.length === 0 ? h('p', { class: 'muted' }, 'Sin usuarios todavía.') :
      h('table', {}, h('thead', {}, h('tr', {}, ['Usuario', 'Correo', 'Rol', 'Estado', ''].map((t) => h('th', {}, t)))), h('tbody', {}, rows))));
}

async function tabOrigins(body, project) {
  const { project: full } = await api(`/projects/${project.id}`);
  const refresh = () => showProject(project.id, 'origins');
  const url = h('input', { required: true, placeholder: 'https://miproyecto.com o http://localhost:3000' });
  const env = h('select', {}, h('option', { value: 'development' }, 'Desarrollo'), h('option', { value: 'production' }, 'Producción'));
  const form = h('form', { class: 'card' },
    h('h3', {}, 'Agregar origen'),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, url), env, h('button', { class: 'btn', type: 'submit' }, 'Agregar')));
  form.addEventListener('submit', guard(form, async () => {
    await api(`/projects/${project.id}/origins`, 'POST', { url: url.value, environment: env.value });
    await refresh();
  }));
  body.append(form, h('div', { class: 'card' },
    h('p', { class: 'muted' }, 'Si una petición trae cabecera Origin, debe estar en esta lista y activa. Al pasar a producción puedes desactivar los de desarrollo.'),
    h('table', {}, h('tbody', {}, full.origins.map((o) => h('tr', {},
      h('td', {}, o.url), h('td', {}, h('span', { class: 'badge' }, o.environment === 'development' ? 'Desarrollo' : 'Producción')),
      h('td', {}, h('span', { class: `badge ${o.isActive ? 'ok' : 'off'}` }, o.isActive ? 'Activo' : 'Inactivo')),
      h('td', { class: 'row' },
        h('button', { class: 'btn small ghost', onclick: guard(body, async () => { await api(`/projects/${project.id}/origins/${o.id}`, 'PATCH', { isActive: !o.isActive }); await refresh(); }) }, o.isActive ? 'Desactivar' : 'Activar'),
        h('button', { class: 'btn small danger', onclick: guard(body, async () => { await api(`/projects/${project.id}/origins/${o.id}`, 'DELETE'); await refresh(); }) }, 'Eliminar'))))))));
}

async function tabRoles(body, project) {
  const { project: full } = await api(`/projects/${project.id}`);
  const refresh = () => showProject(project.id, 'roles');
  const name = h('input', { required: true, placeholder: 'Nombre del rol' });
  const form = h('form', { class: 'card' }, h('h3', {}, 'Agregar rol'),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, name), h('button', { class: 'btn', type: 'submit' }, 'Agregar')));
  form.addEventListener('submit', guard(form, async () => { await api(`/projects/${project.id}/roles`, 'POST', { name: name.value }); await refresh(); }));
  body.append(form, h('div', { class: 'card' }, full.roles.length === 0 ? h('p', { class: 'muted' }, 'Sin roles.') :
    h('table', {}, h('tbody', {}, full.roles.map((r) => h('tr', {}, h('td', {}, r.name),
      h('td', {}, h('button', { class: 'btn small danger', onclick: guard(body, async () => { await api(`/projects/${project.id}/roles/${r.id}`, 'DELETE'); await refresh(); }) }, 'Eliminar'))))))));
}

async function tabSettings(body, project) {
  const f = {
    name: h('input', { value: project.name }),
    customer: h('input', { value: project.customerName || '' }),
    loginUrl: h('input', { value: project.loginUrl || '' }),
    resetUrl: h('input', { value: project.resetUrl || '' }),
    mailFromName: h('input', { value: project.mailFromName || '' }),
    mailFromEmail: h('input', { type: 'email', value: project.mailFromEmail || '', placeholder: 'contacto@miproyecto.com' }),
    smtpHost: h('input', { value: project.smtpHost || '', placeholder: 'smtp.hostinger.com (vacío = SMTP global)' }),
    smtpPort: h('input', { type: 'number', value: project.smtpPort || '', placeholder: '465 o 587' }),
    smtpUser: h('input', { value: project.smtpUser || '', placeholder: 'contacto@miproyecto.com' }),
    smtpPass: h('input', { type: 'password', autocomplete: 'new-password', placeholder: project.hasSmtpPassword ? 'Ya configurada (déjala vacía para mantenerla)' : 'Contraseña SMTP' }),
    hours: h('input', { type: 'number', value: project.sessionHours, min: '1' }),
    access: h('input', { type: 'number', value: project.accessTokenMinutes, min: '1' }),
    minPw: h('input', { type: 'number', value: project.minPasswordLength, min: '1' }),
    strong: h('input', { type: 'checkbox', checked: project.requireStrongPassword }),
    provisioning: h('input', { type: 'checkbox', checked: project.allowApiProvisioning }),
    active: h('input', { type: 'checkbox', checked: project.isActive }),
  };
  const form = h('form', { class: 'card' }, h('h3', {}, 'Ajustes del proyecto'),
    h('label', {}, 'Nombre'), f.name,
    h('label', {}, 'Cliente (dueño del proyecto)'), f.customer,
    h('label', {}, 'URL de inicio de sesión (botón en correos de bienvenida)'), f.loginUrl,
    h('label', {}, 'URL de restablecer contraseña'), f.resetUrl,
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Nombre del remitente en correos'), f.mailFromName),
      h('div', { class: 'grow' }, h('label', {}, 'Correo oficial remitente'), f.mailFromEmail)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'SMTP Host propio (vacío = usar global del servidor)'), f.smtpHost),
      h('div', { class: 'grow' }, h('label', {}, 'Puerto SMTP'), f.smtpPort)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Usuario SMTP'), f.smtpUser),
      h('div', { class: 'grow' }, h('label', {}, 'Contraseña SMTP (cifrada en BD)'), f.smtpPass)),
    h('div', { class: 'row' },
      h('div', { class: 'grow' }, h('label', {}, 'Duración de la sesión (horas)'), f.hours),
      h('div', { class: 'grow' }, h('label', {}, 'Vida del access token (minutos)'), f.access),
      h('div', { class: 'grow' }, h('label', {}, 'Largo mínimo de contraseña'), f.minPw)),
    h('label', {}, h('span', {}, f.strong, ' Exigir letras y números')),
    h('label', {}, h('span', {}, f.provisioning, ' Permitir creación y suspensión de usuarios por API (ej. tras pago)')),
    h('label', {}, h('span', {}, f.active, ' Proyecto activo')),
    h('p', { class: 'muted' }, 'Clave pública para validar tokens (JWKS): ', h('code', {}, project.jwksUrl || '')),
    h('div', { style: 'margin-top:14px' }, h('button', { class: 'btn', type: 'submit' }, 'Guardar')));
  form.addEventListener('submit', guard(form, async () => {
    await api(`/projects/${project.id}`, 'PATCH', {
      name: f.name.value, customerName: f.customer.value, loginUrl: f.loginUrl.value, resetUrl: f.resetUrl.value,
      mailFromName: f.mailFromName.value, mailFromEmail: f.mailFromEmail.value,
      smtpHost: f.smtpHost.value, smtpPort: f.smtpPort.value, smtpUser: f.smtpUser.value,
      ...(f.smtpPass.value ? { smtpPass: f.smtpPass.value } : {}),
      sessionHours: f.hours.value, accessTokenMinutes: f.access.value,
      minPasswordLength: f.minPw.value, requireStrongPassword: f.strong.checked,
      allowApiProvisioning: f.provisioning.checked, isActive: f.active.checked,
    });
    form.prepend(msg('ok', 'Guardado'));
  }));

  const testTo = h('input', { type: 'email', required: true, placeholder: 'tu-correo@gmail.com' });
  const testMailForm = h('form', { class: 'card' },
    h('h3', {}, 'Probar correo saliente'),
    h('p', { class: 'muted' }, 'Envía un correo de prueba usando el remitente oficial y el SMTP configurado arriba (guarda cambios antes de probar).'),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, testTo), h('button', { class: 'btn', type: 'submit' }, 'Enviar prueba')));
  testMailForm.addEventListener('submit', guard(testMailForm, async () => {
    const r = await api(`/projects/${project.id}/test-email`, 'POST', { to: testTo.value });
    testMailForm.prepend(msg('ok', r.message));
  }));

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
  body.append(form, testMailForm, danger);
}

async function tabSessions(body, project) {
  const { sessions } = await api(`/projects/${project.id}/sessions`);
  const refresh = () => showProject(project.id, 'sessions');
  body.append(h('div', { class: 'card' },
    h('h3', {}, `Sesiones activas (${sessions.length})`),
    h('p', { class: 'muted' }, 'Cada fila es un dispositivo con sesión abierta. Revocar una sesión la cierra de inmediato (el access token deja de valer en el siguiente chequeo).'),
    sessions.length === 0 ? h('p', { class: 'muted' }, 'No hay sesiones activas.') :
      h('table', {}, h('thead', {}, h('tr', {}, ['Usuario', 'IP', 'Inicio', 'Último uso', 'Vence', ''].map((t) => h('th', {}, t)))),
        h('tbody', {}, sessions.map((s) => h('tr', {},
          h('td', {}, s.user?.username || '—'), h('td', {}, s.ip || '—'),
          h('td', {}, fmt(s.createdAt)), h('td', {}, fmt(s.lastUsedAt)), h('td', {}, fmt(s.expiresAt)),
          h('td', {}, h('button', { class: 'btn small danger', onclick: guard(body, async () => {
            await api(`/projects/${project.id}/sessions/${s.id}`, 'DELETE');
            await refresh();
          }) }, 'Revocar'))))))));
}

async function tabAudit(body, project) {
  const { logs } = await api(`/projects/${project.id}/audit`);
  body.append(h('div', { class: 'card' }, logs.length === 0 ? h('p', { class: 'muted' }, 'Sin eventos.') :
    h('table', {}, h('thead', {}, h('tr', {}, ['Fecha', 'Evento', 'Identificador', 'IP'].map((t) => h('th', {}, t)))),
      h('tbody', {}, logs.map((l) => h('tr', {}, h('td', {}, fmt(l.createdAt)), h('td', {}, l.event), h('td', {}, l.identifier || '—'), h('td', {}, l.ip || '—')))))));
}

// ---------- mi cuenta (cambiar contraseña del administrador) ----------
function showAccount() {
  const f = {
    current: h('input', { type: 'password', required: true, autocomplete: 'current-password' }),
    next: h('input', { type: 'password', required: true, autocomplete: 'new-password', minlength: '10' }),
    confirm: h('input', { type: 'password', required: true, autocomplete: 'new-password' }),
  };
  const form = h('form', { class: 'card', style: 'max-width:420px' },
    h('h1', {}, 'Mi cuenta'),
    h('p', { class: 'muted' }, 'Cambiar la contraseña del administrador (mínimo 10 caracteres).'),
    h('label', {}, 'Contraseña actual'), f.current,
    h('label', {}, 'Nueva contraseña'), f.next,
    h('label', {}, 'Repite la nueva contraseña'), f.confirm,
    h('div', { style: 'margin-top:16px' }, h('button', { class: 'btn', type: 'submit' }, 'Cambiar contraseña')));
  form.addEventListener('submit', guard(form, async () => {
    if (f.next.value !== f.confirm.value) throw new Error('Las contraseñas no coinciden');
    await api('/change-password', 'POST', { currentPassword: f.current.value, newPassword: f.next.value });
    form.reset();
    form.prepend(msg('ok', 'Contraseña actualizada'));
  }));
  render(form);
}

// ---------- router ----------
async function route() {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  try {
    if (parts.length === 0) return await showProjects();
    if (parts[0] === 'new') return showNewProject();
    if (parts[0] === 'account') return showAccount();
    if (parts[0] === 'p' && parts[1]) return await showProject(parts[1], parts[2]);
    await showProjects();
  } catch (err) {
    if (err.message !== 'Sesión expirada') render(msg('error', err.message));
  }
}

async function start() {
  try {
    const { admin } = await api('/me');
    document.getElementById('adminEmail').textContent = admin.email;
    topbar.hidden = false;
    api('/connection-info').then((d) => { authApiUrl = d.authApiUrl; }).catch(() => {});
    await route();
  } catch { showLogin(); }
}

document.getElementById('logoutBtn').addEventListener('click', async () => {
  await api('/logout', 'POST').catch(() => {});
  showLogin();
});
window.addEventListener('hashchange', route);
start();
