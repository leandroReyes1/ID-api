// Lógica común de las pantallas. Habla con el backend DEL PROPIO proyecto (/auth/...),
// nunca directamente con ID (así el clientSecret no sale del servidor).

// Cambia estas rutas si tu backend monta el router en otro prefijo o tus páginas tienen otros nombres
const AUTH_BASE = '/auth';
const AFTER_LOGIN_URL = '/'; // a dónde ir tras iniciar sesión
const CHANGE_PASSWORD_URL = 'change-password.html'; // pantalla de cambio de contraseña

async function post(path, body) {
  const res = await fetch(AUTH_BASE + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Ocurrió un error');
  return data;
}

function bindForm(formId, handler) {
  const form = document.getElementById(formId);
  const msg = document.getElementById('msg');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = form.querySelector('button');
    btn.disabled = true;
    msg.className = 'msg';
    try {
      const text = await handler(Object.fromEntries(new FormData(form)));
      if (text) { msg.textContent = text; msg.className = 'msg ok'; }
    } catch (err) {
      msg.textContent = err.message;
      msg.className = 'msg error';
    } finally {
      btn.disabled = false;
    }
  });
}
