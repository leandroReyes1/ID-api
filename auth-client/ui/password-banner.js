// Aviso opcional para insertar en el panel de cualquier proyecto conectado:
//   <script src="/password-banner.js"></script>
// Consulta /auth/me; si el usuario sigue usando la contraseña temporal generada
// (`recommendPasswordChange: true`), muestra una barra discreta arriba recomendando cambiarla.
(async function showPasswordRecommendationBanner() {
  if (sessionStorage.getItem('auth_pw_banner_dismissed') === '1') return;

  try {
    const res = await fetch('/auth/me', { credentials: 'same-origin' });
    if (!res.ok) return;
    const { user } = await res.json();
    if (!user?.recommendPasswordChange) return;

    const bar = document.createElement('div');
    bar.style.cssText =
      'position:sticky;top:0;z-index:9999;display:flex;align-items:center;justify-content:center;gap:12px;flex-wrap:wrap;' +
      'padding:10px 16px;background:#fef3c7;color:#92400e;border-bottom:1px solid #f59e0b;font:14px/1.4 system-ui,sans-serif;';

    const text = document.createElement('span');
    text.textContent = 'Estás usando una contraseña temporal. Te recomendamos cambiarla por tu seguridad.';

    const link = document.createElement('a');
    link.href = 'change-password.html';
    link.textContent = 'Cambiar ahora';
    link.style.cssText =
      'padding:5px 12px;background:#d97706;color:#fff;text-decoration:none;border-radius:6px;font-weight:600;';

    const close = document.createElement('button');
    close.type = 'button';
    close.textContent = 'Más tarde';
    close.style.cssText =
      'padding:5px 10px;background:transparent;color:#92400e;border:1px solid #d97706;border-radius:6px;cursor:pointer;';
    close.addEventListener('click', () => {
      sessionStorage.setItem('auth_pw_banner_dismissed', '1');
      bar.remove();
    });

    bar.append(text, link, close);
    document.body.prepend(bar);
  } catch {
    // No bloquear el panel del proyecto si falla la comprobación
  }
})();
