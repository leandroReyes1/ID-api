import crypto from 'crypto';
import nodemailer from 'nodemailer';
import dns from 'dns';
import { config } from '../config/env.js';
import { decryptSecret } from './secretBox.js';

// Referencia corta única en el asunto + X-Entity-Ref-ID para evitar que Gmail agrupe correos en el mismo hilo
const mailRef = () => `#${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

// Docker/VPS suelen bloquear IPv6; preferimos IPv4 para evitar timeouts SMTP
dns.setDefaultResultOrder('ipv4first');

let customSender = null;

// Permite interceptar envíos en pruebas automáticas sin usar SMTP real
export const setMailSender = (fn) => {
  customSender = fn;
};

const escapeHtml = (value) =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const cleanFromName = (project) => (project.mailFromName || project.name).replace(/["<>\r\n]/g, '');

// Resuelve la configuración SMTP a usar para un proyecto:
//   1. Si el proyecto tiene su propio SMTP (smtpHost), usa esas credenciales (descifrando smtpPassEnc).
//   2. Si no, usa el SMTP global del .env, pero respetando el `mailFromEmail` oficial del proyecto si existe
//      (ideal para proveedores multi-dominio como Resend, Brevo o Amazon SES).
export const resolveMailConfig = (project) => {
  const hasProjectSmtp = Boolean(project?.smtpHost);
  if (hasProjectSmtp) {
    if (!project.smtpUser || !project.smtpPassEnc) {
      throw new Error(`Configuración SMTP incompleta en el proyecto "${project.name}" (faltan usuario o contraseña)`);
    }
    return {
      source: 'project',
      host: project.smtpHost,
      port: project.smtpPort || 587,
      user: project.smtpUser,
      pass: decryptSecret(project.smtpPassEnc, config.secretsKey),
      fromEmail: project.mailFromEmail || project.smtpUser,
    };
  }

  return {
    source: 'global',
    host: config.smtp.host,
    port: config.smtp.port,
    user: config.smtp.user,
    pass: config.smtp.pass,
    fromEmail: project?.mailFromEmail || config.smtp.user || null,
  };
};

const sendMail = async (project, mailOptions) => {
  const smtp = resolveMailConfig(project);
  const fromName = cleanFromName(project);
  const fromEmail = smtp.fromEmail || 'no-reply@localhost';
  const from = `"${fromName}" <${fromEmail}>`;

  if (customSender) {
    return customSender({
      ...mailOptions,
      from,
      fromName,
      fromEmail,
      smtpSource: smtp.source,
      smtpHost: smtp.host || null,
      smtpPort: smtp.port,
      smtpUser: smtp.user || null,
    });
  }

  if (!smtp.host || !smtp.user) {
    throw new Error('SMTP no configurado (ni en el proyecto ni en el servidor)');
  }

  const transporter = nodemailer.createTransport({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.port === 465,
    auth: { user: smtp.user, pass: smtp.pass },
  });

  await transporter.sendMail({
    ...mailOptions,
    from,
    headers: {
      'X-Entity-Ref-ID': crypto.randomUUID(),
      ...(mailOptions.headers || {}),
    },
  });
};

export const sendResetPasswordEmail = async (project, to, resetToken) => {
  if (!project.resetUrl) {
    throw new Error(`El proyecto "${project.name}" no tiene resetUrl configurada`);
  }

  const separator = project.resetUrl.includes('?') ? '&' : '?';
  const resetLink = `${project.resetUrl}${separator}token=${resetToken}`;
  const safeLink = escapeHtml(resetLink);

  await sendMail(project, {
    to,
    subject: `Recuperación de contraseña — ${project.name} [${mailRef()}]`,
    html: `
      <h2>Recuperación de contraseña</h2>
      <p>Has solicitado restablecer tu contraseña. Haz clic en el siguiente enlace:</p>
      <a href="${safeLink}" style="display:inline-block;padding:10px 20px;background-color:#007BFF;color:#fff;text-decoration:none;border-radius:5px;">Restablecer contraseña</a>
      <p>Si el botón no funciona, copia y pega este enlace en tu navegador:</p>
      <p>${safeLink}</p>
      <p>Este enlace expirará en 15 minutos.</p>
      <p>Si no solicitaste este cambio, ignora este correo.</p>
    `,
  });
};

export const sendWelcomeCredentialsEmail = async (
  project,
  { to, recipientName, username, temporaryPassword, loginUrl, passwordChangeMode = 'recommended', expiresInHours = 24 }
) => {
  const safeProject = escapeHtml(project.name);
  const greeting = recipientName ? `Hola ${escapeHtml(recipientName)},` : 'Hola,';
  const safeUser = escapeHtml(to || username);
  const safePass = escapeHtml(temporaryPassword);
  const targetUrl = loginUrl || project.loginUrl || null;
  const safeUrl = targetUrl ? escapeHtml(targetUrl) : null;

  const expiryNotice = expiresInHours
    ? `<p style="color:#92400e;"><strong>Vigencia:</strong> esta contraseña temporal expira en <strong>${Number(expiresInHours)} horas</strong>. Si vence antes de cambiarla, podrás generar una nueva desde <em>"¿Olvidaste tu contraseña?"</em>.</p>`
    : '';

  const advice =
    passwordChangeMode === 'required'
      ? '<p style="color:#92400e;"><strong>Importante:</strong> por seguridad, el sistema te pedirá cambiar esta contraseña al iniciar sesión por primera vez.</p>'
      : passwordChangeMode === 'recommended'
        ? '<p style="color:#475569;"><strong>Recomendación de seguridad:</strong> te sugerimos cambiar esta contraseña temporal por una propia en cuanto inicies sesión.</p>'
        : '';

  const loginBlock = safeUrl
    ? `
      <p style="margin:20px 0;">
        <a href="${safeUrl}" style="display:inline-block;padding:12px 24px;background-color:#2563eb;color:#ffffff;text-decoration:none;border-radius:6px;font-weight:600;">Iniciar sesión</a>
      </p>
      <p style="font-size:13px;color:#64748b;">Si el botón no funciona, copia y pega este enlace en tu navegador:<br/>${safeUrl}</p>
    `
    : '';

  await sendMail(project, {
    to,
    subject: `Tus credenciales de acceso — ${project.name} [${mailRef()}]`,
    html: `
      <div style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:520px;margin:0 auto;color:#0f172a;">
        <h2>¡Bienvenido a ${safeProject}!</h2>
        <p>${greeting}</p>
        <p>Tu cuenta ya está activa. Estas son tus credenciales de acceso:</p>
        <div style="background:#f1f5f9;border:1px solid #cbd5e1;border-radius:8px;padding:14px 16px;margin:16px 0;">
          <p style="margin:0 0 8px;"><strong>Usuario / Correo:</strong> ${safeUser}</p>
          <p style="margin:0;"><strong>Contraseña temporal:</strong> <code style="font-size:15px;background:#ffffff;padding:2px 6px;border-radius:4px;">${safePass}</code></p>
        </div>
        ${expiryNotice}
        ${advice}
        ${loginBlock}
        <p style="font-size:12px;color:#94a3b8;margin-top:24px;">Si no esperabas este correo, puedes ignorarlo o contactar a soporte.</p>
      </div>
    `,
  });
};

export const sendTestEmail = async (project, to) => {
  const safeProject = escapeHtml(project.name);
  await sendMail(project, {
    to,
    subject: `Correo de prueba — ${project.name}`,
    html: `
      <div style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:520px;margin:0 auto;color:#0f172a;">
        <h2>Configuración de correo verificada</h2>
        <p>Este es un correo de prueba enviado desde <strong>ID</strong> para el proyecto <strong>${safeProject}</strong>.</p>
        <p style="color:#475569;">Si recibiste este mensaje, el remitente oficial y el servidor SMTP están funcionando correctamente.</p>
      </div>
    `,
  });
};

// Correo de recuperación de contraseña para administradores y colaboradores del panel ID
export const sendAdminResetPasswordEmail = async (to, adminName, resetToken) => {
  const baseUrl = (config.publicApiUrl || `http://localhost:${config.port}`).replace(/\/$/, '');
  const resetLink = `${baseUrl}/admin/#/reset-password?token=${encodeURIComponent(resetToken)}`;
  const safeLink = escapeHtml(resetLink);
  const greeting = adminName ? `Hola ${escapeHtml(adminName)},` : 'Hola,';

  await sendMail(
    { name: 'ID · Access & Identity', mailFromName: 'ID · Access & Identity', mailFromEmail: config.smtp.user },
    {
      to,
      subject: `Restablecer contraseña — ID Panel [${mailRef()}]`,
      html: `
        <div style="font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif;max-width:520px;margin:0 auto;background:#0F1B2E;color:#FFFFFF;border-radius:12px;overflow:hidden;">
          <div style="padding:24px 28px;background:#0B1320;border-bottom:2px solid #16A881;">
            <strong style="font-size:20px;letter-spacing:.5px;">ID</strong>
            <span style="color:#9AA6B6;font-size:12px;letter-spacing:1.5px;margin-left:8px;">ACCESS &amp; IDENTITY</span>
          </div>
          <div style="padding:28px;">
            <h2 style="margin:0 0 12px;color:#FFFFFF;">Recuperación de contraseña</h2>
            <p style="color:#9AA6B6;">${greeting}</p>
            <p style="color:#E2E8F0;">Recibimos una solicitud para restablecer tu contraseña del panel de administración de <strong>ID</strong>.</p>
            <p style="margin:24px 0;">
              <a href="${safeLink}" style="display:inline-block;padding:12px 24px;background:#16A881;color:#FFFFFF;text-decoration:none;border-radius:8px;font-weight:600;">Restablecer contraseña</a>
            </p>
            <p style="font-size:13px;color:#9AA6B6;">Si el botón no funciona, copia y pega este enlace:<br/><span style="color:#2BD09A;word-break:break-all;">${safeLink}</span></p>
            <p style="font-size:12px;color:#5B6678;margin-top:20px;">Este enlace expira en 15 minutos. Si no solicitaste este cambio, ignora este correo.</p>
          </div>
        </div>
      `,
    }
  );
};

const formatOtp = (code) => `${String(code).slice(0, 3)} ${String(code).slice(3)}`;

// Código OTP de 6 dígitos para confirmar cambio de correo de un usuario de proyecto (ej. MiStudio)
export const sendEmailChangeCodeEmail = async (project, { to, code, recipientName }) => {
  const safeProject = escapeHtml(project.name);
  const greeting = recipientName ? `Hola ${escapeHtml(recipientName)},` : 'Hola,';
  const spaced = escapeHtml(formatOtp(code));

  await sendMail(project, {
    to,
    subject: `Código de verificación para cambiar correo — ${project.name} [${mailRef()}]`,
    html: `
      <div style="font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif;max-width:520px;margin:0 auto;background:#0F1B2E;color:#FFFFFF;border-radius:12px;overflow:hidden;">
        <div style="padding:20px 26px;background:#0B1320;border-bottom:2px solid #16A881;">
          <strong style="font-size:18px;letter-spacing:.4px;">${safeProject}</strong>
          <span style="color:#9AA6B6;font-size:11px;letter-spacing:1.4px;margin-left:8px;">VERIFICACIÓN DE CORREO</span>
        </div>
        <div style="padding:28px;">
          <h2 style="margin:0 0 12px;color:#FFFFFF;">Confirma tu nuevo correo electrónico</h2>
          <p style="color:#9AA6B6;">${greeting}</p>
          <p style="color:#E2E8F0;">Ingresa el siguiente código de 6 dígitos en tu panel para completar el cambio de correo:</p>
          <div style="margin:22px 0;padding:18px;background:#0B1320;border:1px solid #16A881;border-radius:10px;text-align:center;">
            <span style="font-family:ui-monospace,Consolas,monospace;font-size:32px;font-weight:700;letter-spacing:6px;color:#2BD09A;">${spaced}</span>
          </div>
          <p style="font-size:12.5px;color:#9AA6B6;">Este código expira en <strong>15 minutos</strong> y admite máximo 3 intentos.</p>
          <p style="font-size:12px;color:#5B6678;margin-top:16px;">Si no solicitaste cambiar tu correo, ignora este mensaje.</p>
        </div>
      </div>
    `,
  });
};

// Código OTP de 6 dígitos para confirmar cambio de correo de un administrador del panel ID
export const sendAdminEmailChangeCodeEmail = async (to, adminName, code) =>
  sendEmailChangeCodeEmail(
    { name: 'ID · Access & Identity', mailFromName: 'ID · Access & Identity', mailFromEmail: config.smtp.user },
    { to, code, recipientName: adminName }
  );

// Código OTP de 6 dígitos para confirmar baja o reactivación (alta) de un proyecto
export const sendProjectLifecycleCodeEmail = async (to, adminName, projectName, action, code) => {
  const isArchive = action === 'archive';
  const safeProject = escapeHtml(projectName);
  const greeting = adminName ? `Hola ${escapeHtml(adminName)},` : 'Hola,';
  const spaced = escapeHtml(formatOtp(code));
  const title = isArchive ? 'Confirmar baja de proyecto' : 'Confirmar reactivación de proyecto';
  const subject = isArchive
    ? `Código para dar de baja "${projectName}" — ID Panel [${mailRef()}]`
    : `Código para dar de alta "${projectName}" — ID Panel [${mailRef()}]`;
  const detail = isArchive
    ? `Solicitaste <strong>dar de baja</strong> el proyecto <strong>${safeProject}</strong>. Al confirmar este código se desactivarán todas sus claves (Pruebas y Producción), se cerrarán las sesiones activas y pasará a la sección <strong>De baja</strong>.`
    : `Solicitaste <strong>dar de alta (reactivar)</strong> el proyecto <strong>${safeProject}</strong>. Al confirmar este código volverá al panel principal y sus claves quedarán activas de nuevo.`;
  const accent = isArchive ? '#EF4444' : '#16A881';

  await sendMail(
    { name: 'ID · Access & Identity', mailFromName: 'ID · Access & Identity', mailFromEmail: config.smtp.user },
    {
      to,
      subject,
      html: `
        <div style="font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif;max-width:520px;margin:0 auto;background:#0F1B2E;color:#FFFFFF;border-radius:12px;overflow:hidden;">
          <div style="padding:20px 26px;background:#0B1320;border-bottom:2px solid ${accent};">
            <strong style="font-size:18px;letter-spacing:.5px;">ID</strong>
            <span style="color:#9AA6B6;font-size:11px;letter-spacing:1.5px;margin-left:8px;">ACCESS &amp; IDENTITY</span>
          </div>
          <div style="padding:28px;">
            <h2 style="margin:0 0 12px;color:#FFFFFF;">${title}</h2>
            <p style="color:#9AA6B6;">${greeting}</p>
            <p style="color:#E2E8F0;line-height:1.55;">${detail}</p>
            <div style="margin:22px 0;padding:18px;background:#0B1320;border:1px solid ${accent};border-radius:10px;text-align:center;">
              <span style="font-family:ui-monospace,Consolas,monospace;font-size:32px;font-weight:700;letter-spacing:6px;color:#2BD09A;">${spaced}</span>
            </div>
            <p style="font-size:12.5px;color:#9AA6B6;">Este código expira en <strong>15 minutos</strong> y admite máximo 3 intentos.</p>
            <p style="font-size:12px;color:#5B6678;margin-top:16px;">Si no solicitaste esta acción, ignora este correo y revisa los accesos de tu panel.</p>
          </div>
        </div>
      `,
    }
  );
};
