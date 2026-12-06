// Esquemas de validación de entrada de cada endpoint.
import { s } from './validate.js';

const password = (opts = {}) => s.string({ min: 1, max: 72, ...opts }); // bcrypt solo usa los primeros 72 bytes

// ---------- API de proyectos (/api/v1/auth) ----------
export const loginSchema = {
  identifier: s.string({ min: 1, max: 254, trim: true }),
  password: s.string({ min: 1, max: 200 }),
};
export const refreshSchema = { refreshToken: s.string({ min: 10, max: 300 }) };
export const changePasswordSchema = { currentPassword: s.string({ min: 1, max: 200 }), newPassword: password() };
export const forgotPasswordSchema = {
  email: s.email(),
  useRecoveryEmail: s.boolean({ optional: true }),
};
export const resetPasswordSchema = { token: s.string({ min: 10, max: 200 }), newPassword: password() };
export const requestEmailChangeSchema = {
  newEmail: s.email(),
  currentPassword: s.string({ min: 1, max: 200 }),
  sendTo: s.enum({ values: ['new_email', 'recovery_email'], optional: true }),
};
export const confirmEmailChangeSchema = {
  code: s.string({ min: 6, max: 12, trim: true }),
};
export const updateRecoveryEmailSchema = {
  recoveryEmail: s.email({ optional: true, nullable: true, emptyAsNull: true }),
  currentPassword: s.string({ min: 1, max: 200 }),
};

const httpUrl = () =>
  s.string({ max: 500, trim: true, optional: true, nullable: true, emptyAsNull: true, pattern: /^https?:\/\//i, patternMessage: 'debe empezar por http:// o https://' });

// ---------- API de proyectos (/api/v1/users) ----------
export const provisionUserSchema = {
  email: s.email({ optional: true }),
  recoveryEmail: s.email({ optional: true, nullable: true, emptyAsNull: true }),
  username: s.string({ min: 1, max: 64, trim: true, pattern: /^[^\s@]+$/, patternMessage: 'no puede contener espacios ni "@"', optional: true }),
  name: s.string({ min: 1, max: 120, trim: true, optional: true }),
  role: s.string({ min: 1, max: 50, trim: true, optional: true }),
  password: password({ optional: true }),
  passwordChangeMode: s.enum({ values: ['recommended', 'required', 'none'], optional: true }),
  loginUrl: httpUrl(),
  sendEmail: s.boolean({ optional: true }),
};

export const updateUserStatusSchema = {
  isActive: s.boolean(),
};

// ---------- Panel de administración (/api/admin) ----------
const nullableText = (max) => s.string({ max, trim: true, optional: true, nullable: true, emptyAsNull: true });
const resetUrl = httpUrl;
const environment = () => s.enum({ values: ['development', 'production'], optional: true });

export const adminLoginSchema = { email: s.string({ min: 1, max: 254, trim: true }), password: s.string({ min: 1, max: 200 }) };
export const adminForgotPasswordSchema = { email: s.email() };
export const adminResetPasswordSchema = { token: s.string({ min: 10, max: 200 }), newPassword: s.string({ min: 10, max: 72 }) };
export const adminChangePasswordSchema = {
  currentPassword: s.string({ min: 1, max: 200 }),
  newPassword: s.string({ min: 10, max: 72 }),
};
export const adminUpdateProfileSchema = {
  name: nullableText(100),
};

const adminRole = (opts = {}) => s.enum({ values: ['owner', 'editor', 'viewer'], ...opts });

export const createCollaboratorSchema = {
  name: nullableText(100),
  email: s.email(),
  password: s.string({ min: 10, max: 72 }),
  role: adminRole(),
};

export const updateCollaboratorSchema = {
  name: nullableText(100),
  role: adminRole({ optional: true }),
  isActive: s.boolean({ optional: true }),
  password: s.string({ min: 10, max: 72, optional: true }),
};

const projectSettings = {
  customerName: nullableText(100),
  resetUrl: resetUrl(),
  loginUrl: httpUrl(),
  mailFromName: nullableText(100),
  mailFromEmail: s.email({ optional: true, nullable: true, emptyAsNull: true }),
  smtpHost: nullableText(200),
  smtpPort: s.number({ int: true, min: 1, max: 65535, optional: true, nullable: true, emptyAsNull: true }),
  smtpUser: nullableText(254),
  smtpPass: s.string({ min: 1, max: 500, optional: true, nullable: true }),
  allowApiProvisioning: s.boolean({ optional: true }),
  sessionHours: s.number({ int: true, min: 1, max: 8760, optional: true }),
  accessTokenMinutes: s.number({ int: true, min: 1, max: 1440, optional: true }),
  minPasswordLength: s.number({ int: true, min: 1, max: 72, optional: true }),
  requireStrongPassword: s.boolean({ optional: true }),
};

export const createProjectSchema = {
  name: s.string({ min: 1, max: 100, trim: true }),
  ...projectSettings,
  origins: s.array({
    optional: true,
    max: 50,
    of: s.object({ shape: { url: s.string({ min: 1, max: 300, trim: true }), environment: environment() } }),
  }),
  roles: s.array({ optional: true, max: 50, of: s.string({ min: 1, max: 50, trim: true }) }),
};

export const updateProjectSchema = {
  name: s.string({ min: 1, max: 100, trim: true, optional: true }),
  ...projectSettings,
  isActive: s.boolean({ optional: true }),
};

export const activateProductionSchema = {
  productionOrigins: s.array({
    max: 20,
    of: s.string({ min: 1, max: 300, trim: true }),
  }),
  loginUrl: httpUrl(),
  resetUrl: resetUrl(),
  mailFromName: nullableText(100),
  mailFromEmail: s.email({ optional: true, nullable: true, emptyAsNull: true }),
  smtpHost: nullableText(200),
  smtpPort: s.number({ int: true, min: 1, max: 65535, optional: true, nullable: true, emptyAsNull: true }),
  smtpUser: nullableText(254),
  smtpPass: s.string({ min: 1, max: 500, optional: true, nullable: true }),
};

export const rotateSecretSchema = {
  env: s.enum({ values: ['test', 'production'], optional: true }),
};

export const requestProjectLifecycleSchema = {
  action: s.enum({ values: ['archive', 'restore'] }),
};

export const confirmProjectLifecycleSchema = {
  action: s.enum({ values: ['archive', 'restore'] }),
  code: s.string({ min: 6, max: 12, trim: true }),
};

export const createOriginSchema = { url: s.string({ min: 1, max: 300, trim: true }), environment: environment() };
export const updateOriginSchema = { isActive: s.boolean({ optional: true }), environment: environment() };
export const createRoleSchema = { name: s.string({ min: 1, max: 50, trim: true }) };
export const testEmailSchema = { to: s.email() };

const username = (opts = {}) =>
  s.string({ min: 1, max: 64, trim: true, pattern: /^[^\s@]+$/, patternMessage: 'no puede contener espacios ni "@"', ...opts });

export const createUserSchema = {
  username: username({ optional: true }),
  email: s.email({ optional: true }),
  recoveryEmail: s.email({ optional: true, nullable: true, emptyAsNull: true }),
  password: password(),
  roleId: s.string({ max: 64, optional: true, nullable: true, emptyAsNull: true }),
  mustChangePassword: s.boolean({ optional: true }),
  recommendPasswordChange: s.boolean({ optional: true }),
};

export const updateUserSchema = {
  username: username({ optional: true }),
  email: s.email({ optional: true, nullable: true, emptyAsNull: true }),
  recoveryEmail: s.email({ optional: true, nullable: true, emptyAsNull: true }),
  password: password({ optional: true }),
  roleId: s.string({ max: 64, optional: true, nullable: true, emptyAsNull: true }),
  isActive: s.boolean({ optional: true }),
  mustChangePassword: s.boolean({ optional: true }),
  recommendPasswordChange: s.boolean({ optional: true }),
};
