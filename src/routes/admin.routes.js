import { Router } from 'express';
import { requireAdmin, requireAdminRole } from '../middlewares/admin.middleware.js';
import { adminLoginLimiter, adminResetLimiter } from '../middlewares/rateLimit.middleware.js';
import * as c from '../controllers/admin.controller.js';

const router = Router();
const canEdit = requireAdminRole('owner', 'editor');
const onlyOwner = requireAdminRole('owner');

// Rutas públicas del panel (login, logout, recuperación de contraseña)
router.post('/login', adminLoginLimiter, c.adminLogin);
router.post('/logout', c.adminLogout);
router.post('/forgot-password', adminResetLimiter, c.adminForgotPassword);
router.post('/reset-password', adminResetLimiter, c.adminResetPassword);

// Todo lo demás requiere sesión activa en el panel (owner, editor o viewer)
router.use(requireAdmin);

// Perfil propio (cualquier rol)
router.get('/me', c.adminMe);
router.patch('/profile', c.adminUpdateProfile);
router.post('/change-password', c.adminChangePassword);
router.post('/request-email-change', adminResetLimiter, c.adminRequestEmailChange);
router.post('/confirm-email-change', adminResetLimiter, c.adminConfirmEmailChange);
router.get('/connection-info', c.connectionInfo);

// Colaboradores (exclusivo de owner)
router.get('/collaborators', onlyOwner, c.listCollaborators);
router.post('/collaborators', onlyOwner, c.createCollaborator);
router.patch('/collaborators/:adminId', onlyOwner, c.updateCollaborator);
router.delete('/collaborators/:adminId', onlyOwner, c.deleteCollaborator);

// Proyectos (lectura para todos; edición para owner/editor; eliminar/rotar solo owner)
router.get('/projects', c.listProjects);
router.post('/projects', canEdit, c.createProject);
router.get('/projects/:id', c.getProject);
router.patch('/projects/:id', canEdit, c.updateProject);
router.post('/projects/:id/activate-production', canEdit, c.activateProduction);
router.post('/projects/:id/request-lifecycle', canEdit, adminResetLimiter, c.requestProjectLifecycle);
router.post('/projects/:id/confirm-lifecycle', canEdit, adminResetLimiter, c.confirmProjectLifecycle);
router.delete('/projects/:id', onlyOwner, c.deleteProject);
router.post('/projects/:id/rotate-secret', onlyOwner, c.rotateSecret);
router.post('/projects/:id/test-email', canEdit, c.testProjectEmail);

// Orígenes (dominios / localhost)
router.post('/projects/:id/origins', canEdit, c.addOrigin);
router.patch('/projects/:id/origins/:originId', canEdit, c.updateOrigin);
router.delete('/projects/:id/origins/:originId', canEdit, c.deleteOrigin);

// Roles
router.post('/projects/:id/roles', canEdit, c.addRole);
router.delete('/projects/:id/roles/:roleId', canEdit, c.deleteRole);

// Usuarios del proyecto
router.get('/projects/:id/users', c.listUsers);
router.post('/projects/:id/users', canEdit, c.createUser);
router.patch('/projects/:id/users/:userId', canEdit, c.updateUser);
router.delete('/projects/:id/users/:userId', canEdit, c.deleteUser);
router.post('/projects/:id/users/:userId/unlock', canEdit, c.unlockUser);
router.delete('/projects/:id/users/:userId/sessions', canEdit, c.revokeAllUserSessions);

// Sesiones activas
router.get('/projects/:id/sessions', c.listSessions);
router.delete('/projects/:id/sessions/:sessionId', canEdit, c.revokeOneSession);

// Auditoría
router.get('/projects/:id/audit', c.listAudit);

export default router;
