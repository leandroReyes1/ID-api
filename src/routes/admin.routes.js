import { Router } from 'express';
import { requireAdmin } from '../middlewares/admin.middleware.js';
import { adminLoginLimiter } from '../middlewares/rateLimit.middleware.js';
import * as c from '../controllers/admin.controller.js';

const router = Router();

// Sesión de administrador
router.post('/login', adminLoginLimiter, c.adminLogin);
router.post('/logout', c.adminLogout);

// Todo lo demás requiere administrador autenticado
router.use(requireAdmin);

router.get('/me', c.adminMe);
router.post('/change-password', c.adminChangePassword);
router.get('/connection-info', c.connectionInfo);

// Proyectos
router.get('/projects', c.listProjects);
router.post('/projects', c.createProject);
router.get('/projects/:id', c.getProject);
router.patch('/projects/:id', c.updateProject);
router.delete('/projects/:id', c.deleteProject);
router.post('/projects/:id/rotate-secret', c.rotateSecret);
router.post('/projects/:id/test-email', c.testProjectEmail);

// Orígenes (dominios / localhost)
router.post('/projects/:id/origins', c.addOrigin);
router.patch('/projects/:id/origins/:originId', c.updateOrigin);
router.delete('/projects/:id/origins/:originId', c.deleteOrigin);

// Roles
router.post('/projects/:id/roles', c.addRole);
router.delete('/projects/:id/roles/:roleId', c.deleteRole);

// Usuarios del proyecto
router.get('/projects/:id/users', c.listUsers);
router.post('/projects/:id/users', c.createUser);
router.patch('/projects/:id/users/:userId', c.updateUser);
router.delete('/projects/:id/users/:userId', c.deleteUser);
router.post('/projects/:id/users/:userId/unlock', c.unlockUser);
router.delete('/projects/:id/users/:userId/sessions', c.revokeAllUserSessions);

// Sesiones activas
router.get('/projects/:id/sessions', c.listSessions);
router.delete('/projects/:id/sessions/:sessionId', c.revokeOneSession);

// Auditoría
router.get('/projects/:id/audit', c.listAudit);

export default router;
