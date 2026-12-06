import { Router } from 'express';
import { requireClient } from '../middlewares/client.middleware.js';
import { requireApiProvisioning, provisionUser, updateUserStatus } from '../controllers/users.controller.js';

const router = Router();

// Todas las rutas exigen credenciales del proyecto y que el aprovisionamiento esté habilitado
router.use(requireClient, requireApiProvisioning);

router.post('/provision', provisionUser);
router.patch('/:userId/status', updateUserStatus);

export default router;
