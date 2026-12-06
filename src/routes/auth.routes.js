import { Router } from 'express';
import { requireClient } from '../middlewares/client.middleware.js';
import { loginLimiter, resetLimiter } from '../middlewares/rateLimit.middleware.js';
import {
  login,
  refresh,
  logout,
  logoutAll,
  verify,
  me,
  changePassword,
  forgotPassword,
  resetPassword,
  requestEmailChange,
  confirmEmailChange,
  updateRecoveryEmail,
} from '../controllers/auth.controller.js';

const router = Router();

// Todas las rutas exigen las credenciales del proyecto (X-Client-Id / X-Client-Secret)
router.use(requireClient);

router.post('/login', loginLimiter, login);
router.post('/refresh', refresh);
router.post('/logout', logout);
router.post('/logout-all', logoutAll);
router.post('/verify', verify);
router.get('/me', me);
router.post('/change-password', changePassword);
router.post('/request-email-change', resetLimiter, requestEmailChange);
router.post('/confirm-email-change', resetLimiter, confirmEmailChange);
router.patch('/recovery-email', updateRecoveryEmail);
router.post('/forgot-password', resetLimiter, forgotPassword);
router.post('/reset-password', resetLimiter, resetPassword);

export default router;
