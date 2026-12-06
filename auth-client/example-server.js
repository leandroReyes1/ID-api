// Ejemplo de cómo se integra auth-client en el backend de un proyecto Express.
// Copia solo lo que necesites a tu servidor real.
import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createAuthClient } from './index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const auth = createAuthClient(); // lee las 3 variables del .env

app.use(express.json());

// Rutas de autenticación: /auth/login, /auth/logout, /auth/me, /auth/forgot-password, ...
app.use('/auth', auth.router(express));

// Pantallas de login (carpeta ui/). En tu proyecto puedes servirlas desde donde quieras.
app.use(express.static(path.join(__dirname, 'ui')));

// Ruta protegida: solo usuarios con sesión
app.get('/panel', auth.requireAuth, (req, res) => {
  res.json({ mensaje: `Hola ${req.user.username}`, rol: req.user.role });
});

// Ruta solo para el rol ADMIN
app.get('/admin-only', auth.requireAuth, auth.requireRole('ADMIN'), (req, res) => {
  res.json({ ok: true });
});

app.listen(3000, () => console.log('Proyecto de ejemplo en http://localhost:3000/login.html'));
