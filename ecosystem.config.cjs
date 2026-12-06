// Configuración de PM2 para producción: pm2 start ecosystem.config.cjs
// Logs: PM2 guarda stdout/stderr (líneas JSON) en ~/.pm2/logs/ ; usa pm2-logrotate para rotarlos.
module.exports = {
  apps: [
    {
      name: 'id',
      script: 'src/server.js',
      instances: 1, // el rate limit y los contadores viven en memoria: con varias instancias hace falta Redis
      exec_mode: 'fork',
      autorestart: true,
      max_memory_restart: '400M',
      kill_timeout: 10000, // da tiempo al apagado ordenado (server.close) antes de forzar
      min_uptime: '10s',
      max_restarts: 10,
      time: false, // la hora ya viene dentro de cada línea JSON
      env: {
        NODE_ENV: 'production',
        LOG_LEVEL: 'info',
      },
    },
  ],
};
