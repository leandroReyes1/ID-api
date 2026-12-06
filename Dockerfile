FROM node:20-alpine

WORKDIR /app

# Instala TODO (Prisma CLI es devDependency) para generar el cliente y luego deja solo producción
COPY package*.json .npmrc ./
RUN npm ci

COPY . .

# Generar Prisma Client (URL ficticia: solo hace falta para compilar, no se conecta)
RUN DATABASE_URL="mysql://dummy:dummy@localhost:3306/dummy" npx prisma generate \
    && npm prune --omit=dev

ENV NODE_ENV=production
EXPOSE 5001

# Ejecuta como usuario sin privilegios
USER node

# Docker marca el contenedor como "unhealthy" si /api/health falla (incluye comprobar la BD)
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 \
  CMD node scripts/healthcheck.js || exit 1

CMD ["npm", "start"]
