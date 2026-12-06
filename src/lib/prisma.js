import { PrismaClient } from '@prisma/client';
import { PrismaMariaDb } from '@prisma/adapter-mariadb';
import { config } from '../config/env.js';

const adapter = new PrismaMariaDb(config.databaseUrl.replace(/^mysql:\/\//, 'mariadb://'));
const prisma = new PrismaClient({ adapter });

export default prisma;
