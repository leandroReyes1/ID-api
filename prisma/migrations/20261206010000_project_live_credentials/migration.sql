-- Claves y estado de activación de Producción (Live) para proyectos
ALTER TABLE `Project`
  ADD COLUMN `liveClientId` VARCHAR(191) NULL,
  ADD COLUMN `liveClientSecretHash` VARCHAR(191) NULL,
  ADD COLUMN `liveEnabled` BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN `liveActivatedAt` DATETIME(3) NULL;

CREATE UNIQUE INDEX `Project_liveClientId_key` ON `Project`(`liveClientId`);
