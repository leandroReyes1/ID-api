-- Baja lógica de proyectos (ocultar + desactivar claves), propietario creador y código OTP de confirmación
ALTER TABLE `Project`
  ADD COLUMN `createdByAdminId` VARCHAR(191) NULL,
  ADD COLUMN `createdByRole` ENUM('owner', 'editor', 'viewer') NULL,
  ADD COLUMN `archivedAt` DATETIME(3) NULL,
  ADD COLUMN `archivedByAdminId` VARCHAR(191) NULL,
  ADD COLUMN `lifecycleCodeHash` VARCHAR(191) NULL,
  ADD COLUMN `lifecycleCodeAction` VARCHAR(191) NULL,
  ADD COLUMN `lifecycleCodeAdminId` VARCHAR(191) NULL,
  ADD COLUMN `lifecycleCodeExpiry` DATETIME(3) NULL,
  ADD COLUMN `lifecycleCodeAttempts` INTEGER NOT NULL DEFAULT 0;
