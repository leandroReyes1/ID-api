-- Verificación por código de 6 dígitos (OTP) para cambio de correo en usuarios y administradores
ALTER TABLE `User`
  ADD COLUMN `pendingEmail` VARCHAR(191) NULL,
  ADD COLUMN `emailCodeHash` VARCHAR(191) NULL,
  ADD COLUMN `emailCodeExpiry` DATETIME(3) NULL,
  ADD COLUMN `emailCodeAttempts` INTEGER NOT NULL DEFAULT 0;

ALTER TABLE `AdminUser`
  ADD COLUMN `pendingEmail` VARCHAR(191) NULL,
  ADD COLUMN `emailCodeHash` VARCHAR(191) NULL,
  ADD COLUMN `emailCodeExpiry` DATETIME(3) NULL,
  ADD COLUMN `emailCodeAttempts` INTEGER NOT NULL DEFAULT 0;
