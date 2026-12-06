-- Correo de recuperación opcional en User para recuperar acceso si pierde el correo principal
ALTER TABLE `User`
  ADD COLUMN `recoveryEmail` VARCHAR(191) NULL;
