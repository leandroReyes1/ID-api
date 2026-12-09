-- Caducidad de 24 horas para contraseñas temporales generadas al aprovisionar usuarios
ALTER TABLE `User`
  ADD COLUMN `tempPasswordExpiresAt` DATETIME(3) NULL;
