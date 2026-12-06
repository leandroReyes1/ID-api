-- AlterTable
ALTER TABLE `Project` ADD COLUMN `mailFromEmail` VARCHAR(191) NULL,
    ADD COLUMN `smtpHost` VARCHAR(191) NULL,
    ADD COLUMN `smtpPassEnc` TEXT NULL,
    ADD COLUMN `smtpPort` INTEGER NULL,
    ADD COLUMN `smtpUser` VARCHAR(191) NULL;
