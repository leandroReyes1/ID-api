-- AlterTable
ALTER TABLE `AdminUser` ADD COLUMN `isActive` BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN `name` VARCHAR(191) NULL,
    ADD COLUMN `resetTokenExpiry` DATETIME(3) NULL,
    ADD COLUMN `resetTokenHash` VARCHAR(191) NULL,
    ADD COLUMN `role` ENUM('owner', 'editor', 'viewer') NOT NULL DEFAULT 'owner',
    ADD COLUMN `updatedAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3);

-- CreateIndex
CREATE INDEX `AdminUser_resetTokenHash_idx` ON `AdminUser`(`resetTokenHash`);
