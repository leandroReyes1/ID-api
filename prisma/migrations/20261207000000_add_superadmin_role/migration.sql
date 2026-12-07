-- Habilita el rol exclusivo `superadmin` en todos los proyectos existentes (incluyendo MiStudio)
-- y registra `https://control.mistudio.style` como origen de producción válido para MiStudio.

INSERT INTO `Role` (`id`, `projectId`, `name`)
SELECT UUID(), p.`id`, 'superadmin'
FROM `Project` p
WHERE NOT EXISTS (
  SELECT 1 FROM `Role` r WHERE r.`projectId` = p.`id` AND r.`name` = 'superadmin'
);

INSERT INTO `ProjectOrigin` (`id`, `projectId`, `url`, `environment`, `isActive`, `createdAt`)
SELECT UUID(), p.`id`, 'https://control.mistudio.style', 'production', true, NOW(3)
FROM `Project` p
WHERE (p.`clientId` = 'mistudio_97f3e591' OR p.`liveClientId` = 'mistudio_live_0941d3b7')
  AND NOT EXISTS (
    SELECT 1 FROM `ProjectOrigin` o
    WHERE o.`projectId` = p.`id` AND o.`url` = 'https://control.mistudio.style'
  );
