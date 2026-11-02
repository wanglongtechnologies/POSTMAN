-- Postman Zero-Knowledge Ephemeral Drop Database Schema

CREATE TABLE IF NOT EXISTS `drops` (
    `session_id` VARCHAR(32) NOT NULL PRIMARY KEY,
    `payload` MEDIUMBLOB NOT NULL,
    `created_at` INT UNSIGNED NOT NULL,
    INDEX `idx_created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
