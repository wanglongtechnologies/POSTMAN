-- Postman Zero-Knowledge Ephemeral Drop Database Schema
-- Apply once as a privileged database user, then grant only
-- SELECT, INSERT, UPDATE, DELETE on these tables to the web app user.

CREATE TABLE IF NOT EXISTS `drops` (
    `session_id` VARCHAR(32) NOT NULL PRIMARY KEY,
    `payload` MEDIUMBLOB NOT NULL,
    `created_at` INT UNSIGNED NOT NULL,
    INDEX `idx_created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `rate_limits` (
    `ip_hash` CHAR(64) NOT NULL PRIMARY KEY,
    `requests` INT UNSIGNED NOT NULL DEFAULT 1,
    `reset_at` INT UNSIGNED NOT NULL,
    INDEX `idx_reset_at` (`reset_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
