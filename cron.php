<?php

declare(strict_types=1);

/**
 * cron.php - CLI maintenance script for Postman.
 *
 * Usage:
 *   php cron.php          Purge abandoned drops (> 300s) and expired rate limits.
 *   php cron.php --init   Apply schema.sql to initialize database tables.
 */

if (PHP_SAPI !== 'cli') {
    header_remove('X-Powered-By');
    header('X-Content-Type-Options: nosniff');
    http_response_code(403);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'Forbidden: CLI access only']);
    exit;
}

define('POSTMAN_APP', true);

const DROP_TTL_SECONDS = 300;

/** @var array{pdo: PDO, config: array<string, string>} $db */
$db = require __DIR__ . '/db.php';
$pdo = $db['pdo'];

$args = $argv ?? [];
if (in_array('--init', $args, true)) {
    $schemaPath = __DIR__ . '/schema.sql';
    $schemaSql = is_file($schemaPath) ? file_get_contents($schemaPath) : false;
    if ($schemaSql === false) {
        fwrite(STDERR, '[' . date('Y-m-d H:i:s') . "] Unable to read schema.sql\n");
        exit(1);
    }

    try {
        $pdo->exec($schemaSql);
        echo '[' . date('Y-m-d H:i:s') . "] Database schema initialized successfully.\n";
        exit(0);
    } catch (PDOException $e) {
        fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] Schema initialization failed: ' . $e->getMessage() . "\n");
        exit(1);
    }
}

$now = time();
$cutoffTime = $now - DROP_TTL_SECONDS;

try {
    $stmt = $pdo->prepare('DELETE FROM `drops` WHERE `created_at` < :cutoff');
    $stmt->execute([':cutoff' => $cutoffTime]);
    $purgedDrops = $stmt->rowCount();

    $rlStmt = $pdo->prepare('DELETE FROM `rate_limits` WHERE `reset_at` < :now');
    $rlStmt->execute([':now' => $now]);
    $purgedRateLimits = $rlStmt->rowCount();

    echo '[' . date('Y-m-d H:i:s') . "] Purged {$purgedDrops} drops and {$purgedRateLimits} expired rate limits.\n";
    exit(0);
} catch (PDOException $e) {
    fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] Cleanup operation failed: ' . $e->getMessage() . "\n");
    exit(1);
}
