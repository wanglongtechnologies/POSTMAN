<?php

declare(strict_types=1);

/**
 * cron.php - CLI maintenance script for Postman.
 *
 * Usage:
 *   php cron.php   Purge abandoned drops (> 300s).
 */

if (PHP_SAPI !== 'cli') {
    header_remove('X-Powered-By');
    header('X-Content-Type-Options: nosniff');
    http_response_code(403);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'Forbidden: CLI access only']);
    exit;
}

const DROP_TTL_SECONDS = 300;

/** @var array{pdo: PDO, config: array<string, string>} $db */
$db = require __DIR__ . '/db.php';
$pdo = $db['pdo'];

$now = time();
$cutoffTime = $now - DROP_TTL_SECONDS;

try {
    $stmt = $pdo->prepare('DELETE FROM `drops` WHERE `created_at` < :cutoff');
    $stmt->execute([':cutoff' => $cutoffTime]);
    $purgedDrops = $stmt->rowCount();

    echo '[' . date('Y-m-d H:i:s') . "] Purged {$purgedDrops} drops.\n";
    exit(0);
} catch (PDOException $e) {
    fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] Cleanup operation failed: ' . $e->getMessage() . "\n");
    exit(1);
}
