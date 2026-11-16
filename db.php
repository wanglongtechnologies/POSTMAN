<?php

declare(strict_types=1);

/**
 * db.php - Database connection and environment loader for Postman.
 *
 * Returns ['pdo' => PDO, 'config' => array<string, string>].
 */

if (!defined('POSTMAN_APP')) {
    header_remove('X-Powered-By');
    header('X-Content-Type-Options: nosniff');
    http_response_code(403);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'Forbidden']);
    exit;
}

header_remove('X-Powered-By');

/**
 * Parse a .env file into an associative array of key => value pairs.
 *
 * @return array<string, string>
 */
function loadEnv(string $path): array
{
    $env = [];
    if (!is_file($path) || !is_readable($path)) {
        return $env;
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return $env;
    }

    foreach ($lines as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            continue;
        }

        $parts = explode('=', $trimmed, 2);
        if (count($parts) !== 2) {
            continue;
        }

        $key = trim($parts[0]);
        $val = trim($parts[1]);

        if (
            strlen($val) >= 2 &&
            ((str_starts_with($val, '"') && str_ends_with($val, '"')) ||
            (str_starts_with($val, "'") && str_ends_with($val, "'")))
        ) {
            $val = substr($val, 1, -1);
        }

        if ($key !== '') {
            $env[$key] = $val;
        }
    }

    return $env;
}

/**
 * Terminate execution on fatal configuration or database errors.
 */
function failDatabaseBootstrap(string $message): never
{
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, $message . "\n");
        exit(1);
    }

    http_response_code(500);
    header('X-Content-Type-Options: nosniff');
    header('Content-Type: application/json');
    echo json_encode(['error' => $message]);
    exit;
}

// Prefer .env outside the public webroot when available.
$parentEnv = dirname(__DIR__) . '/.env';
$localEnv = __DIR__ . '/.env';
$envPath = is_file($parentEnv) ? $parentEnv : $localEnv;
$env = loadEnv($envPath);

$dbHost = ($env['DB_ADDR'] ?? '') !== '' ? $env['DB_ADDR'] : '127.0.0.1';
$dbPort = ($env['DB_PORT'] ?? '') !== '' ? $env['DB_PORT'] : '3306';
$dbName = $env['DB_NAME'] ?? '';
$dbUser = $env['DB_USER'] ?? '';
$dbPass = $env['DB_PASS'] ?? '';

if ($dbName === '' || $dbUser === '') {
    failDatabaseBootstrap('Database configuration is incomplete');
}

try {
    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $dbHost, $dbPort, $dbName);
    $pdo = new PDO($dsn, $dbUser, $dbPass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
} catch (PDOException $e) {
    failDatabaseBootstrap('Database connection failed');
}

return [
    'pdo' => $pdo,
    'config' => $env,
];
