<?php

declare(strict_types=1);

/**
 * api.php - End-to-End Encrypted Ephemeral Drop Mailbox API.
 */

const MAX_PAYLOAD_BYTES = 262144; // 256 KB
const MIN_PAYLOAD_BYTES = 93;     // 65B ECDH PubKey + 12B IV + 16B GCM Tag
const POST_LIMIT_MAX = 30;
const POST_LIMIT_WINDOW = 60;
const GET_LIMIT_MAX = 60;
const GET_LIMIT_WINDOW = 60;

header_remove('X-Powered-By');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

/**
 * Emit a JSON response and terminate execution.
 *
 * @param array<string, mixed> $payload
 */
function sendJson(int $statusCode, array $payload): never
{
    http_response_code($statusCode);
    header('Content-Type: application/json');
    echo json_encode($payload);
    exit;
}

/**
 * Enforce an atomic per-IP sliding/fixed window rate limit using HMAC-hashed keys.
 */
function checkRateLimit(
    PDO $pdo,
    string $action,
    string $ip,
    int $maxRequests,
    int $windowSeconds,
    string $secret
): bool {
    $now = time();
    $hmacKey = $secret !== '' ? $secret : 'postman-default-rate-limit-key';
    $key = hash_hmac('sha256', "{$action}:{$ip}", $hmacKey);
    $nextReset = $now + $windowSeconds;

    try {
        $pdo->beginTransaction();

        $upsert = $pdo->prepare(
            'INSERT INTO `rate_limits` (`ip_hash`, `requests`, `reset_at`)
             VALUES (:key, 1, :reset_insert)
             ON DUPLICATE KEY UPDATE
                `requests` = IF(`reset_at` > :now_check, `requests` + 1, 1),
                `reset_at` = IF(`reset_at` > :now_reset, `reset_at`, :reset_update)'
        );
        $upsert->execute([
            ':key' => $key,
            ':reset_insert' => $nextReset,
            ':now_check' => $now,
            ':now_reset' => $now,
            ':reset_update' => $nextReset,
        ]);

        $stmt = $pdo->prepare('SELECT `requests` FROM `rate_limits` WHERE `ip_hash` = :key');
        $stmt->execute([':key' => $key]);
        $row = $stmt->fetch();

        $pdo->commit();

        if ($row === false) {
            return true;
        }

        return (int) $row['requests'] <= $maxRequests;
    } catch (PDOException $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        return true;
    }
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method !== 'GET' && $method !== 'POST') {
    header('Allow: GET, POST');
    sendJson(405, ['error' => 'Method not allowed']);
}

$sessionId = $_SERVER['HTTP_X_SESSION_ID'] ?? '';
if (!is_string($sessionId) || preg_match('/^[a-f0-9]{32}$/', $sessionId) !== 1) {
    sendJson(400, ['error' => 'Invalid or missing session ID']);
}

$payload = '';
if ($method === 'POST') {
    $rawInput = file_get_contents('php://input', false, null, 0, MAX_PAYLOAD_BYTES + 1);
    if ($rawInput === false || $rawInput === '') {
        sendJson(400, ['error' => 'Empty payload']);
    }

    $payloadLen = strlen($rawInput);
    if ($payloadLen > MAX_PAYLOAD_BYTES) {
        sendJson(413, ['error' => 'Payload exceeds 256KB limit']);
    }

    if ($payloadLen < MIN_PAYLOAD_BYTES) {
        sendJson(400, ['error' => 'Payload is too small to be a valid encrypted envelope']);
    }

    $payload = $rawInput;
} else {
    $readToken = $_SERVER['HTTP_X_READ_TOKEN'] ?? '';
    if (!is_string($readToken) || preg_match('/^[a-f0-9]{32}$/', $readToken) !== 1) {
        sendJson(403, ['error' => 'Invalid or missing read authorization token']);
    }

    $tokenBytes = hex2bin($readToken);
    if ($tokenBytes === false) {
        sendJson(403, ['error' => 'Corrupt read authorization token']);
    }

    $derivedSessionId = substr(hash('sha256', $tokenBytes), 0, 32);
    if (!hash_equals($derivedSessionId, $sessionId)) {
        sendJson(403, ['error' => 'Read authorization token does not match mailbox session']);
    }
}

/** @var array{pdo: PDO, config: array<string, string>} $db */
$db = require __DIR__ . '/db.php';
$pdo = $db['pdo'];
$config = $db['config'];

$clientIp = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
$rateLimitSecret = $config['RATE_LIMIT_SECRET'] ?? '';

if ($method === 'POST') {
    if (!checkRateLimit($pdo, 'POST', $clientIp, POST_LIMIT_MAX, POST_LIMIT_WINDOW, $rateLimitSecret)) {
        header('Retry-After: ' . POST_LIMIT_WINDOW);
        sendJson(429, ['error' => 'Rate limit exceeded. Please wait before sending more mail.']);
    }

    try {
        $stmt = $pdo->prepare(
            'INSERT INTO `drops` (`session_id`, `payload`, `created_at`)
             VALUES (:session_id, :payload, :created_at)'
        );
        $stmt->execute([
            ':session_id' => $sessionId,
            ':payload' => $payload,
            ':created_at' => time(),
        ]);

        sendJson(200, ['status' => 'stored']);
    } catch (PDOException $e) {
        if ($e->getCode() === '23000' || ($e->errorInfo[1] ?? 0) === 1062) {
            sendJson(409, ['error' => 'A mail is already pending in this mailbox']);
        }

        sendJson(500, ['error' => 'Failed to store payload']);
    }
}

if (!checkRateLimit($pdo, 'GET', $clientIp, GET_LIMIT_MAX, GET_LIMIT_WINDOW, $rateLimitSecret)) {
    header('Retry-After: ' . GET_LIMIT_WINDOW);
    sendJson(429, ['error' => 'Rate limit exceeded. Please wait before checking mail again.']);
}

try {
    $pdo->beginTransaction();

    $stmt = $pdo->prepare('SELECT `payload` FROM `drops` WHERE `session_id` = :id FOR UPDATE');
    $stmt->execute([':id' => $sessionId]);
    $row = $stmt->fetch();

    if ($row === false) {
        $pdo->rollBack();
        sendJson(404, ['status' => 'empty']);
    }

    $delStmt = $pdo->prepare('DELETE FROM `drops` WHERE `session_id` = :id');
    $delStmt->execute([':id' => $sessionId]);
    $pdo->commit();

    $binaryPayload = (string) $row['payload'];
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . strlen($binaryPayload));
    echo $binaryPayload;
    exit;
} catch (PDOException $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    sendJson(500, ['error' => 'Failed to retrieve payload']);
}
