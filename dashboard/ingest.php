<?php
/*
 * Sentinel ingest endpoint.
 * The collector POSTs its JSON report here with the X-Sentinel-Token header.
 */
require_once __DIR__ . '/lib/store.php';

header('Content-Type: application/json');

function reply(int $code, array $body): void {
    http_response_code($code);
    echo json_encode($body);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    reply(405, ['ok' => false, 'error' => 'POST only']);
}

// Refuse to accept anything until a real token has been set in config.php
if (INGEST_TOKEN === 'ChangeThisToken-UseALongRandomValue' || strlen(INGEST_TOKEN) < 32) {
    reply(503, ['ok' => false, 'error' => 'set a long random INGEST_TOKEN in config.php first']);
}

$token = $_SERVER['HTTP_X_SENTINEL_TOKEN'] ?? '';
if (!is_string($token) || !hash_equals(INGEST_TOKEN, $token)) {
    reply(401, ['ok' => false, 'error' => 'bad or missing token']);
}

$raw = file_get_contents('php://input', false, null, 0, MAX_REPORT_BYTES + 1);
if ($raw === false || $raw === '') {
    reply(400, ['ok' => false, 'error' => 'empty body']);
}
if (strlen($raw) > MAX_REPORT_BYTES) {
    reply(413, ['ok' => false, 'error' => 'report too large']);
}
// PowerShell may prepend a UTF-8 byte order mark
if (substr($raw, 0, 3) === "\xEF\xBB\xBF") {
    $raw = substr($raw, 3);
}
$report = json_decode($raw, true);
if (!is_array($report)) {
    reply(400, ['ok' => false, 'error' => 'body is not valid JSON']);
}

try {
    $res = store_report($report, $raw);
} catch (Throwable $e) {
    error_log('Sentinel ingest error: ' . $e->getMessage());
    reply(500, ['ok' => false, 'error' => 'server error, see Apache error log']);
}
if (!$res['ok']) {
    reply(422, $res);
}
reply(200, $res);
