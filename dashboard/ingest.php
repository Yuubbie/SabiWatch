<?php
/*
 * Sentinel ingest endpoint.
 * The collector POSTs its JSON report here with the X-Sentinel-Token header.
 */
require_once __DIR__ . '/lib/store.php';

function refused_token_alert(): void {
    alert_once('badtoken', 60, 'SabiWatch security: a report with a wrong or missing token was refused. Either a PC still has an old token, or someone is testing the dashboard. Check the Apache error log for the address. (Max one of these per hour.)');
}

header('Content-Type: application/json');

function reply(int $code, array $body): void {
    http_response_code($code);
    echo json_encode($body);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    reply(405, ['ok' => false, 'error' => 'POST only']);
}

// Each computer has its own token (v1.1). The token is stored only as a SHA-256 hash.
$token = $_SERVER['HTTP_X_SENTINEL_TOKEN'] ?? '';
if (!is_string($token) || strlen($token) < 32 || strlen($token) > 128) {
    refused_token_alert();
    reply(401, ['ok' => false, 'error' => 'bad or missing token']);
}
$agent = null;
try {
    $agent = q('SELECT id, hostname FROM agents WHERE token_hash = ? AND revoked = 0', [hash('sha256', $token)])->fetch() ?: null;
} catch (PDOException $e) {
    // agents table missing: the v1.1 upgrade has not been run yet; fall back to the shared token below
}
if (!$agent) {
    // v1 shared token: only while upgrading, and never with the placeholder value
    $sharedOk = defined('ALLOW_SHARED_TOKEN') ? ALLOW_SHARED_TOKEN : true;
    $sharedSet = INGEST_TOKEN !== 'ChangeThisToken-UseALongRandomValue' && strlen(INGEST_TOKEN) >= 32;
    if (!($sharedOk && $sharedSet && hash_equals(INGEST_TOKEN, $token))) {
        error_log('Sentinel: report refused (bad token) from ' . preg_replace('/[^0-9a-fA-F:.]/', '', (string) ($_SERVER['REMOTE_ADDR'] ?? '')));
        refused_token_alert();
        reply(401, ['ok' => false, 'error' => 'bad or missing token']);
    }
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

// A computer's token only works for that computer's own name
if ($agent && strcasecmp((string) ($report['host']['name'] ?? ''), (string) $agent['hostname']) !== 0) {
    error_log('Sentinel: token for ' . $agent['hostname'] . ' used to send a report for another computer');
    $claimed = (string) ($report['host']['name'] ?? '');
    $claimed = preg_match('/^[A-Za-z0-9._-]{1,64}$/', $claimed) ? $claimed : '(invalid name)';
    alert_once('misuse:' . $agent['hostname'], 60, "SabiWatch SECURITY: the token for {$agent['hostname']} was used to send a report pretending to be $claimed. That token may be stolen. Revoke it: php lib\\cli.php revoke-pc {$agent['hostname']}");
    reply(403, ['ok' => false, 'error' => 'this token belongs to a different computer']);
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
if ($agent) {
    q('UPDATE agents SET last_used = ? WHERE id = ?', [now_str(), $agent['id']]);
}
reply(200, $res);
