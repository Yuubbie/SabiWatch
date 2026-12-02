<?php
// Fake Telegram Bot API for the automated tests: logs every call, answers like Telegram.
$log = getenv('MOCK_TG_LOG');
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (!preg_match('#^/bot(\d+:[A-Za-z0-9_-]+)/(\w+)$#', $path, $m)) { http_response_code(404); echo '{"ok":false}'; exit; }
file_put_contents($log, json_encode(['method' => $m[2], 'params' => $_POST]) . "\n", FILE_APPEND);
header('Content-Type: application/json');
if ($m[2] === 'getUpdates') {
    echo json_encode(['ok' => true, 'result' => [['update_id' => 1, 'message' => ['chat' => ['id' => 123456789, 'first_name' => 'Ubong', 'username' => 'testuser']]]]]);
} else {
    echo json_encode(['ok' => true, 'result' => ['message_id' => 1]]);
}
