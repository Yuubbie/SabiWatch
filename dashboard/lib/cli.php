<?php
/*
 * Sentinel admin tool (command line only - this folder is blocked from the web by lib/.htaccess)
 *
 *   php lib\cli.php add-admin <username>      password is read from standard input
 *   php lib\cli.php add-pc <COMPUTERNAME>     prints that computer's new token ONCE
 *   php lib\cli.php revoke-pc <COMPUTERNAME>  the token stops working immediately
 *   php lib\cli.php list
 *   php lib\cli.php import-demo <file.json>   loads a demo report (must contain "demo": true)
 *
 *   Telegram alerts (v1.2):
 *   php lib\cli.php telegram-chat-id          shows the chats that messaged your bot (to find your chat ID)
 *   php lib\cli.php test-alert                sends a test message
 *   php lib\cli.php check-stale               alerts about computers that stopped reporting (run hourly)
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once __DIR__ . '/store.php';
require_once __DIR__ . '/alert.php';

function out(string $s): void { fwrite(STDOUT, $s . PHP_EOL); }
function fail(string $s): void { fwrite(STDERR, 'ERROR: ' . $s . PHP_EOL); exit(1); }
function valid_host(string $h): bool { return (bool) preg_match('/^[A-Za-z0-9._-]{1,64}$/', $h); }

$cmd = $argv[1] ?? '';
$arg = $argv[2] ?? '';

switch ($cmd) {
    case 'add-admin':
        if (!preg_match('/^[A-Za-z0-9._-]{3,64}$/', $arg)) fail('username: 3-64 letters, numbers, dot, dash or underscore');
        $pw = rtrim((string) fgets(STDIN), "\r\n");
        if (strlen($pw) < 12) fail('password must be at least 12 characters');
        if (q('SELECT id FROM users WHERE username = ?', [$arg])->fetch()) fail("user '$arg' already exists");
        q('INSERT INTO users (username, password_hash, failed_logins, created_at) VALUES (?, ?, 0, ?)',
          [$arg, password_hash($pw, PASSWORD_DEFAULT), now_str()]);
        out("Admin '$arg' created.");
        break;

    case 'add-pc':
        if (!valid_host($arg)) fail('computer name: letters, numbers, dot, dash or underscore only');
        $host = strtoupper($arg);
        $token = bin2hex(random_bytes(24));   // 48 characters, 192 bits of randomness
        $hash = hash('sha256', $token);
        if (q('SELECT id FROM agents WHERE hostname = ?', [$host])->fetch()) {
            q('UPDATE agents SET token_hash = ?, created_at = ?, last_used = NULL, revoked = 0 WHERE hostname = ?', [$hash, now_str(), $host]);
            out("New token for $host (the old token no longer works):");
        } else {
            q('INSERT INTO agents (hostname, token_hash, created_at, revoked) VALUES (?, ?, ?, 0)', [$host, $hash, now_str()]);
            out("Token for $host:");
        }
        out($token);
        out('Shown once only. It is stored as a hash and cannot be displayed again.');
        break;

    case 'revoke-pc':
        if (!valid_host($arg)) fail('computer name: letters, numbers, dot, dash or underscore only');
        $n = q('UPDATE agents SET revoked = 1 WHERE hostname = ?', [strtoupper($arg)])->rowCount();
        $n ? out(strtoupper($arg) . ' revoked.') : fail('no such computer');
        break;

    case 'list':
        out(str_pad('COMPUTER', 24) . str_pad('STATUS', 10) . str_pad('CREATED', 21) . 'LAST REPORT');
        foreach (q('SELECT * FROM agents ORDER BY hostname')->fetchAll() as $a) {
            out(str_pad($a['hostname'], 24) . str_pad($a['revoked'] ? 'revoked' : 'active', 10) . str_pad($a['created_at'], 21) . ($a['last_used'] ?? 'never'));
        }
        foreach (q('SELECT username, last_login, locked_until FROM users ORDER BY username')->fetchAll() as $u) {
            out('admin: ' . $u['username'] . '  last sign-in: ' . ($u['last_login'] ?? 'never') . ($u['locked_until'] ? '  locked until ' . $u['locked_until'] : ''));
        }
        break;

    case 'import-demo':
        if (!is_file($arg)) fail('file not found');
        $raw = (string) file_get_contents($arg);
        if (substr($raw, 0, 3) === "\xEF\xBB\xBF") $raw = substr($raw, 3);
        $r = json_decode($raw, true);
        if (!is_array($r) || empty($r['demo'])) fail('not a demo report (needs "demo": true)');
        $res = store_report($r, $raw);
        $res['ok'] ? out("Imported {$r['host']['name']}: score {$res['score']} ({$res['status']})") : fail($res['error']);
        break;

    case 'telegram-chat-id':
        if (tg('TELEGRAM_BOT_TOKEN') === '') fail('set TELEGRAM_BOT_TOKEN in config.php first');
        $res = telegram_call('getUpdates', ['limit' => 100], 15);
        if ($res === null) fail('Telegram did not answer. Check the bot token, the internet connection and the PHP error log.');
        $seen = [];
        foreach ($res['result'] ?? [] as $u) {
            $c = $u['message']['chat'] ?? null;
            if (!$c || isset($seen[$c['id']])) continue;
            $seen[$c['id']] = true;
            $who = trim(($c['first_name'] ?? '') . ' ' . ($c['last_name'] ?? '')) ?: ($c['title'] ?? '?');
            $user = isset($c['username']) ? ' (@' . $c['username'] . ')' : '';
            out('Chat ID: ' . $c['id'] . '   from: ' . $who . $user);
        }
        if (!$seen) out('No messages yet. Open your bot in Telegram, press Start (or send "hi"), then run this again.');
        break;

    case 'test-alert':
        if (!alerts_enabled()) fail('alerts are off: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in config.php are empty or not valid');
        send_alert('SabiWatch test alert from ' . gethostname() . ' at ' . now_str() . '. If you can read this, alerts work.')
            ? out('Test alert sent. Check Telegram.')
            : fail('Telegram refused or could not be reached. Details are in the PHP error log (the token is never written there).');
        break;

    case 'check-stale':
        $n = check_stale();
        out("Stale check done. Alerts sent: $n");
        break;

    default:
        out('Usage: php lib\cli.php add-admin <username> | add-pc <COMPUTERNAME> | revoke-pc <COMPUTERNAME> | list | import-demo <file.json> | telegram-chat-id | test-alert | check-stale');
        exit(1);
}
