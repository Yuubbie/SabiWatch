<?php
/*
 * Sentinel - Telegram alerts (v1.2)
 *
 * Privacy: a message only ever carries the computer name, the severity and the finding's title.
 * Details (usernames, IP addresses, file paths) stay on the dashboard, because Telegram's
 * servers can read bot messages.
 *
 * Reliability: alerts never break the dashboard. If Telegram is slow or down, the report is
 * still saved and the failure goes to the PHP error log (without the bot token).
 */
require_once __DIR__ . '/db.php';

/** A Telegram setting from config.php. Only the automated tests (SENTINEL_TEST_DSN set) may override it. */
function tg(string $name): string {
    if (getenv('SENTINEL_TEST_DSN') && getenv('SENTINEL_TEST_' . $name) !== false) {
        return (string) getenv('SENTINEL_TEST_' . $name);
    }
    if ($name === 'TELEGRAM_API_BASE') {
        return 'https://api.telegram.org';
    }
    return defined($name) ? (string) constant($name) : '';
}

function alerts_enabled(): bool {
    $t = tg('TELEGRAM_BOT_TOKEN');
    $c = tg('TELEGRAM_CHAT_ID');
    return preg_match('/^\d{5,15}:[A-Za-z0-9_-]{30,}$/', $t) === 1 && preg_match('/^-?\d{1,20}$/', $c) === 1;
}

/** Call a Telegram Bot API method. Returns the decoded reply, or null on any failure. TLS is always verified. */
function telegram_call(string $method, array $params = [], int $timeout = 5): ?array {
    $token = tg('TELEGRAM_BOT_TOKEN');
    if ($token === '') {
        return null;
    }
    $url  = rtrim(tg('TELEGRAM_API_BASE'), '/') . '/bot' . $token . '/' . $method;
    $body = http_build_query($params);
    $ca   = tg('TELEGRAM_CA_FILE');
    if ($ca !== '' && !is_file($ca)) {
        error_log('Sentinel: TELEGRAM_CA_FILE not found: ' . $ca);
        return null;   // never fall back to "don't check the certificate"
    }

    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $opts = [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => $timeout,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
        ];
        if ($ca !== '') {
            $opts[CURLOPT_CAINFO] = $ca;
        }
        curl_setopt_array($ch, $opts);
        $resp = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err  = curl_errno($ch) ? curl_error($ch) : '';
        curl_close($ch);
    } else {
        $ssl = ['verify_peer' => true, 'verify_peer_name' => true];
        if ($ca !== '') {
            $ssl['cafile'] = $ca;
        }
        $ctx = stream_context_create([
            'http' => ['method' => 'POST', 'header' => "Content-Type: application/x-www-form-urlencoded\r\n",
                       'content' => $body, 'timeout' => $timeout, 'ignore_errors' => true],
            'ssl'  => $ssl,
        ]);
        $resp = @file_get_contents($url, false, $ctx);
        $code = 0;
        foreach ($http_response_header ?? [] as $hdr) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $hdr, $m)) $code = (int) $m[1];
        }
        $err = $resp === false ? 'connection failed' : '';
    }

    // Never log the URL: it contains the bot token
    if ($err !== '' || !is_string($resp)) {
        error_log("Sentinel: Telegram $method failed: " . str_replace($token, '[token]', $err));
        return null;
    }
    $json = json_decode($resp, true);
    if ($code !== 200 || !is_array($json) || empty($json['ok'])) {
        $desc = is_array($json) ? (string) ($json['description'] ?? '') : '';
        error_log("Sentinel: Telegram $method refused (HTTP $code) " . substr($desc, 0, 120));
        return null;
    }
    return $json;
}

/** Send one plain-text message (no Markdown, so nothing in a report can change the formatting). */
function send_alert(string $text): bool {
    if (!alerts_enabled()) {
        return false;
    }
    $text = function_exists('mb_substr') ? mb_substr($text, 0, 1000) : substr($text, 0, 1000);
    return telegram_call('sendMessage', [
        'chat_id' => tg('TELEGRAM_CHAT_ID'),
        'text' => $text,
        'disable_web_page_preview' => 'true',
    ]) !== null;
}

/**
 * Send at most one alert per $key within $minutes (stops floods, e.g. a script hammering
 * the ingest page with bad tokens). Needs the alerts_sent table from upgrade_v1_2.sql.
 */
function alert_once(string $key, int $minutes, string $text): bool {
    if (!alerts_enabled()) {
        return false;
    }
    try {
        $row = q('SELECT sent_at FROM alerts_sent WHERE akey = ?', [$key])->fetch();
        if ($row && strtotime($row['sent_at']) > time() - $minutes * 60) {
            return false;
        }
        q('DELETE FROM alerts_sent WHERE akey = ?', [$key]);
        q('INSERT INTO alerts_sent (akey, sent_at) VALUES (?, ?)', [$key, now_str()]);
    } catch (PDOException $e) {
        error_log('Sentinel: alerts_sent table missing - run upgrade_v1_2.sql');
        return false;
    }
    if (!send_alert($text)) {
        alert_clear($key);   // not delivered: try again next time
        return false;
    }
    return true;
}

function alert_clear(string $key): bool {
    try {
        return q('DELETE FROM alerts_sent WHERE akey = ?', [$key])->rowCount() > 0;
    } catch (PDOException $e) {
        return false;
    }
}

function sev_word(string $s): string {
    return ['critical' => 'CRITICAL', 'high' => 'HIGH', 'medium' => 'Medium', 'low' => 'Low'][$s] ?? $s;
}

/**
 * Called after a report is saved. Alerts on High/Critical findings that were NOT in this
 * computer's previous report (so the same problem is not sent again every 4 hours),
 * and says "back online" if the computer had been flagged as not reporting.
 */
function alerts_after_report(string $host, bool $isDemo, array $previousCodes, array $findings, int $score, string $status): void {
    if (!alerts_enabled() || $isDemo) {
        return;
    }
    if (alert_clear('stale:' . $host)) {
        send_alert("SabiWatch: $host is reporting again. Score $score.");
    }
    $new = [];
    foreach ($findings as $f) {
        if (in_array($f['severity'], ['critical', 'high'], true) && !in_array($f['code'], $previousCodes, true)) {
            $new[] = '- ' . sev_word($f['severity']) . ': ' . $f['title'];
        }
    }
    if ($new) {
        $label = ['green' => 'Healthy', 'amber' => 'Needs attention', 'red' => 'At risk'][$status] ?? $status;
        send_alert("SabiWatch alert: $host\n" . implode("\n", $new) . "\nScore $score ($label). Details on the dashboard.");
    }
}

/** Computers that have not reported for STALE_HOURS. One alert per silence, cleared when they report again. */
function check_stale(): int {
    $sent = 0;
    $cut = date('Y-m-d H:i:s', time() - STALE_HOURS * 3600);
    foreach (q('SELECT hostname, last_seen FROM machines WHERE is_demo = 0 AND last_seen < ?', [$cut])->fetchAll() as $m) {
        // 10 years = "until it reports again" (cleared in alerts_after_report)
        if (alert_once('stale:' . $m['hostname'], 5256000,
            "SabiWatch: {$m['hostname']} has not reported since {$m['last_seen']}. The collector may be stopped, or the computer is off or offline.")) {
            $sent++;
        }
    }
    return $sent;
}
