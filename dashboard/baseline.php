<?php
/*
 * Accept the file's current fingerprint as the new approved baseline.
 * Only after an administrator has checked the change was legitimate.
 */
require_once __DIR__ . '/lib/store.php';
session_start();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST'
    || !isset($_POST['csrf'], $_SESSION['csrf'])
    || !hash_equals($_SESSION['csrf'], (string) $_POST['csrf'])) {
    http_response_code(403);
    exit('Request refused.');
}

$mid  = (int) ($_POST['machine'] ?? 0);
$path = (string) ($_POST['path'] ?? '');
$rid  = latest_report_id($mid);
if (!$rid || $path === '') {
    http_response_code(400);
    exit('Unknown machine or file.');
}

// Take the hash from the latest stored report, never from the browser
$r = json_decode(q('SELECT raw_json FROM reports WHERE id = ?', [$rid])->fetch()['raw_json'], true) ?: [];
$hash = null;
foreach (($r['integrity'] ?? []) as $it) {
    if (($it['path'] ?? '') === $path) {
        $hash = strtolower((string) ($it['sha256'] ?? ''));
    }
}
if (!$hash || !preg_match('/^[0-9a-f]{64}$/', $hash)) {
    http_response_code(400);
    exit('No fingerprint for that file in the latest report.');
}

q('UPDATE baselines SET sha256 = ?, set_at = ? WHERE machine_id = ? AND path = ?', [$hash, now_str(), $mid, $path]);

// Re-score the latest report so the dashboard reflects the accepted change at once
$pdo = db();
$pdo->beginTransaction();
$baseline = [];
foreach (q('SELECT path, sha256 FROM baselines WHERE machine_id = ?', [$mid])->fetchAll() as $b) {
    $baseline[$b['path']] = $b['sha256'];
}
$findings = evaluate_report($r, $baseline);
$score = score_for($findings);
$status = status_for($score);
q('DELETE FROM findings WHERE report_id = ?', [$rid]);
foreach ($findings as $x) {
    q('INSERT INTO findings (report_id, machine_id, code, severity, points, title, detail, fix) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [$rid, $mid, $x['code'], $x['severity'], $x['points'], $x['title'], $x['detail'], $x['fix']]);
}
q('UPDATE reports SET score = ?, status = ? WHERE id = ?', [$score, $status, $rid]);
q('UPDATE machines SET last_score = ?, last_status = ? WHERE id = ?', [$score, $status, $mid]);
$pdo->commit();

header('Location: machine.php?id=' . $mid);
