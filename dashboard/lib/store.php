<?php
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/rules.php';
require_once __DIR__ . '/alert.php';

/**
 * Validate a decoded report, save it, run the rules and record findings.
 * Returns ['ok'=>true, 'machine_id', 'score', 'status', 'findings'] or ['ok'=>false, 'error'].
 */
function store_report(array $r, string $rawJson): array {
    $host = $r['host']['name'] ?? '';
    if (!is_string($host) || !preg_match('/^[A-Za-z0-9._-]{1,64}$/', $host)) {
        return ['ok' => false, 'error' => 'invalid or missing host.name'];
    }
    $now  = now_str();
    $pdo  = db();
    $pdo->beginTransaction();
    try {
        $m = q('SELECT id FROM machines WHERE hostname = ?', [$host])->fetch();
        $os    = substr((string) ($r['host']['os'] ?? ''), 0, 128);
        $build = substr((string) ($r['host']['build'] ?? ''), 0, 32);
        $model = substr((string) ($r['host']['model'] ?? ''), 0, 128);
        $demo  = !empty($r['demo']) ? 1 : 0;
        if ($m) {
            $mid = (int) $m['id'];
            q('UPDATE machines SET os = ?, build = ?, model = ?, is_demo = ?, last_seen = ? WHERE id = ?',
              [$os, $build, $model, $demo, $now, $mid]);
        } else {
            q('INSERT INTO machines (hostname, os, build, model, is_demo, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)',
              [$host, $os, $build, $model, $demo, $now, $now]);
            $mid = (int) $pdo->lastInsertId();
        }

        // Integrity baseline: the first fingerprint seen for a file becomes its approved value.
        $baseline = [];
        foreach (q('SELECT path, sha256 FROM baselines WHERE machine_id = ?', [$mid])->fetchAll() as $b) {
            $baseline[$b['path']] = $b['sha256'];
        }
        foreach (($r['integrity'] ?? []) as $it) {
            $p = substr((string) ($it['path'] ?? ''), 0, 260);
            $hsh = strtolower((string) ($it['sha256'] ?? ''));
            if ($p !== '' && preg_match('/^[0-9a-f]{64}$/', $hsh) && !isset($baseline[$p])) {
                q('INSERT INTO baselines (machine_id, path, sha256, set_at) VALUES (?, ?, ?, ?)', [$mid, $p, $hsh, $now]);
                $baseline[$p] = $hsh;
            }
        }

        // Finding codes in this computer's previous report (to alert only on NEW problems)
        $prevCodes = [];
        $prev = q('SELECT id FROM reports WHERE machine_id = ? ORDER BY id DESC LIMIT 1', [$mid])->fetch();
        if ($prev) {
            $prevCodes = array_column(q('SELECT code FROM findings WHERE report_id = ?', [(int) $prev['id']])->fetchAll(), 'code');
        }

        $findings = evaluate_report($r, $baseline);
        $score    = score_for($findings);
        $status   = status_for($score);

        q('INSERT INTO reports (machine_id, received_at, collected_at, score, status, raw_json) VALUES (?, ?, ?, ?, ?, ?)',
          [$mid, $now, substr((string) ($r['collected_at'] ?? ''), 0, 40), $score, $status, $rawJson]);
        $rid = (int) $pdo->lastInsertId();
        foreach ($findings as $x) {
            q('INSERT INTO findings (report_id, machine_id, code, severity, points, title, detail, fix) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
              [$rid, $mid, $x['code'], $x['severity'], $x['points'], $x['title'], $x['detail'], $x['fix']]);
        }
        q('UPDATE machines SET last_score = ?, last_status = ? WHERE id = ?', [$score, $status, $mid]);
        $pdo->commit();
        try {
            alerts_after_report($host, (bool) $demo, $prevCodes, $findings, $score, $status);
        } catch (Throwable $e) {
            error_log('Sentinel: alert failed: ' . $e->getMessage());   // an alert problem never loses a report
        }
        return ['ok' => true, 'machine_id' => $mid, 'score' => $score, 'status' => $status, 'findings' => count($findings)];
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
}

/** Latest report id for a machine, or null */
function latest_report_id(int $mid): ?int {
    $row = q('SELECT id FROM reports WHERE machine_id = ? ORDER BY id DESC LIMIT 1', [$mid])->fetch();
    return $row ? (int) $row['id'] : null;
}
