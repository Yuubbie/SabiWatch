<?php
require_once __DIR__ . '/lib/view.php';
require_once __DIR__ . '/lib/store.php';

session_start();
if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}

$id = (int) ($_GET['id'] ?? 0);
$m = q('SELECT * FROM machines WHERE id = ?', [$id])->fetch();
if (!$m) {
    http_response_code(404);
    page_start('Not found');
    echo '<section class="empty"><h1>Machine not found</h1><p><a href="index.php">Back to overview</a></p></section>';
    page_end();
    exit;
}

$rid = latest_report_id($id);
$report = $rid ? q('SELECT * FROM reports WHERE id = ?', [$rid])->fetch() : null;
$r = $report ? (json_decode($report['raw_json'], true) ?: []) : [];
$findings = $rid ? q('SELECT * FROM findings WHERE report_id = ? ORDER BY points DESC, id', [$rid])->fetchAll() : [];
$history = array_reverse(q('SELECT received_at, score, status FROM reports WHERE machine_id = ? ORDER BY id DESC LIMIT 20', [$id])->fetchAll());
$baseline = [];
foreach (q('SELECT path, sha256, set_at FROM baselines WHERE machine_id = ?', [$id])->fetchAll() as $b) {
    $baseline[$b['path']] = $b;
}

function yesno($v, string $good = 'On', string $bad = 'Off'): string {
    if ($v === null) return '<span class="muted">Unknown</span>';
    return $v ? '<span class="ok">' . h($good) . '</span>' : '<span class="bad">' . h($bad) . '</span>';
}

page_start($m['hostname']);
?>
<p class="crumb"><a href="index.php">Overview</a> / <?= h($m['hostname']) ?></p>

<section class="machine-head">
  <div>
    <h1 class="host big"><?= h($m['hostname']) ?><?= $m['is_demo'] ? ' <span class="tag">demo data</span>' : '' ?></h1>
    <p class="muted"><?= h($m['os']) ?> · build <?= h($m['build']) ?> · <?= h($m['model']) ?></p>
    <p class="muted">Last report <?= h(ago($m['last_seen'])) ?> (<?= h($m['last_seen']) ?>)<?= is_stale($m['last_seen']) ? ' · <span class="warn">collector not reporting</span>' : '' ?></p>
  </div>
  <div class="scorebox s-<?= h($m['last_status']) ?>">
    <div class="big-score"><?= h($m['last_score']) ?></div>
    <div><?= h(status_label($m['last_status'])) ?></div>
  </div>
  <div class="trend">
    <div class="lbl">Score, last <?= count($history) ?> reports</div>
    <?= sparkline(array_map(fn($x) => (int) $x['score'], $history)) ?>
  </div>
</section>

<section>
  <h2>Findings (<?= count($findings) ?>)</h2>
  <?php if (!$findings): ?>
    <p class="muted">This machine passed every check in its latest report.</p>
  <?php else: ?>
  <ol class="findings">
    <?php foreach ($findings as $f): ?>
    <li>
      <div class="fhead"><?= sev_badge($f['severity']) ?> <strong><?= h($f['title']) ?></strong> <span class="muted small">−<?= (int) $f['points'] ?> points</span></div>
      <p><?= h($f['detail']) ?></p>
      <p class="fix"><span>Fix:</span> <?= h($f['fix']) ?></p>
    </li>
    <?php endforeach; ?>
  </ol>
  <?php endif; ?>
</section>

<div class="cols">
<section>
  <h2>Security posture</h2>
  <table class="kv">
    <?php foreach (($r['firewall'] ?? []) as $p): ?>
      <tr><th>Firewall (<?= h($p['profile'] ?? '?') ?>)</th><td><?= yesno($p['enabled'] ?? null) ?></td></tr>
    <?php endforeach; ?>
    <?php $d = $r['defender'] ?? []; ?>
    <tr><th>Defender real-time protection</th><td><?= ($d['available'] ?? false) ? yesno($d['realtime'] ?? null) : '<span class="muted">Not available</span>' ?></td></tr>
    <tr><th>Antivirus definitions age</th><td><?= isset($d['signature_age_days']) ? h($d['signature_age_days']) . ' days' : '<span class="muted">Unknown</span>' ?></td></tr>
    <tr><th>Last Windows update</th><td><?= h($r['updates']['last_installed'] ?? 'Unknown') ?><?= isset($r['updates']['days_since']) ? ' (' . h($r['updates']['days_since']) . ' days ago)' : '' ?></td></tr>
    <tr><th>Remote Desktop</th><td><?= yesno(isset($r['rdp_enabled']) ? !$r['rdp_enabled'] : null, 'Disabled', 'Enabled') ?></td></tr>
    <tr><th>BitLocker on system drive</th><td><?= ($r['bitlocker']['available'] ?? false) ? yesno($r['bitlocker']['os_volume_protected'] ?? null) : '<span class="muted">Not available</span>' ?></td></tr>
    <tr><th>Guest account</th><td><?= yesno(isset($r['accounts']['guest_enabled']) ? !$r['accounts']['guest_enabled'] : null, 'Disabled', 'Enabled') ?></td></tr>
    <tr><th>Failed sign-ins (24 h)</th><td><?= ($r['logons']['available'] ?? false) ? h($r['logons']['failed_24h'] ?? 0) : '<span class="muted">Not available</span>' ?></td></tr>
  </table>
</section>

<section>
  <h2>Resources</h2>
  <table class="kv">
    <tr><th>Free memory</th><td><?= isset($r['resources']['memory_free_pct']) ? h($r['resources']['memory_free_pct']) . '%' : '—' ?></td></tr>
    <?php foreach (($r['resources']['disk'] ?? []) as $dk): ?>
      <tr><th>Drive <?= h($dk['drive'] ?? '?') ?></th><td><?= h($dk['free_gb'] ?? '?') ?> GB free (<?= h($dk['free_pct'] ?? '?') ?>%)</td></tr>
    <?php endforeach; ?>
    <tr><th>Uptime</th><td><?= isset($r['host']['uptime_hours']) ? h(round($r['host']['uptime_hours'] / 24, 1)) . ' days' : '—' ?></td></tr>
  </table>
  <h2>Administrators</h2>
  <ul class="plain">
    <?php foreach (($r['accounts']['admins'] ?? []) as $a): ?><li class="mono"><?= h($a) ?></li><?php endforeach; ?>
  </ul>
</section>
</div>

<section>
  <h2>Listening network ports</h2>
  <?php $ls = $r['listening'] ?? []; if (!$ls): ?>
    <p class="muted">None reported.</p>
  <?php else: ?>
  <table class="grid compact">
    <thead><tr><th>Port</th><th>Address</th><th>Process</th><th>Reachable from</th></tr></thead>
    <tbody>
    <?php foreach ($ls as $l): $all = is_all_interfaces((string) ($l['address'] ?? '')); ?>
      <tr class="<?= isset(RISKY_PORTS[(int) ($l['port'] ?? 0)]) && $all ? 'flag' : '' ?>">
        <td class="mono"><?= h($l['port'] ?? '') ?></td>
        <td class="mono"><?= h($l['address'] ?? '') ?></td>
        <td class="mono"><?= h($l['process'] ?? '') ?></td>
        <td><?= $all ? 'Whole network' : (in_array($l['address'] ?? '', ['127.0.0.1', '::1'], true) ? 'This computer only' : 'One interface') ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</section>

<section>
  <h2>File integrity</h2>
  <table class="grid compact">
    <thead><tr><th>File</th><th>Status</th><th>Baseline set</th><th></th></tr></thead>
    <tbody>
    <?php foreach (($r['integrity'] ?? []) as $it):
        $p = (string) ($it['path'] ?? ''); $b = $baseline[$p] ?? null;
        $match = $b && $b['sha256'] === strtolower((string) ($it['sha256'] ?? '')); ?>
      <tr class="<?= $match ? '' : 'flag' ?>">
        <td class="mono"><?= h($p) ?></td>
        <td><?= $match ? '<span class="ok">Unchanged</span>' : '<span class="bad">Changed</span>' ?></td>
        <td><?= $b ? h($b['set_at']) : '—' ?></td>
        <td><?php if (!$match && $b): ?>
          <form method="post" action="baseline.php" onsubmit="return confirm('Accept the current file as the new approved version?');">
            <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
            <input type="hidden" name="machine" value="<?= (int) $id ?>">
            <input type="hidden" name="path" value="<?= h($p) ?>">
            <button type="submit">Accept new baseline</button>
          </form>
        <?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</section>

<section>
  <h2>Report history</h2>
  <table class="grid compact">
    <thead><tr><th>Received</th><th>Score</th><th>Status</th></tr></thead>
    <tbody>
    <?php foreach (array_reverse($history) as $hst): ?>
      <tr><td><?= h($hst['received_at']) ?></td><td><span class="score small s-<?= h($hst['status']) ?>"><?= h($hst['score']) ?></span></td><td><?= h(status_label($hst['status'])) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</section>
<?php page_end();
