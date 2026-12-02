<?php
require_once __DIR__ . '/lib/view.php';
require_once __DIR__ . '/lib/rules.php';

require_login();

$machines = q('SELECT * FROM machines ORDER BY last_score ASC, hostname ASC')->fetchAll();

// Findings from each machine's latest report only
$latest = q('SELECT f.*, m.hostname, m.id AS mid
             FROM findings f
             JOIN machines m ON m.id = f.machine_id
             WHERE f.report_id = (SELECT MAX(r.id) FROM reports r WHERE r.machine_id = f.machine_id)')->fetchAll();
usort($latest, fn($a, $b) => (SEVERITY_ORDER[$a['severity']] <=> SEVERITY_ORDER[$b['severity']]) ?: strcmp($a['hostname'], $b['hostname']));

$counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
$byMachine = [];
foreach ($latest as $f) {
    $counts[$f['severity']]++;
    $byMachine[$f['mid']][$f['severity']] = ($byMachine[$f['mid']][$f['severity']] ?? 0) + 1;
}
$status = ['green' => 0, 'amber' => 0, 'red' => 0];
$stale = 0;
foreach ($machines as $m) {
    if (isset($status[$m['last_status']])) $status[$m['last_status']]++;
    if (is_stale($m['last_seen'])) $stale++;
}

page_start('Overview');
?>
<section class="summary" aria-label="Summary">
  <div class="tile">
    <div class="num"><?= count($machines) ?></div>
    <div class="lbl">Machines monitored<?= $stale ? ' · <span class="warn">' . $stale . ' not reporting</span>' : '' ?></div>
  </div>
  <div class="tile">
    <div class="split">
      <span class="dotlbl s-red"><?= $status['red'] ?> at risk</span>
      <span class="dotlbl s-amber"><?= $status['amber'] ?> need attention</span>
      <span class="dotlbl s-green"><?= $status['green'] ?> healthy</span>
    </div>
    <div class="lbl">Machine status</div>
  </div>
  <div class="tile">
    <div class="split">
      <?php foreach ($counts as $sev => $n): ?>
        <span class="count"><?= sev_badge($sev) ?> <b><?= $n ?></b></span>
      <?php endforeach; ?>
    </div>
    <div class="lbl">Open findings by severity</div>
  </div>
</section>

<?php if (!$machines): ?>
<section class="empty">
  <h1>No machines yet</h1>
  <p>Run the collector on a computer (see README, step 7). Its first report will appear here within a minute.</p>
</section>
<?php else: ?>

<section>
  <h2>Machines</h2>
  <table class="grid">
    <thead><tr><th>Machine</th><th>Score</th><th>Status</th><th>Findings</th><th>Operating system</th><th>Last report</th></tr></thead>
    <tbody>
    <?php foreach ($machines as $m): $bm = $byMachine[$m['id']] ?? []; ?>
      <tr>
        <td><a class="host" href="machine.php?id=<?= (int) $m['id'] ?>"><?= h($m['hostname']) ?></a><?= $m['is_demo'] ? ' <span class="tag">demo data</span>' : '' ?></td>
        <td><span class="score s-<?= h($m['last_status']) ?>"><?= h($m['last_score']) ?></span></td>
        <td><?= h(status_label($m['last_status'])) ?></td>
        <td class="nowrap"><?php
            $parts = [];
            foreach (['critical', 'high', 'medium', 'low'] as $s) if (!empty($bm[$s])) $parts[] = sev_badge($s) . ' ' . $bm[$s];
            echo $parts ? implode(' ', $parts) : '<span class="muted">None</span>';
        ?></td>
        <td><?= h($m['os']) ?> <span class="muted"><?= h($m['build']) ?></span></td>
        <td class="nowrap"><?= h(ago($m['last_seen'])) ?><?= is_stale($m['last_seen']) ? ' <span class="warn">not reporting</span>' : '' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</section>

<section>
  <h2>What needs fixing first</h2>
  <?php if (!$latest): ?>
    <p class="muted">No open findings. Every machine passed every check in its latest report.</p>
  <?php else: ?>
  <ol class="findings">
    <?php foreach ($latest as $f): ?>
    <li>
      <div class="fhead"><?= sev_badge($f['severity']) ?> <strong><?= h($f['title']) ?></strong>
        <a class="host small" href="machine.php?id=<?= (int) $f['mid'] ?>"><?= h($f['hostname']) ?></a></div>
      <p><?= h($f['detail']) ?></p>
      <p class="fix"><span>Fix:</span> <?= h($f['fix']) ?></p>
    </li>
    <?php endforeach; ?>
  </ol>
  <?php endif; ?>
</section>
<?php endif; ?>
<?php page_end();
