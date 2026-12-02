<?php
require_once __DIR__ . '/auth.php';

function page_start(string $title, bool $refresh = true): void {
    $GLOBALS['sentinel_refresh'] = $refresh;
    $user = $refresh ? current_user() : null;
    $cssVer = (int) @filemtime(__DIR__ . '/../assets/style.css');   // new file = new URL, so browsers never use an old cached style
    ?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<?php if ($refresh): ?><meta http-equiv="refresh" content="120">
<?php endif; ?><title><?= h($title) ?> · SabiWatch</title>
<link rel="stylesheet" href="assets/style.css?v=<?= $cssVer ?>">
</head>
<body>
<header class="top">
  <a class="brand" href="index.php"><span class="mark" aria-hidden="true"></span>SabiWatch</a>
  <span class="org">Mini SOC · <?= h(ORG_NAME) ?></span>
  <span class="clock">Updated <?= h(date('j M Y, H:i')) ?></span>
<?php if ($user): ?>
  <form class="signout" method="post" action="logout.php"><input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>"><span><?= h($user['username']) ?></span> <button type="submit">Sign out</button></form>
<?php endif; ?>
</header>
<main>
<?php
}

function page_end(): void {
    $note = empty($GLOBALS['sentinel_refresh']) ? '' : ' · page refreshes every 2 minutes';
    ?>
</main>
<footer class="foot">SabiWatch v1.2 · read-only monitoring<?= $note ?></footer>
</body>
</html>
<?php
}

function sev_badge(string $sev): string {
    return '<span class="sev sev-' . h($sev) . '">' . h(ucfirst($sev)) . '</span>';
}

function status_label(?string $s): string {
    return ['green' => 'Healthy', 'amber' => 'Needs attention', 'red' => 'At risk'][$s ?? ''] ?? 'No data';
}

function is_stale(string $lastSeen): bool {
    return (time() - strtotime($lastSeen)) > STALE_HOURS * 3600;
}

function ago(string $dt): string {
    $s = time() - strtotime($dt);
    if ($s < 60) return 'just now';
    if ($s < 3600) return floor($s / 60) . ' min ago';
    if ($s < 86400) return floor($s / 3600) . ' h ago';
    return floor($s / 86400) . ' d ago';
}

/** Small inline SVG line of recent scores (oldest to newest) */
function sparkline(array $scores, int $w = 220, int $h = 48): string {
    if (count($scores) < 2) {
        return '<span class="muted">Not enough reports for a trend yet</span>';
    }
    $n = count($scores);
    $pts = [];
    foreach ($scores as $i => $v) {
        $x = round($i * ($w - 8) / ($n - 1) + 4, 1);
        $y = round(($h - 6) - ($v / 100) * ($h - 12), 1);
        $pts[] = "$x,$y";
    }
    $last = explode(',', end($pts));
    $y80 = round(($h - 6) - 0.8 * ($h - 12), 1);
    $y50 = round(($h - 6) - 0.5 * ($h - 12), 1);
    return '<svg class="spark" viewBox="0 0 ' . $w . ' ' . $h . '" width="' . $w . '" height="' . $h . '" role="img" aria-label="Score trend over the last ' . $n . ' reports">'
        . '<line x1="0" x2="' . $w . '" y1="' . $y80 . '" y2="' . $y80 . '" class="guide"/>'
        . '<line x1="0" x2="' . $w . '" y1="' . $y50 . '" y2="' . $y50 . '" class="guide"/>'
        . '<polyline points="' . implode(' ', $pts) . '" class="line"/>'
        . '<circle cx="' . $last[0] . '" cy="' . $last[1] . '" r="3" class="dot"/></svg>';
}
