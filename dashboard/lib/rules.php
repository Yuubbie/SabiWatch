<?php
require_once __DIR__ . '/../config.php';

/*
 * Sentinel rules engine.
 * Turns the raw facts in a collector report into findings. Each finding has a
 * severity and a points value; the machine's score is 100 minus the points
 * (never below 0). Every rule explains the risk and the fix in plain English.
 */

const SEVERITY_POINTS = ['critical' => 25, 'high' => 15, 'medium' => 8, 'low' => 3];
const SEVERITY_ORDER  = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3];

// Ports that should not normally be open to the whole network on a workstation
const RISKY_PORTS = [
    21   => 'FTP (sends passwords in clear text)',
    23   => 'Telnet (sends everything in clear text)',
    3306 => 'MySQL / MariaDB database',
    3389 => 'Remote Desktop (RDP)',
    5900 => 'VNC remote control',
    1433 => 'Microsoft SQL Server',
];

function finding(string $code, string $severity, string $title, string $detail, string $fix): array {
    return [
        'code' => $code, 'severity' => $severity, 'points' => SEVERITY_POINTS[$severity],
        'title' => $title, 'detail' => $detail, 'fix' => $fix,
    ];
}

function is_all_interfaces(string $addr): bool {
    return in_array($addr, ['0.0.0.0', '::', '[::]', '*'], true);
}

/**
 * @param array $r          decoded report
 * @param array $baseline   path => sha256 approved for this machine (may be empty)
 * @return array            list of findings, most severe first
 */
function evaluate_report(array $r, array $baseline): array {
    $f = [];

    // --- Firewall -----------------------------------------------------------
    foreach (($r['firewall'] ?? []) as $p) {
        if (isset($p['enabled']) && $p['enabled'] === false) {
            $name = (string) ($p['profile'] ?? 'Unknown');
            $f[] = finding('FW_OFF_' . strtoupper($name), 'high',
                "Firewall is OFF for the $name network profile",
                "Windows Firewall is disabled on the $name profile, so any program can accept connections from other devices on that network.",
                "Turn it back on: Set-NetFirewallProfile -Profile $name -Enabled True (or Windows Security > Firewall & network protection).");
        }
    }

    // --- Antivirus (Microsoft Defender) --------------------------------------
    $d = $r['defender'] ?? [];
    if (($d['available'] ?? false) === true) {
        if (($d['realtime'] ?? true) === false) {
            $f[] = finding('AV_REALTIME_OFF', 'critical',
                'Antivirus real-time protection is OFF',
                'Microsoft Defender is not scanning files as they are opened or downloaded, so malware can run unnoticed.',
                'Windows Security > Virus & threat protection > Manage settings > turn Real-time protection On.');
        }
        $age = $d['signature_age_days'] ?? null;
        if (is_numeric($age) && $age > AV_SIGNATURE_MAX_DAYS) {
            $f[] = finding('AV_SIGNATURES_OLD', 'medium',
                "Antivirus definitions are $age days old",
                'Old virus definitions cannot recognise recent malware.',
                'Run Update-MpSignature, or Windows Security > Virus & threat protection > Check for updates.');
        }
    } else {
        $f[] = finding('AV_UNKNOWN', 'low',
            'Microsoft Defender status could not be read',
            'Defender may be replaced by another antivirus, or the collector lacked permission. Antivirus status is unknown.',
            'Confirm which antivirus is installed and that it is active and up to date.');
    }

    // --- Patching ------------------------------------------------------------
    $days = $r['updates']['days_since'] ?? null;
    if (is_numeric($days) && $days > UPDATE_MAX_DAYS) {
        $f[] = finding('UPDATES_OLD', 'high',
            "No Windows update installed for $days days",
            'Unpatched systems are the most common way attackers get in (the Equifax breach was an unpatched server).',
            'Settings > Windows Update > Check for updates, then restart. Review why automatic updates stopped.');
    }

    // --- Accounts ------------------------------------------------------------
    $acc = $r['accounts'] ?? [];
    if (($acc['guest_enabled'] ?? false) === true) {
        $f[] = finding('GUEST_ENABLED', 'high',
            'The built-in Guest account is enabled',
            'Anyone can sign in without a password of their own.',
            'Disable-LocalUser -Name Guest');
    }
    $admins = $acc['admins'] ?? [];
    if (is_array($admins) && count($admins) > MAX_ADMINS) {
        $f[] = finding('TOO_MANY_ADMINS', 'medium',
            count($admins) . ' accounts have administrator rights',
            'Every administrator account is a full-control target. Least privilege means only the accounts that truly need admin rights have them. Members: ' . implode(', ', array_map('strval', $admins)) . '.',
            'Review the Administrators group (Get-LocalGroupMember Administrators) and move day-to-day users to the standard Users group.');
    }

    // --- Remote access & exposed ports ---------------------------------------
    if (($r['rdp_enabled'] ?? false) === true) {
        $f[] = finding('RDP_ENABLED', 'medium',
            'Remote Desktop is enabled',
            'Remote Desktop is a favourite target for password-guessing and ransomware gangs.',
            'If not needed: Settings > System > Remote Desktop > Off. If needed: allow it only through a VPN, with strong passwords and Network Level Authentication.');
    }
    $seen = [];
    foreach (($r['listening'] ?? []) as $l) {
        $port = (int) ($l['port'] ?? 0);
        $addr = (string) ($l['address'] ?? '');
        if (isset(RISKY_PORTS[$port]) && is_all_interfaces($addr) && !isset($seen[$port])) {
            $seen[$port] = true;
            $proc = (string) ($l['process'] ?? 'unknown');
            $f[] = finding('PORT_' . $port, $port === 3389 ? 'high' : 'medium',
                "Port $port open to the whole network (" . RISKY_PORTS[$port] . ')',
                "Process \"$proc\" is listening on $addr:$port, so other devices on the network can try to connect to it.",
                "If only this computer needs it, bind the service to 127.0.0.1, or block port $port for other devices in Windows Firewall.");
        }
    }

    // --- Disk encryption ------------------------------------------------------
    $bl = $r['bitlocker'] ?? [];
    if (($bl['available'] ?? false) === true && ($bl['os_volume_protected'] ?? true) === false) {
        $f[] = finding('BITLOCKER_OFF', 'medium',
            'The system drive is not encrypted (BitLocker off)',
            'If this laptop is lost or stolen, anyone can remove the disk and read every file on it.',
            'Turn on BitLocker for drive C: and store the recovery key safely (Control Panel > BitLocker Drive Encryption).');
    }

    // --- Failed logons (possible password guessing) --------------------------
    $lg = $r['logons'] ?? [];
    if (($lg['available'] ?? false) === true) {
        $n = (int) ($lg['failed_24h'] ?? 0);
        if ($n >= FAILED_LOGON_ALERT) {
            $top = [];
            foreach (($lg['top_failed'] ?? []) as $t) {
                $top[] = ($t['account'] ?? '?') . ' (' . (int) ($t['count'] ?? 0) . ')';
            }
            $f[] = finding('FAILED_LOGONS', 'high',
                "$n failed sign-in attempts in the last 24 hours",
                'Repeated failed sign-ins (event 4625) can mean someone is guessing passwords.' . ($top ? ' Most targeted: ' . implode(', ', $top) . '.' : ''),
                'Check the times and sources in Event Viewer (Security log, event 4625). Lock or reset targeted accounts, and set an account lockout policy.');
        } elseif ($n > 0) {
            $f[] = finding('FAILED_LOGONS_FEW', 'low',
                "$n failed sign-in attempt(s) in the last 24 hours",
                'A few failed sign-ins are usually mistyped passwords, but are worth watching.',
                'No action needed unless the number grows.');
        }
    }

    // --- Resources (from Lab 4) ----------------------------------------------
    $res = $r['resources'] ?? [];
    foreach (($res['disk'] ?? []) as $dk) {
        $pct = $dk['free_pct'] ?? null;
        if (is_numeric($pct) && $pct < DISK_FREE_MIN_PCT) {
            $f[] = finding('DISK_LOW_' . preg_replace('/[^A-Z]/', '', strtoupper((string) ($dk['drive'] ?? ''))), 'medium',
                'Drive ' . ($dk['drive'] ?? '?') . " is low on space ($pct% free)",
                'Full disks stop users saving work and can stop updates, logs and backups.',
                'Follow the low-disk-space runbook: confirm backups, clear only approved temporary files, then expand storage if needed.');
        }
    }
    $mem = $res['memory_free_pct'] ?? null;
    if (is_numeric($mem) && $mem < MEMORY_FREE_MIN_PCT) {
        $f[] = finding('MEMORY_LOW', 'low',
            "Free memory is low ($mem% free)",
            'Low memory causes slowness and freezes. One reading is a snapshot; watch for a pattern over several reports.',
            'Close unused programs, check the top processes by memory, and consider more RAM if it keeps happening.');
    }

    // --- Uptime / pending restart ------------------------------------------
    $up = $r['host']['uptime_hours'] ?? null;
    if (is_numeric($up) && $up > UPTIME_MAX_DAYS * 24) {
        $f[] = finding('UPTIME_LONG', 'low',
            'Not restarted for ' . round($up / 24) . ' days',
            'Many security updates only take effect after a restart.',
            'Restart the computer at a convenient time.');
    }

    // --- File integrity (SHA-256 against the approved baseline) --------------
    foreach (($r['integrity'] ?? []) as $it) {
        $path = (string) ($it['path'] ?? '');
        $hash = strtolower((string) ($it['sha256'] ?? ''));
        if ($path === '' || $hash === '' || !isset($baseline[$path])) {
            continue;
        }
        if ($baseline[$path] !== $hash) {
            $f[] = finding('INTEGRITY_' . strtoupper(substr(hash('crc32b', $path), 0, 8)), 'high',
                'Protected file changed: ' . basename(str_replace('\\', '/', $path)),
                "$path no longer matches its approved fingerprint (SHA-256). Malware often edits files like the hosts file to redirect websites.",
                'Open the file and check what changed. If the change was approved, click "Accept new baseline"; if not, restore it from backup and investigate.');
        }
    }

    usort($f, fn($a, $b) => SEVERITY_ORDER[$a['severity']] <=> SEVERITY_ORDER[$b['severity']]);
    return $f;
}

function score_for(array $findings): int {
    $total = 0;
    foreach ($findings as $x) {
        $total += $x['points'];
    }
    return max(0, 100 - $total);
}

function status_for(int $score): string {
    if ($score >= 80) return 'green';
    if ($score >= 50) return 'amber';
    return 'red';
}
