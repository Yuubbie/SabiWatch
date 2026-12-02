<?php
/*
 * Sentinel - dashboard sign-in, sessions and CSRF protection (v1.1)
 */
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/alert.php';

/** Read an optional setting from config.php, with a safe default */
function cfg(string $name, $default) {
    return defined($name) ? constant($name) : $default;
}

function is_https(): bool {
    return !empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off';
}

/** Start a hardened session: cookie not readable by JavaScript, not sent cross-site, HTTPS-only when on HTTPS */
function start_secure_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_name('SENTINELSESS');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => is_https(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
}

function csrf_token(): string {
    start_secure_session();
    return $_SESSION['csrf'];
}

function csrf_ok(): bool {
    start_secure_session();
    return isset($_POST['csrf']) && is_string($_POST['csrf']) && hash_equals($_SESSION['csrf'], $_POST['csrf']);
}

function client_ip(): string {
    return preg_replace('/[^0-9a-fA-F:.]/', '', (string) ($_SERVER['REMOTE_ADDR'] ?? 'cli'));
}

/** The signed-in user, or null. Ends the session after inactivity or after the maximum session length. */
function current_user(): ?array {
    start_secure_session();
    if (empty($_SESSION['uid'])) {
        return null;
    }
    $now = time();
    $idle = (int) cfg('SESSION_IDLE_MINUTES', 30) * 60;
    $max  = (int) cfg('SESSION_MAX_HOURS', 8) * 3600;
    if ($now - (int) ($_SESSION['last_seen'] ?? 0) > $idle || $now - (int) ($_SESSION['login_at'] ?? 0) > $max) {
        logout_now();
        return null;
    }
    $_SESSION['last_seen'] = $now;
    return ['id' => (int) $_SESSION['uid'], 'username' => (string) $_SESSION['uname']];
}

/** Send visitors who are not signed in to the login page */
function require_login(): array {
    $u = current_user();
    if (!$u) {
        header('Location: login.php');
        exit;
    }
    return $u;
}

function logout_now(): void {
    start_secure_session();
    $_SESSION = [];
    $p = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires' => time() - 3600, 'path' => $p['path'], 'secure' => $p['secure'],
        'httponly' => true, 'samesite' => 'Strict',
    ]);
    session_destroy();
}

/**
 * Check a username and password. Returns '' on success, otherwise one generic message
 * (it never says whether the username exists or whether the account is locked).
 */
function attempt_login(string $username, string $password): string {
    $generic = 'Wrong username or password, or the account is temporarily locked. Wait a few minutes and try again.';
    static $dummy = null;
    $u = q('SELECT * FROM users WHERE username = ?', [$username])->fetch();

    if (!$u) {
        // Spend the same time as a real check, so response time does not reveal valid usernames
        $dummy = $dummy ?? password_hash('sentinel-dummy', PASSWORD_DEFAULT);
        password_verify($password, $dummy);
        error_log('Sentinel: failed sign-in (unknown user) from ' . client_ip());
        return $generic;
    }
    if ($u['locked_until'] !== null && strtotime($u['locked_until']) > time()) {
        error_log('Sentinel: sign-in attempt on locked account "' . $u['username'] . '" from ' . client_ip());
        return $generic;
    }
    if (!password_verify($password, $u['password_hash'])) {
        $fails = (int) $u['failed_logins'] + 1;
        $max = (int) cfg('LOGIN_MAX_FAILURES', 5);
        if ($fails >= $max) {
            $until = date('Y-m-d H:i:s', time() + (int) cfg('LOGIN_LOCK_MINUTES', 15) * 60);
            q('UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?', [$until, $u['id']]);
            error_log('Sentinel: account "' . $u['username'] . '" locked after ' . $max . ' failed sign-ins from ' . client_ip());
            alert_once('lock:' . $u['username'], 15, 'SabiWatch SECURITY: dashboard account "' . $u['username'] . '" was locked after ' . $max . ' wrong passwords. If that was not you, someone is guessing.');
        } else {
            q('UPDATE users SET failed_logins = ? WHERE id = ?', [$fails, $u['id']]);
            error_log('Sentinel: failed sign-in for "' . $u['username'] . '" from ' . client_ip());
        }
        return $generic;
    }

    if (password_needs_rehash($u['password_hash'], PASSWORD_DEFAULT)) {
        q('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash($password, PASSWORD_DEFAULT), $u['id']]);
    }
    q('UPDATE users SET failed_logins = 0, locked_until = NULL, last_login = ? WHERE id = ?', [now_str(), $u['id']]);

    start_secure_session();
    session_regenerate_id(true);           // new session ID after login (stops session fixation)
    $_SESSION['uid'] = (int) $u['id'];
    $_SESSION['uname'] = (string) $u['username'];
    $_SESSION['login_at'] = time();
    $_SESSION['last_seen'] = time();
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return '';
}
