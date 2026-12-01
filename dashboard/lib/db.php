<?php
require_once __DIR__ . '/../config.php';

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        // SENTINEL_TEST_DSN lets the test suite use SQLite instead of MySQL.
        $dsn = getenv('SENTINEL_TEST_DSN') ?: DB_DSN;
        $isTest = (bool) getenv('SENTINEL_TEST_DSN');
        $pdo = new PDO($dsn, $isTest ? null : DB_USER, $isTest ? null : DB_PASS, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        if ($isTest) {
            $pdo->exec('PRAGMA foreign_keys = ON');
        }
    }
    return $pdo;
}

function now_str(): string {
    return date('Y-m-d H:i:s');
}

function q(string $sql, array $params = []): PDOStatement {
    $st = db()->prepare($sql);
    $st->execute($params);
    return $st;
}

// HTML-escape everything that came from a report before printing it
function h($v): string {
    return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
