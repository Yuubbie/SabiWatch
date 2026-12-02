<?php
// ============================================================
// Sentinel Mini SOC - settings
// ============================================================

// Name shown at the top of the dashboard
const ORG_NAME = 'Lab Network';

// Database (the 'sentinel' account created by install.sql)
const DB_DSN  = 'mysql:host=localhost;dbname=sentinel;charset=utf8mb4';
const DB_USER = 'sentinel';
const DB_PASS = 'ChangeThisPassword!';   // same password you set in install.sql

// v1 shared token (one secret for every computer). From v1.1 each computer gets its own
// token with:  php lib\cli.php add-pc <COMPUTERNAME>
// Keep ALLOW_SHARED_TOKEN = false unless you are upgrading from v1.
const INGEST_TOKEN = 'ChangeThisToken-UseALongRandomValue';

// Largest report accepted, in bytes (protects the server from huge uploads)
const MAX_REPORT_BYTES = 524288;

// A machine is "stale" (collector stopped reporting) after this many hours
const STALE_HOURS = 8;

// Thresholds used by the rules engine
const DISK_FREE_MIN_PCT   = 15;
const MEMORY_FREE_MIN_PCT = 15;
const FAILED_LOGON_ALERT  = 5;    // failed logons in 24h that count as an attack pattern
const UPDATE_MAX_DAYS     = 30;
const AV_SIGNATURE_MAX_DAYS = 7;
const MAX_ADMINS          = 2;
const UPTIME_MAX_DAYS     = 14;

// v1.1 security settings
const ALLOW_SHARED_TOKEN   = false;  // true only while moving a v1 install to per-computer tokens
const SESSION_IDLE_MINUTES = 30;     // sign out after this long without activity
const SESSION_MAX_HOURS    = 8;      // sign out after this long, even if the page stays open
const LOGIN_MAX_FAILURES   = 5;      // wrong passwords before the account is locked
const LOGIN_LOCK_MINUTES   = 15;     // how long the lock lasts

// v1.2 Telegram alerts (leave the token empty to switch alerts off)
// The bot token is a password: never put it in a browser address bar, a screenshot or GitHub.
const TELEGRAM_BOT_TOKEN = '';
const TELEGRAM_CHAT_ID   = '';
// Trusted certificate list used to check Telegram's HTTPS certificate (XAMPP ships one here)
const TELEGRAM_CA_FILE   = 'C:\xampp\apache\bin\curl-ca-bundle.crt';

date_default_timezone_set('Africa/Lagos');
