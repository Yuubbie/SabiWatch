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

// Shared secret the collector must send in the X-Sentinel-Token header.
// Use a long random value and put the same value in the collector's settings.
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

date_default_timezone_set('Africa/Lagos');
