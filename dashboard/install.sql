-- ============================================================
-- Sentinel Mini SOC - database setup (MySQL / MariaDB in XAMPP)
-- Run once in phpMyAdmin: Import -> choose this file -> Go
-- ============================================================

CREATE DATABASE IF NOT EXISTS sentinel CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE sentinel;

-- One row per monitored computer
CREATE TABLE IF NOT EXISTS machines (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  hostname      VARCHAR(64)  NOT NULL UNIQUE,
  os            VARCHAR(128) NULL,
  build         VARCHAR(32)  NULL,
  model         VARCHAR(128) NULL,
  is_demo       TINYINT(1)   NOT NULL DEFAULT 0,
  first_seen    DATETIME     NOT NULL,
  last_seen     DATETIME     NOT NULL,
  last_score    INT          NULL,
  last_status   VARCHAR(8)   NULL
);

-- Every report a collector sends (raw JSON kept as evidence)
CREATE TABLE IF NOT EXISTS reports (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  machine_id    INT          NOT NULL,
  received_at   DATETIME     NOT NULL,
  collected_at  VARCHAR(40)  NULL,
  score         INT          NOT NULL,
  status        VARCHAR(8)   NOT NULL,
  raw_json      MEDIUMTEXT   NOT NULL,
  INDEX (machine_id, received_at),
  FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
);

-- Findings produced by the rules engine for each report
CREATE TABLE IF NOT EXISTS findings (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  report_id     INT          NOT NULL,
  machine_id    INT          NOT NULL,
  code          VARCHAR(40)  NOT NULL,
  severity      VARCHAR(10)  NOT NULL,
  points        INT          NOT NULL,
  title         VARCHAR(160) NOT NULL,
  detail        TEXT         NOT NULL,
  fix           TEXT         NOT NULL,
  INDEX (report_id),
  FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE,
  FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
);

-- Approved file fingerprints (integrity baseline) per machine
CREATE TABLE IF NOT EXISTS baselines (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  machine_id    INT          NOT NULL,
  path          VARCHAR(260) NOT NULL,
  sha256        CHAR(64)     NOT NULL,
  set_at        DATETIME     NOT NULL,
  UNIQUE KEY uniq_machine_path (machine_id, path),
  FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
);

-- Dashboard administrators (passwords stored as bcrypt hashes, never plain text)
CREATE TABLE IF NOT EXISTS users (
  id             INT AUTO_INCREMENT PRIMARY KEY,
  username       VARCHAR(64)  NOT NULL UNIQUE,
  password_hash  VARCHAR(255) NOT NULL,
  failed_logins  INT          NOT NULL DEFAULT 0,
  locked_until   DATETIME     NULL,
  last_login     DATETIME     NULL,
  created_at     DATETIME     NOT NULL
);

-- One token per computer (stored as SHA-256 hash). A token only works for its own computer name.
CREATE TABLE IF NOT EXISTS agents (
  id             INT AUTO_INCREMENT PRIMARY KEY,
  hostname       VARCHAR(64)  NOT NULL UNIQUE,
  token_hash     CHAR(64)     NOT NULL UNIQUE,
  created_at     DATETIME     NOT NULL,
  last_used      DATETIME     NULL,
  revoked        TINYINT(1)   NOT NULL DEFAULT 0
);

-- v1.2: remembers which alerts were sent, so the same alert is not sent again and again
CREATE TABLE IF NOT EXISTS alerts_sent (
  akey     VARCHAR(100) NOT NULL PRIMARY KEY,
  sent_at  DATETIME     NOT NULL
);

-- Least privilege: a dedicated database account for the dashboard,
-- instead of using MySQL root. Change the password before running,
-- and put the same password in config.php.
CREATE USER IF NOT EXISTS 'sentinel'@'localhost' IDENTIFIED BY 'ChangeThisPassword!';
GRANT SELECT, INSERT, UPDATE, DELETE ON sentinel.* TO 'sentinel'@'localhost';
FLUSH PRIVILEGES;
