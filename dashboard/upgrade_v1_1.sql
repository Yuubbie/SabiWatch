-- ============================================================
-- Sentinel v1.0 -> v1.1 upgrade: dashboard users and per-computer tokens
-- Run once as MySQL root:
--   cmd /c "C:\xampp\mysql\bin\mysql.exe -u root -p sentinel < upgrade_v1_1.sql"
-- Then delete this file from the web folder.
-- ============================================================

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
