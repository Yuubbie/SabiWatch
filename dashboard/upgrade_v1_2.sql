-- ============================================================
-- Sentinel v1.1 -> v1.2 upgrade: Telegram alerts
-- Run once as MySQL root (from the download folder, not the web folder):
--   cmd /c "C:\xampp\mysql\bin\mysql.exe -u root -p sentinel < upgrade_v1_2.sql"
-- ============================================================

-- Remembers which alerts were sent, so the same alert is not sent again and again
CREATE TABLE IF NOT EXISTS alerts_sent (
  akey     VARCHAR(100) NOT NULL PRIMARY KEY,
  sent_at  DATETIME     NOT NULL
);
