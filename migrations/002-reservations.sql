-- 迁移：抽码预留表（锁定槽位 30 分钟，超时释放，避免多人抽到同一名额超发）
CREATE TABLE IF NOT EXISTS reservations (
  token_hash TEXT PRIMARY KEY,
  code       TEXT NOT NULL,
  ip_hash    TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'active'
             CHECK (status IN ('active', 'consumed', 'released', 'expired'))
);

CREATE INDEX IF NOT EXISTS idx_reservations_code
  ON reservations (code, status);
CREATE INDEX IF NOT EXISTS idx_reservations_ip
  ON reservations (ip_hash, status);
