-- Muse 邀请码共享池 D1 表结构
CREATE TABLE IF NOT EXISTS codes (
  code          TEXT PRIMARY KEY,
  remaining     INTEGER NOT NULL DEFAULT 0,
  claimed       INTEGER NOT NULL DEFAULT 0,
  worked        INTEGER NOT NULL DEFAULT 0,
  failed        INTEGER NOT NULL DEFAULT 0,
  created_at    TEXT NOT NULL,
  last_drawn_at TEXT,
  status        TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'exhausted', 'disabled', 'expired')),
  expires_at    TEXT  -- 入池 48 小时后过期，重新提交可刷新
);

CREATE INDEX IF NOT EXISTS idx_codes_draw
  ON codes (status, remaining, failed, claimed, last_drawn_at);

-- 防刷限流：只存 IP 的 SHA-256 哈希，不存原始 IP。
CREATE TABLE IF NOT EXISTS rate_limits (
  ip_hash  TEXT NOT NULL,
  action   TEXT NOT NULL,
  count    INTEGER NOT NULL DEFAULT 0,
  reset_at INTEGER NOT NULL,
  PRIMARY KEY (ip_hash, action)
);
