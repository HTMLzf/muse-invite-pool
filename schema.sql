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

-- 抽码预留：抽到后锁定一个槽位 30 分钟，超时释放，避免超发。
-- 只存 token 与 IP 的哈希。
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

-- 运维事件统计（只记类型和时间，不记 IP/个人信息）
CREATE TABLE IF NOT EXISTS events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  type       TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_type_time ON events (type, created_at);

-- 管理员配置（账号与密码哈希，一次性设置口令哈希）
CREATE TABLE IF NOT EXISTS admin_config (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
