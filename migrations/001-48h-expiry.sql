-- 迁移：邀请码 48 小时过期 + 失效列表
-- 旧表 status 的 CHECK 不含 'expired'，且没有 expires_at 列，重建表并回填
-- 过期时间 = 入池时间 + 48 小时。
CREATE TABLE codes_new (
  code          TEXT PRIMARY KEY,
  remaining     INTEGER NOT NULL DEFAULT 0,
  claimed       INTEGER NOT NULL DEFAULT 0,
  worked        INTEGER NOT NULL DEFAULT 0,
  failed        INTEGER NOT NULL DEFAULT 0,
  created_at    TEXT NOT NULL,
  last_drawn_at TEXT,
  status        TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'exhausted', 'disabled', 'expired')),
  expires_at    TEXT
);

INSERT INTO codes_new (code, remaining, claimed, worked, failed, created_at, last_drawn_at, status, expires_at)
SELECT code, remaining, claimed, worked, failed, created_at, last_drawn_at, status,
       strftime('%Y-%m-%dT%H:%M:%fZ', created_at, '+48 hours')
FROM codes;

DROP TABLE codes;
ALTER TABLE codes_new RENAME TO codes;

CREATE INDEX IF NOT EXISTS idx_codes_draw
  ON codes (status, remaining, failed, claimed, last_drawn_at);
