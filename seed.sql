-- 初始邀请码（站长本人公开分享，每个还可使用 3 次，2026-12-30）
INSERT INTO codes (code, remaining, claimed, worked, failed, created_at, last_drawn_at, status)
VALUES
  ('1D3ROI', 3, 0, 0, 0, '2026-12-30T00:00:00.000Z', NULL, 'active'),
  ('WXQYH2', 3, 0, 0, 0, '2026-12-30T00:00:00.000Z', NULL, 'active'),
  ('C7IX1Q', 3, 0, 0, 0, '2026-12-30T00:00:00.000Z', NULL, 'active')
ON CONFLICT(code) DO UPDATE SET
  remaining = excluded.remaining,
  failed = 0,
  status = 'active';
