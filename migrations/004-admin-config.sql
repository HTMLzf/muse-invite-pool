-- 迁移：管理员配置表（账号与密码哈希，一次性设置口令哈希）
CREATE TABLE IF NOT EXISTS admin_config (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
