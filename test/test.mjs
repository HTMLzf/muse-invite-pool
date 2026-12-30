import assert from "node:assert/strict";
import worker, {
  validateCode,
  normalizeCode,
  validateRemaining,
  isDrawable,
  pickCode,
  applyReport,
  checkRateLimit,
  hashPassword,
  verifyPassword,
  createSessionToken,
  verifySessionToken,
} from "../src/index.js";

let passed = 0;
function check(name, fn) {
  fn();
  passed += 1;
  console.log(`ok - ${name}`);
}
async function checkAsync(name, fn) {
  await fn();
  passed += 1;
  console.log(`ok - ${name}`);
}

// ---------- 纯函数：校验 ----------
check("validateCode 只接受 6 位大写字母数字", () => {
  assert.equal(validateCode("1D3ROI"), true);
  assert.equal(validateCode("WXQYH2"), true);
  assert.equal(validateCode("abc123"), false);
  assert.equal(validateCode("ABC12"), false);
  assert.equal(validateCode("ABC1234"), false);
  assert.equal(validateCode("ABC-12"), false);
  assert.equal(validateCode(123456), false);
  assert.equal(normalizeCode(" abc123 "), "ABC123");
});

check("validateRemaining 只接受 1..30 整数", () => {
  assert.equal(validateRemaining(1), true);
  assert.equal(validateRemaining(30), true);
  assert.equal(validateRemaining(0), false);
  assert.equal(validateRemaining(31), false);
  assert.equal(validateRemaining(2.5), false);
  assert.equal(validateRemaining("3"), false);
});

// ---------- 纯函数：轮换 ----------
const row = (code, extra = {}) => ({
  code,
  remaining: 3,
  claimed: 0,
  worked: 0,
  failed: 0,
  created_at: "2026-12-30T00:00:00.000Z",
  last_drawn_at: null,
  status: "active",
  expires_at: "2999-01-01T00:00:00.000Z",
  ...extra,
});

check("pickCode 优先被领取次数最少的码", () => {
  const picked = pickCode([
    row("AAAAAA", { claimed: 5 }),
    row("BBBBBB", { claimed: 1 }),
    row("CCCCCC", { claimed: 3 }),
  ]);
  assert.equal(picked.code, "BBBBBB");
});

check("pickCode 领取次数相同时优先最久没被抽到的码", () => {
  const picked = pickCode([
    row("AAAAAA", { claimed: 1, last_drawn_at: "2026-12-30T10:00:00.000Z" }),
    row("BBBBBB", { claimed: 1, last_drawn_at: null }),
    row("CCCCCC", { claimed: 1, last_drawn_at: "2026-12-30T09:00:00.000Z" }),
  ]);
  assert.equal(picked.code, "BBBBBB");
});

check("pickCode 排除用完、失效和失败过多的码", () => {
  assert.equal(isDrawable(row("AAAAAA", { remaining: 0 })), false);
  assert.equal(isDrawable(row("AAAAAA", { failed: 3 })), false);
  assert.equal(isDrawable(row("AAAAAA", { expires_at: "2020-01-01T00:00:00.000Z" })), false);
  assert.equal(isDrawable(row("AAAAAA", { status: "disabled" })), false);
  const picked = pickCode([
    row("AAAAAA", { remaining: 0 }),
    row("BBBBBB", { failed: 3 }),
    row("CCCCCC", { claimed: 9 }),
  ]);
  assert.equal(picked.code, "CCCCCC");
  assert.equal(pickCode([row("AAAAAA", { remaining: 0 })]), null);
});

// ---------- 纯函数：反馈 ----------
check("applyReport worked 扣减剩余次数且不低于 0", () => {
  const next = applyReport(row("AAAAAA", { remaining: 1 }), "worked");
  assert.equal(next.remaining, 0);
  assert.equal(next.worked, 1);
  assert.equal(next.status, "exhausted");
  const again = applyReport(next, "worked");
  assert.equal(again.remaining, 0);
});

check("applyReport failed 累计三次后停用", () => {
  let cur = row("AAAAAA");
  cur = applyReport(cur, "failed");
  assert.equal(cur.failed, 1);
  assert.equal(cur.status, "active");
  cur = applyReport(cur, "failed");
  assert.equal(cur.failed, 2);
  assert.equal(cur.status, "active");
  cur = applyReport(cur, "failed");
  assert.equal(cur.failed, 3);
  assert.equal(cur.status, "disabled");
  assert.equal(isDrawable(cur), false);
});

check("checkRateLimit 窗口内计数、超限拒绝、过期重置", () => {
  const now = 1_000_000;
  assert.deepEqual(checkRateLimit(null, now, 2, 1000), {
    allowed: true,
    count: 1,
    resetAt: now + 1000,
  });
  assert.equal(
    checkRateLimit({ count: 2, reset_at: now + 500 }, now, 2, 1000).allowed,
    false
  );
  assert.equal(
    checkRateLimit({ count: 99, reset_at: now - 1 }, now, 2, 1000).allowed,
    true
  );
});

// ---------- Mock D1 + 完整接口 ----------
class MockD1 {
  constructor() {
    this.codes = new Map();
    this.rateLimits = new Map();
    this.reservations = new Map();
  }
  prepare(sql) {
    const db = this;
    let args = [];
    const stmt = {
      bind(...values) {
        args = values;
        return stmt;
      },
      async first() {
        if (sql.includes("FROM rate_limits")) {
          return db.rateLimits.get(`${args[0]}:${args[1]}`) || null;
        }
        if (sql.includes("AS total_codes")) {
          const rows = [...db.codes.values()];
          const maxFailed = args[0];
          return {
            total_codes: rows.length,
            active_codes: rows.filter(
              (r) => r.status === "active" && r.remaining > 0 && r.failed < maxFailed
            ).length,
            total_remaining: rows
              .filter((r) => r.status === "active")
              .reduce((sum, r) => {
                const reserved = [...db.reservations.values()].filter(
                  (x) => x.code === r.code && x.status === "active"
                ).length;
                return sum + Math.max(r.remaining - reserved, 0);
              }, 0),
            total_reserved: [...db.reservations.values()].filter((x) => x.status === "active").length,
            invalid_codes: rows.filter((r) => ["expired", "disabled", "exhausted"].includes(r.status)).length,
            expired_codes: rows.filter((r) => r.status === "expired").length,
            total_claimed: rows.reduce((sum, r) => sum + r.claimed, 0),
            total_worked: rows.reduce((sum, r) => sum + r.worked, 0),
            total_failed: rows.reduce((sum, r) => sum + r.failed, 0),
          };
        }
        if (sql.includes("FROM reservations r JOIN codes")) {
          const found = [...db.reservations.values()]
            .filter((x) => x.ip_hash === args[0] && x.status === "active" && x.expires_at > args[1])
            .map((x) => ({ x, c: db.codes.get(x.code) }))
            .find(({ c }) => c && c.status === "active" && c.remaining > 0);
          return found
            ? { code: found.c.code, remaining: found.c.remaining, expires_at: found.c.expires_at }
            : null;
        }
        if (sql.includes("FROM codes") && sql.includes("status = 'active'")) {
          const free = [...db.codes.values()].filter((r) => {
            const reserved = [...db.reservations.values()].filter(
              (x) => x.code === r.code && x.status === "active"
            ).length;
            return r.remaining > reserved;
          });
          const picked = pickCode(free);
          return picked ? { ...picked } : null;
        }
        if (sql.includes("FROM codes") && sql.includes("WHERE code = ?")) {
          const found = db.codes.get(args[0]);
          return found ? { ...found } : null;
        }
        throw new Error(`MockD1 未处理的查询: ${sql}`);
      },
      async all() {
        if (sql.includes("status IN ('expired', 'disabled', 'exhausted')")) {
          return {
            results: [...db.codes.values()]
              .filter((r) => ["expired", "disabled", "exhausted"].includes(r.status))
              .map((r) => ({ ...r })),
          };
        }
        throw new Error(`MockD1 未处理的列表查询: ${sql}`);
      },
      async run() {
        if (sql.includes("UPDATE reservations SET status = 'expired'")) {
          for (const r of db.reservations.values()) {
            if (r.status === "active" && r.expires_at <= args[0]) r.status = "expired";
          }
          return { success: true };
        }
        if (sql.includes("INSERT INTO reservations")) {
          const [tokenHash, code, ipHash, createdAt, expiresAt] = args;
          db.reservations.set(tokenHash, {
            token_hash: tokenHash, code, ip_hash: ipHash,
            created_at: createdAt, expires_at: expiresAt, status: "active",
          });
          return { success: true };
        }
        if (sql.includes("UPDATE reservations SET token_hash")) {
          const [tokenHash, expiresAt, ipHash, code] = args;
          for (const r of [...db.reservations.values()]) {
            if (r.ip_hash === ipHash && r.code === code && r.status === "active") {
              db.reservations.delete(r.token_hash);
              db.reservations.set(tokenHash, { ...r, token_hash: tokenHash, expires_at: expiresAt });
            }
          }
          return { success: true };
        }
        if (sql.includes("UPDATE reservations SET status = ?")) {
          const [status, tokenHash, code] = args;
          const r = db.reservations.get(tokenHash);
          if (r && r.code === code && r.status === "active") r.status = status;
          return { success: true };
        }
        if (sql.includes("SET status = 'expired'")) {
          for (const r of db.codes.values()) {
            if (r.status === "active" && r.expires_at && r.expires_at <= args[0]) {
              r.status = "expired";
            }
          }
          return { success: true };
        }
        if (sql.includes("INSERT INTO events")) return { success: true };
        if (sql.includes("DELETE FROM rate_limits")) {
          db.rateLimits.delete(`${args[0]}:${args[1]}`);
          return { success: true };
        }
        if (sql.includes("INSERT INTO rate_limits")) {
          db.rateLimits.set(`${args[0]}:${args[1]}`, {
            ip_hash: args[0],
            action: args[1],
            count: args[2],
            reset_at: args[3],
          });
          return { success: true };
        }
        if (sql.includes("INSERT INTO codes")) {
          const [code, remaining, createdAt, expiresAt] = args;
          const existing = db.codes.get(code);
          if (existing) {
            existing.remaining = remaining;
            existing.failed = 0;
            existing.status = "active";
            existing.expires_at = expiresAt;
          } else {
            db.codes.set(code, row(code, { remaining, created_at: createdAt, expires_at: expiresAt }));
          }
          return { success: true };
        }
        if (sql.includes("SET claimed = claimed + 1")) {
          const target = db.codes.get(args[1]);
          target.claimed += 1;
          target.last_drawn_at = args[0];
          return { success: true };
        }
        if (sql.includes("SET remaining = ?")) {
          const target = db.codes.get(args[4]);
          target.remaining = args[0];
          target.worked = args[1];
          target.failed = args[2];
          target.status = args[3];
          return { success: true };
        }
        throw new Error(`MockD1 未处理的写入: ${sql}`);
      },
    };
    return stmt;
  }
}

function makeEnv() {
  return { DB: new MockD1(), IP_HASH_SALT: "test-salt" };
}
function req(path, options = {}) {
  return new Request(`https://pool.example${path}`, {
    ...options,
    headers: { "cf-connecting-ip": "203.0.113.7", ...(options.headers || {}) },
  });
}
function postJson(path, body) {
  return req(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

await checkAsync("接口：空池抽码返回 404，提交后可抽", async () => {
  const env = makeEnv();
  let res = await worker.fetch(req("/api/draw"), env);
  assert.equal(res.status, 404);

  res = await worker.fetch(postJson("/api/submit", { code: "1d3roi", remaining: 3 }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).code, "1D3ROI");

  res = await worker.fetch(req("/api/draw"), env);
  const data = await res.json();
  assert.equal(data.code, "1D3ROI");
  assert.equal(data.remaining, 3);
  assert.equal(data.claimed, 1);
});

await checkAsync("接口：提交校验拒绝坏码和坏次数", async () => {
  const env = makeEnv();
  for (const body of [
    { code: "ABC", remaining: 3 },
    { code: "ABC123", remaining: 0 },
    { code: "ABC123", remaining: 31 },
    { code: "ABC123", remaining: 1.5 },
  ]) {
    const res = await worker.fetch(postJson("/api/submit", body), env);
    assert.equal(res.status, 400, JSON.stringify(body));
  }
});

await checkAsync("接口：轮换抽码，被领取最少的优先", async () => {
  const env = makeEnv();
  for (const code of ["AAAAAA", "BBBBBB", "CCCCCC"]) {
    await worker.fetch(postJson("/api/submit", { code, remaining: 3 }), env);
  }
  const drawn = [];
  for (let i = 0; i < 3; i += 1) {
    // 不同 IP 各抽一个（同 IP 重抽会返回已预留的同一个码）
    const res = await worker.fetch(
      new Request("https://pool.example/api/draw", {
        headers: { "cf-connecting-ip": `203.0.113.${10 + i}` },
      }),
      env
    );
    drawn.push((await res.json()).code);
  }
  assert.deepEqual(new Set(drawn), new Set(["AAAAAA", "BBBBBB", "CCCCCC"]));
});

await checkAsync("接口：worked 扣次数，failed 三次后不再抽到", async () => {
  const env = makeEnv();
  await worker.fetch(postJson("/api/submit", { code: "AAAAAA", remaining: 1 }), env);
  await worker.fetch(postJson("/api/submit", { code: "BBBBBB", remaining: 3 }), env);

  let res = await worker.fetch(
    postJson("/api/report", { code: "AAAAAA", result: "worked" }),
    env
  );
  let data = await res.json();
  assert.equal(data.remaining, 0);
  assert.equal(data.status, "exhausted");

  await worker.fetch(postJson("/api/report", { code: "BBBBBB", result: "failed" }), env);
  await worker.fetch(postJson("/api/report", { code: "BBBBBB", result: "failed" }), env);
  res = await worker.fetch(
    postJson("/api/report", { code: "BBBBBB", result: "failed" }),
    env
  );
  data = await res.json();
  assert.equal(data.failed, 3);
  assert.equal(data.status, "disabled");

  res = await worker.fetch(req("/api/draw"), env);
  assert.equal(res.status, 404);

  res = await worker.fetch(
    postJson("/api/report", { code: "ZZZZZZ", result: "worked" }),
    env
  );
  assert.equal(res.status, 404);
});

await checkAsync("接口：重复提交更新剩余次数并重新启用", async () => {
  const env = makeEnv();
  await worker.fetch(postJson("/api/submit", { code: "AAAAAA", remaining: 1 }), env);
  await worker.fetch(postJson("/api/report", { code: "AAAAAA", result: "worked" }), env);
  await worker.fetch(postJson("/api/submit", { code: "AAAAAA", remaining: 2 }), env);
  const res = await worker.fetch(req("/api/draw"), env);
  const data = await res.json();
  assert.equal(data.code, "AAAAAA");
  assert.equal(data.remaining, 2);
});

await checkAsync("接口：超过48小时自动失效并进入失效列表", async () => {
  const env = makeEnv();
  await worker.fetch(postJson("/api/submit", { code: "OLD123", remaining: 3 }), env);
  await worker.fetch(postJson("/api/submit", { code: "NEW123", remaining: 2 }), env);
  // 模拟 OLD123 已入池超过 48 小时
  env.DB.codes.get("OLD123").expires_at = "2020-01-01T00:00:00.000Z";

  let res = await worker.fetch(req("/api/stats"), env);
  let { stats } = await res.json();
  assert.equal(stats.active_codes, 1);
  assert.equal(stats.invalid_codes, 1);
  assert.equal(stats.expired_codes, 1);

  res = await worker.fetch(req("/api/invalid"), env);
  const data = await res.json();
  assert.equal(data.invalid.length, 1);
  assert.equal(data.invalid[0].code, "OL**23");
  assert.equal(data.invalid[0].status, "expired");

  // 过期码不会被抽到
  res = await worker.fetch(req("/api/draw"), env);
  assert.equal((await res.json()).code, "NEW123");

  // 重新提交刷新有效期并恢复
  await worker.fetch(postJson("/api/submit", { code: "OLD123", remaining: 3 }), env);
  res = await worker.fetch(req("/api/stats"), env);
  stats = (await res.json()).stats;
  assert.equal(stats.active_codes, 2);
  assert.equal(stats.invalid_codes, 0);
});

await checkAsync("接口：stats 汇总正确", async () => {
  const env = makeEnv();
  await worker.fetch(postJson("/api/submit", { code: "AAAAAA", remaining: 3 }), env);
  await worker.fetch(postJson("/api/submit", { code: "BBBBBB", remaining: 2 }), env);
  await worker.fetch(req("/api/draw"), env);
  const res = await worker.fetch(req("/api/stats"), env);
  const { stats } = await res.json();
  assert.equal(stats.total_codes, 2);
  assert.equal(stats.active_codes, 2);
  assert.equal(stats.total_remaining, 4); // 1 个槽位被预留中
  assert.equal(stats.total_reserved, 1);
  assert.equal(stats.total_claimed, 1);
});

await checkAsync("接口：预留防超发，超时释放，同 IP 重抽同码", async () => {
  const env = makeEnv();
  const asIp = (ip, path, options = {}) =>
    new Request(`https://pool.example${path}`, {
      ...options,
      headers: { "cf-connecting-ip": ip, ...(options.headers || {}) },
    });
  await worker.fetch(postJson("/api/submit", { code: "ONLY01", remaining: 1 }), env);

  // A 抽走唯一名额
  let res = await worker.fetch(asIp("198.51.100.1", "/api/draw"), env);
  let data = await res.json();
  assert.equal(data.code, "ONLY01");
  assert.ok(data.token);
  const tokenA = data.token;

  // B 抽不到（已被预留），不会超发
  res = await worker.fetch(asIp("198.51.100.2", "/api/draw"), env);
  assert.equal(res.status, 404);

  // A 重抽还是同一个码，不占新槽位
  res = await worker.fetch(asIp("198.51.100.1", "/api/draw"), env);
  data = await res.json();
  assert.equal(data.code, "ONLY01");
  assert.equal(data.reused, true);

  // 预留超时后释放，B 能抽到
  for (const r of env.DB.reservations.values()) r.expires_at = "2020-01-01T00:00:00.000Z";
  res = await worker.fetch(asIp("198.51.100.2", "/api/draw"), env);
  data = await res.json();
  assert.equal(data.code, "ONLY01");

  // B 反馈失效释放槽位，A 又能抽
  res = await worker.fetch(
    asIp("198.51.100.2", "/api/report", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "ONLY01", result: "failed", token: data.token }),
    }),
    env
  );
  assert.equal(res.status, 200);
  res = await worker.fetch(asIp("198.51.100.1", "/api/draw"), env);
  assert.equal((await res.json()).code, "ONLY01");
  assert.ok(tokenA);
});

await checkAsync("接口：码已使用立即标记失效，锁定2分钟", async () => {
  const env = makeEnv();
  await worker.fetch(postJson("/api/submit", { code: "USE001", remaining: 3 }), env);
  let res = await worker.fetch(req("/api/draw"), env);
  let data = await res.json();
  assert.equal(data.code, "USE001");
  const holdMs = Date.parse(data.hold_until) - Date.now();
  assert.ok(holdMs > 100 * 1000 && holdMs <= 120 * 1000, "锁定约2分钟: " + holdMs);

  res = await worker.fetch(
    postJson("/api/report", { code: "USE001", result: "worked", consume_all: true, token: data.token }),
    env
  );
  data = await res.json();
  assert.equal(data.remaining, 0);
  assert.equal(data.status, "exhausted");

  // 已失效的码进失效列表且不再发放
  res = await worker.fetch(req("/api/invalid"), env);
  assert.equal((await res.json()).invalid[0].code, "US**01");
  res = await worker.fetch(req("/api/draw"), env);
  assert.equal(res.status, 404);
});

await checkAsync("接口：同一 IP 提交超限返回 429", async () => {
  const env = makeEnv();
  for (let i = 0; i < 10; i += 1) {
    const res = await worker.fetch(
      postJson("/api/submit", { code: `CODE${String(i).padStart(2, "0")}`, remaining: 1 }),
      env
    );
    assert.equal(res.status, 200);
  }
  const res = await worker.fetch(
    postJson("/api/submit", { code: "EXTRA1", remaining: 1 }),
    env
  );
  assert.equal(res.status, 429);
});

await checkAsync("接口：首页包含披露与兑换说明", async () => {
  const env = makeEnv();
  const res = await worker.fetch(req("/"), env);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /与 Meta 无关/);
  assert.match(html, /请勿付费买码/);
  assert.match(html, /48 小时内/);
  assert.match(html, /不要向任何人提供密码或验证码/);
});

await checkAsync("管理员：密码哈希校验与会话签名", async () => {
  const salt = new Uint8Array(16).fill(7);
  const stored = await hashPassword("correct-horse-battery", salt, 1000);
  assert.equal(await verifyPassword("correct-horse-battery", stored), true);
  assert.equal(await verifyPassword("wrong-password", stored), false);
  assert.equal(await verifyPassword("correct-horse-battery", "garbage"), false);
  const token = await createSessionToken("test-secret", 1000000);
  assert.equal(await verifySessionToken("test-secret", token, 1000001), true);
  assert.equal(await verifySessionToken("other-secret", token, 1000001), false);
  assert.equal(await verifySessionToken("test-secret", token + "x", 1000001), false);
  assert.equal(
    await verifySessionToken("test-secret", token, 1000000 + 13 * 60 * 60 * 1000),
    false
  );
});

console.log(`\n全部 ${passed} 项测试通过。`);
