// Muse 邀请码共享池 — Cloudflare Worker + D1
// 独立社区项目，与 Meta 无关。无账号系统，不收集个人信息；IP 只存哈希。

export const CODE_PATTERN = /^[A-Z0-9]{6}$/;
export const MAX_FAILED = 3; // 被标记失效达到此次数后自动移入失效列表
export const CODE_TTL_MS = 48 * 60 * 60 * 1000; // 邀请码在池中有效期 48 小时
export const SUBMIT_LIMIT = 10; // 每 IP 每小时最多提交次数
export const REPORT_LIMIT = 30; // 每 IP 每小时最多反馈次数
export const RATE_WINDOW_MS = 60 * 60 * 1000;
export const HOLD_MS = 2 * 60 * 1000; // 抽码后锁定 2 分钟，超时释放槽位

export function validateCode(code) {
  return typeof code === "string" && CODE_PATTERN.test(code);
}

export function normalizeCode(code) {
  return typeof code === "string" ? code.trim().toUpperCase() : "";
}

export function validateRemaining(remaining) {
  return (
    typeof remaining === "number" &&
    Number.isInteger(remaining) &&
    remaining >= 1 &&
    remaining <= 30
  );
}

export function isDrawable(row, now = Date.now()) {
  return (
    row != null &&
    row.status === "active" &&
    row.remaining > 0 &&
    row.failed < MAX_FAILED &&
    (!row.expires_at || Date.parse(row.expires_at) > now)
  );
}

export function expiryFrom(now = Date.now()) {
  return new Date(now + CODE_TTL_MS).toISOString();
}

export function maskCode(code) {
  return code.slice(0, 2) + "**" + code.slice(4);
}

// 轮换规则：优先被领取次数最少的码，其次最久没被抽到的码。
export function pickCode(rows) {
  const drawable = rows.filter(isDrawable);
  drawable.sort((a, b) => {
    if (a.claimed !== b.claimed) return a.claimed - b.claimed;
    const aDrawn = a.last_drawn_at || "";
    const bDrawn = b.last_drawn_at || "";
    if (aDrawn !== bDrawn) return aDrawn < bDrawn ? -1 : 1;
    const aCreated = a.created_at || "";
    const bCreated = b.created_at || "";
    if (aCreated !== bCreated) return aCreated < bCreated ? -1 : 1;
    return a.code < b.code ? -1 : 1;
  });
  return drawable[0] || null;
}

// 反馈处理：worked 时 remaining 减 1（不低于 0）；failed 累计达到
// MAX_FAILED 后该码不再被抽到（isDrawable / SQL 条件负责排除）。
export function applyReport(row, result, consumeAll = false) {
  const next = { ...row };
  if (result === "worked") {
    next.worked += 1;
    if (consumeAll) {
      // 「码已使用」：此号立刻标记失效，移入失效列表，不再发放。
      next.remaining = 0;
      next.status = "exhausted";
    } else {
      next.remaining = Math.max(0, next.remaining - 1);
      if (next.remaining === 0) next.status = "exhausted";
    }
  } else if (result === "failed") {
    next.failed += 1;
    if (next.failed >= MAX_FAILED) next.status = "disabled";
  }
  return next;
}

export function checkRateLimit(row, now, limit, windowMs = RATE_WINDOW_MS) {
  if (!row || row.reset_at <= now) {
    return { allowed: true, count: 1, resetAt: now + windowMs };
  }
  if (row.count >= limit) {
    return { allowed: false, count: row.count, resetAt: row.reset_at };
  }
  return { allowed: true, count: row.count + 1, resetAt: row.reset_at };
}

export async function hashIp(ip, salt = "") {
  const data = new TextEncoder().encode(`${salt}:${ip || "unknown"}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function newToken() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

async function enforceRateLimit(env, request, action, limit) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const ipHash = await hashIp(ip, env.IP_HASH_SALT || "");
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT ip_hash, action, count, reset_at FROM rate_limits WHERE ip_hash = ? AND action = ?"
  )
    .bind(ipHash, action)
    .first();
  const decision = checkRateLimit(row, now, limit);
  if (!decision.allowed) return decision;
  await env.DB.prepare(
    `INSERT INTO rate_limits (ip_hash, action, count, reset_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(ip_hash, action) DO UPDATE SET count = excluded.count, reset_at = excluded.reset_at`
  )
    .bind(ipHash, action, decision.count, decision.resetAt)
    .run();
  return decision;
}

async function verifyTurnstile(env, token, request) {
  // 未配置 TURNSTILE_SECRET_KEY 时关闭校验（默认关闭）。
  if (!env.TURNSTILE_SECRET_KEY) return true;
  if (!token) return false;
  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET_KEY);
  form.append("response", token);
  const ip = request.headers.get("cf-connecting-ip");
  if (ip) form.append("remoteip", ip);
  const res = await fetch(
    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    { method: "POST", body: form }
  );
  if (!res.ok) return false;
  const data = await res.json();
  return data.success === true;
}

// 惰性清理：超过 48 小时有效期的码标记为已过期，移入失效列表。
async function sweepExpired(env) {
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    "UPDATE codes SET status = 'expired' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?"
  )
    .bind(nowIso)
    .run();
  // 预留超时未兑换：释放槽位，码回到可抽状态。
  await env.DB.prepare(
    "UPDATE reservations SET status = 'expired' WHERE status = 'active' AND expires_at <= ?"
  )
    .bind(nowIso)
    .run();
}

async function handleDraw(env, request) {
  await sweepExpired(env);
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const ipHash = await hashIp(ip, env.IP_HASH_SALT || "");
  const nowIso = new Date().toISOString();
  const holdUntil = new Date(Date.now() + HOLD_MS).toISOString();
  const token = newToken();
  const tokenHash = await hashIp(token, env.IP_HASH_SALT || "");

  // 同一 IP 已有未过期的预留：返回同一个码并续期，避免反复抽占多个槽位。
  const existing = await env.DB.prepare(
    `SELECT r.code AS code, c.remaining AS remaining, c.expires_at AS expires_at
     FROM reservations r JOIN codes c ON c.code = r.code
     WHERE r.ip_hash = ? AND r.status = 'active' AND r.expires_at > ?
       AND c.status = 'active' AND c.remaining > 0
     ORDER BY r.created_at DESC LIMIT 1`
  )
    .bind(ipHash, nowIso)
    .first();
  if (existing) {
    await env.DB.prepare(
      "UPDATE reservations SET token_hash = ?, expires_at = ? WHERE ip_hash = ? AND code = ? AND status = 'active'"
    )
      .bind(tokenHash, holdUntil, ipHash, existing.code)
      .run();
    return json({
      ok: true,
      code: existing.code,
      remaining: existing.remaining,
      expires_at: existing.expires_at || null,
      token,
      hold_until: holdUntil,
      reused: true,
    });
  }

  // 只抽还有空闲槽位的码：剩余次数 - 正在被预留的次数 > 0。
  // 这样一个剩 3 次的码最多同时被 3 个人预留，不会超发。
  const row = await env.DB.prepare(
    `SELECT code, remaining, claimed, worked, failed, created_at, last_drawn_at, status, expires_at,
       (SELECT COUNT(*) FROM reservations r WHERE r.code = codes.code AND r.status = 'active') AS reserved
     FROM codes
     WHERE status = 'active' AND failed < ?
       AND remaining > (SELECT COUNT(*) FROM reservations r WHERE r.code = codes.code AND r.status = 'active')
     ORDER BY claimed ASC, COALESCE(last_drawn_at, '') ASC, created_at ASC
     LIMIT 1`
  )
    .bind(MAX_FAILED)
    .first();
  if (!row) {
    return json(
      { ok: false, error: "池子里的邀请码都被预留或领完了，请稍后再来，或分享你的邀请码。" },
      404
    );
  }
  await env.DB.prepare(
    "INSERT INTO reservations (token_hash, code, ip_hash, created_at, expires_at, status) VALUES (?, ?, ?, ?, ?, 'active')"
  )
    .bind(tokenHash, row.code, ipHash, nowIso, holdUntil)
    .run();
  await env.DB.prepare(
    "UPDATE codes SET claimed = claimed + 1, last_drawn_at = ? WHERE code = ?"
  )
    .bind(nowIso, row.code)
    .run();
  return json({
    ok: true,
    code: row.code,
    remaining: row.remaining,
    claimed: row.claimed + 1,
    expires_at: row.expires_at || null,
    token,
    hold_until: holdUntil,
  });
}

async function handleSubmit(env, request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: "请求格式不正确。" }, 400);
  }
  const code = normalizeCode(body.code);
  const remaining =
    typeof body.remaining === "string" && /^\d+$/.test(body.remaining.trim())
      ? Number(body.remaining)
      : body.remaining;
  if (!validateCode(code)) {
    return json(
      { ok: false, error: "邀请码必须是 6 位大写字母或数字。" },
      400
    );
  }
  if (!validateRemaining(remaining)) {
    return json(
      { ok: false, error: "剩余次数必须是 1 到 30 之间的整数。" },
      400
    );
  }
  if (!(await verifyTurnstile(env, body.turnstileToken, request))) {
    return json({ ok: false, error: "人机验证未通过，请重试。" }, 403);
  }
  const limit = await enforceRateLimit(env, request, "submit", SUBMIT_LIMIT);
  if (!limit.allowed) {
    return json(
      { ok: false, error: "提交太频繁，请一小时后再试。" },
      429
    );
  }
  const nowIso = new Date().toISOString();
  const expiresAt = expiryFrom();
  // 同一邀请码重复提交视为更新剩余次数并重新启用，同时清零失败计数、
  // 刷新 48 小时有效期，方便码主在次数变化后回来更新。
  await env.DB.prepare(
    `INSERT INTO codes (code, remaining, claimed, worked, failed, created_at, last_drawn_at, status, expires_at)
     VALUES (?, ?, 0, 0, 0, ?, NULL, 'active', ?)
     ON CONFLICT(code) DO UPDATE SET
       remaining = excluded.remaining,
       failed = 0,
       status = 'active',
       expires_at = excluded.expires_at`
  )
    .bind(code, remaining, nowIso, expiresAt)
    .run();
  return json({ ok: true, code, remaining, expires_at: expiresAt });
}

async function handleReport(env, request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: "请求格式不正确。" }, 400);
  }
  const code = normalizeCode(body.code);
  const result = body.result;
  if (!validateCode(code)) {
    return json(
      { ok: false, error: "邀请码必须是 6 位大写字母或数字。" },
      400
    );
  }
  if (result !== "worked" && result !== "failed") {
    return json(
      { ok: false, error: "反馈结果必须是 worked 或 failed。" },
      400
    );
  }
  const limit = await enforceRateLimit(env, request, "report", REPORT_LIMIT);
  if (!limit.allowed) {
    return json(
      { ok: false, error: "反馈太频繁，请一小时后再试。" },
      429
    );
  }
  const row = await env.DB.prepare(
    "SELECT code, remaining, claimed, worked, failed, created_at, last_drawn_at, status, expires_at FROM codes WHERE code = ?"
  )
    .bind(code)
    .first();
  if (!row) {
    return json({ ok: false, error: "池子里没有这个邀请码。" }, 404);
  }
  const next = applyReport(row, result, body.consume_all === true);
  await env.DB.prepare(
    "UPDATE codes SET remaining = ?, worked = ?, failed = ?, status = ? WHERE code = ?"
  )
    .bind(next.remaining, next.worked, next.failed, next.status, code)
    .run();
  // 带预留凭证反馈：成功则消费槽位，失败则释放槽位给下一个人。
  if (typeof body.token === "string" && body.token) {
    const tokenHash = await hashIp(body.token, env.IP_HASH_SALT || "");
    await env.DB.prepare(
      "UPDATE reservations SET status = ? WHERE token_hash = ? AND code = ? AND status = 'active'"
    )
      .bind(result === "worked" ? "consumed" : "released", tokenHash, code)
      .run();
  }
  return json({
    ok: true,
    code,
    result,
    remaining: next.remaining,
    worked: next.worked,
    failed: next.failed,
    status: next.status,
    failed_limit: MAX_FAILED,
  });
}

async function handleStats(env) {
  await sweepExpired(env);
  const row = await env.DB.prepare(
    `SELECT
       COUNT(*) AS total_codes,
       COALESCE(SUM(CASE WHEN status = 'active' AND remaining > 0 AND failed < ? THEN 1 ELSE 0 END), 0) AS active_codes,
       COALESCE(SUM(CASE WHEN status IN ('expired', 'disabled', 'exhausted') THEN 1 ELSE 0 END), 0) AS invalid_codes,
       COALESCE(SUM(CASE WHEN status = 'expired' THEN 1 ELSE 0 END), 0) AS expired_codes,
       COALESCE(SUM(CASE WHEN status = 'active' THEN MAX(remaining - (SELECT COUNT(*) FROM reservations r WHERE r.code = codes.code AND r.status = 'active'), 0) ELSE 0 END), 0) AS total_remaining,
       COALESCE((SELECT COUNT(*) FROM reservations WHERE status = 'active'), 0) AS total_reserved,
       COALESCE(SUM(claimed), 0) AS total_claimed,
       COALESCE(SUM(worked), 0) AS total_worked,
       COALESCE(SUM(failed), 0) AS total_failed
     FROM codes`
  )
    .bind(MAX_FAILED)
    .first();
  return json({ ok: true, stats: row });
}

// 失效列表：过期 / 多次被标记失效 / 已用完的码（打码展示）。
async function handleInvalidList(env) {
  await sweepExpired(env);
  const { results } = await env.DB.prepare(
    `SELECT code, status, failed, worked, expires_at, created_at
     FROM codes
     WHERE status IN ('expired', 'disabled', 'exhausted')
     ORDER BY COALESCE(expires_at, created_at) DESC
     LIMIT 50`
  ).all();
  const reason = { expired: "超过48小时已过期", disabled: "多次被标记失效", exhausted: "次数已用完" };
  return json({
    ok: true,
    invalid: (results || []).map((r) => ({
      code: maskCode(r.code),
      status: r.status,
      reason: reason[r.status] || r.status,
      failed: r.failed,
      expires_at: r.expires_at || null,
    })),
  });
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// ---------- 管理员与运维数据 ----------
// 安全设计：密码只存 PBKDF2 哈希（Worker Secret），登录限流防爆破，
// 会话为 HMAC 签名 Cookie（HttpOnly + Secure + SameSite=Strict），12 小时过期。
export const ADMIN_SESSION_MS = 12 * 60 * 60 * 1000;
export const LOGIN_LIMIT = 5; // 每 IP 每 15 分钟最多尝试次数
export const LOGIN_WINDOW_MS = 15 * 60 * 1000;

function b64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
function b64urlDecode(text) {
  const padded = text.replaceAll("-", "+").replaceAll("_", "/") +
    "=".repeat((4 - (text.length % 4)) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function hashPassword(password, saltBytes, iterations = 100000) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations }, key, 256
  );
  return `pbkdf2$${iterations}$${b64url(saltBytes)}$${b64url(new Uint8Array(bits))}`;
}

export async function verifyPassword(password, stored) {
  try {
    const [scheme, iterText, saltText, hashText] = String(stored || "").split("$");
    if (scheme !== "pbkdf2") return false;
    const candidate = await hashPassword(
      password, b64urlDecode(saltText), Number(iterText)
    );
    const a = new TextEncoder().encode(candidate);
    const b = new TextEncoder().encode(stored);
    return timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return b64url(new Uint8Array(sig));
}

export async function createSessionToken(secret, now = Date.now()) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({
    sub: "admin",
    exp: now + ADMIN_SESSION_MS,
    nonce: newToken(),
  })));
  return `${payload}.${await hmacSign(secret, payload)}`;
}

export async function verifySessionToken(secret, token, now = Date.now()) {
  try {
    if (!secret || !token) return false;
    const [payload, sig] = String(token).split(".");
    if (!payload || !sig) return false;
    const expected = await hmacSign(secret, payload);
    if (!timingSafeEqual(new TextEncoder().encode(sig), new TextEncoder().encode(expected))) {
      return false;
    }
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
    return data.sub === "admin" && typeof data.exp === "number" && data.exp > now;
  } catch {
    return false;
  }
}

function parseCookies(request) {
  const header = request.headers.get("cookie") || "";
  const out = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

async function isAdmin(env, request) {
  const token = parseCookies(request).admin_session;
  return verifySessionToken(env.ADMIN_SESSION_SECRET || "", token);
}

async function logEvent(env, type) {
  try {
    await env.DB.prepare(
      "INSERT INTO events (type, created_at) VALUES (?, ?)"
    ).bind(type, new Date().toISOString()).run();
  } catch {
    // 统计失败不影响主流程
  }
}

async function getAdminConfig(env) {
  try {
    const { results } = await env.DB.prepare(
      "SELECT key, value FROM admin_config WHERE key IN ('username','password_hash','setup_enabled_until')"
    ).all();
    const map = {};
    for (const r of results || []) map[r.key] = r.value;
    return map;
  } catch {
    return {};
  }
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function handleAdminSetup(env, request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: "请求格式不正确。" }, 400);
  }
  const username = typeof body.username === "string" ? body.username.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!/^[A-Za-z0-9_-]{3,32}$/.test(username)) {
    return json({ ok: false, error: "账号需为 3-32 位字母、数字、下划线或连字符。" }, 400);
  }
  if (password.length < 12) {
    return json({ ok: false, error: "密码至少 12 位，建议用密码管理器生成。" }, 400);
  }
  const config = await getAdminConfig(env);
  if (Date.parse(config.setup_enabled_until || "") < Date.now()) {
    return json({ ok: false, error: "当前未开启密码设置，请让站长助手开启后再试。" }, 403);
  }
  const passwordHash = await hashPassword(password, crypto.getRandomValues(new Uint8Array(16)));
  await env.DB.batch([
    env.DB.prepare("INSERT INTO admin_config (key, value) VALUES ('username', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(username),
    env.DB.prepare("INSERT INTO admin_config (key, value) VALUES ('password_hash', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(passwordHash),
    env.DB.prepare("DELETE FROM admin_config WHERE key IN ('setup_token_hash','setup_expires_at','setup_enabled_until')"),
  ]);
  await logEvent(env, "admin_setup");
  return json({ ok: true });
}

async function handleAdminLogin(env, request) {
  const config = await getAdminConfig(env);
  const adminUsername = config.username || env.ADMIN_USERNAME;
  const adminPasswordHash = config.password_hash || env.ADMIN_PASSWORD_HASH;
  if (!adminUsername || !adminPasswordHash || !env.ADMIN_SESSION_SECRET) {
    return json({ ok: false, error: "管理员未配置。" }, 503);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: "请求格式不正确。" }, 400);
  }
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const ipHash = await hashIp(ip, env.IP_HASH_SALT || "");
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT ip_hash, action, count, reset_at FROM rate_limits WHERE ip_hash = ? AND action = ?"
  ).bind(ipHash, "admin_login").first();
  const decision = checkRateLimit(row, now, LOGIN_LIMIT, LOGIN_WINDOW_MS);
  if (!decision.allowed) {
    return json({ ok: false, error: "尝试次数过多，请 15 分钟后再试。" }, 429);
  }
  const usernameOk = typeof body.username === "string" &&
    timingSafeEqual(
      new TextEncoder().encode(body.username),
      new TextEncoder().encode(adminUsername)
    );
  const passwordOk = typeof body.password === "string" &&
    (await verifyPassword(body.password, adminPasswordHash));
  if (!usernameOk || !passwordOk) {
    await env.DB.prepare(
      `INSERT INTO rate_limits (ip_hash, action, count, reset_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(ip_hash, action) DO UPDATE SET count = excluded.count, reset_at = excluded.reset_at`
    ).bind(ipHash, "admin_login", decision.count, decision.resetAt).run();
    await logEvent(env, "admin_login_failed");
    return json({ ok: false, error: "账号或密码不正确。" }, 401);
  }
  await env.DB.prepare(
    "DELETE FROM rate_limits WHERE ip_hash = ? AND action = ?"
  ).bind(ipHash, "admin_login").run();
  const token = await createSessionToken(env.ADMIN_SESSION_SECRET);
  await logEvent(env, "admin_login");
  return new Response(JSON.stringify({ ok: true }), {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "set-cookie": `admin_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${ADMIN_SESSION_MS / 1000}`,
    },
  });
}

function handleAdminLogout() {
  return new Response(JSON.stringify({ ok: true }), {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "set-cookie": "admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
    },
  });
}

async function handleAdminStats(env, request) {
  if (!(await isAdmin(env, request))) {
    return json({ ok: false, error: "未登录或会话已过期。" }, 401);
  }
  await sweepExpired(env);
  const today = new Date().toISOString().slice(0, 10);
  const statsRow = await env.DB.prepare(
    `SELECT
       COUNT(*) AS total_codes,
       COALESCE(SUM(CASE WHEN status = 'active' AND remaining > 0 THEN 1 ELSE 0 END), 0) AS active_codes,
       COALESCE(SUM(CASE WHEN status IN ('expired','disabled','exhausted') THEN 1 ELSE 0 END), 0) AS invalid_codes,
       COALESCE(SUM(CASE WHEN status = 'active' THEN remaining ELSE 0 END), 0) AS total_remaining,
       COALESCE(SUM(claimed), 0) AS total_claimed,
       COALESCE(SUM(worked), 0) AS total_worked,
       COALESCE(SUM(failed), 0) AS total_failed,
       COALESCE((SELECT COUNT(*) FROM reservations WHERE status = 'active'), 0) AS active_reservations
     FROM codes`
  ).first();
  const { results: todayEvents } = await env.DB.prepare(
    `SELECT type, COUNT(*) AS n FROM events
     WHERE substr(created_at, 1, 10) = ? GROUP BY type`
  ).bind(today).all();
  const { results: weekViews } = await env.DB.prepare(
    `SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS n FROM events
     WHERE type = 'page_view' AND created_at >= date('now', '-6 days')
     GROUP BY day ORDER BY day`
  ).all();
  const { results: codes } = await env.DB.prepare(
    `SELECT code, remaining, claimed, worked, failed, status, created_at, expires_at
     FROM codes ORDER BY created_at DESC LIMIT 100`
  ).all();
  let dbBytes = null;
  try {
    const pageCount = await env.DB.prepare("PRAGMA page_count").first();
    const pageSize = await env.DB.prepare("PRAGMA page_size").first();
    const pc = Object.values(pageCount || {})[0];
    const ps = Object.values(pageSize || {})[0];
    if (pc && ps) dbBytes = pc * ps;
  } catch {}
  const todayMap = {};
  for (const r of todayEvents || []) todayMap[r.type] = r.n;
  return json({
    ok: true,
    stats: statsRow,
    today: todayMap,
    week_views: weekViews || [],
    codes: codes || [],
    db_bytes: dbBytes,
    free_quota: { workers_requests_per_day: 100000, d1_storage_bytes: 5 * 1024 * 1024 * 1024 },
  });
}

async function handleAdminCodes(env, request) {
  if (!(await isAdmin(env, request))) {
    return json({ ok: false, error: "未登录或会话已过期。" }, 401);
  }
  await sweepExpired(env);
  const url = new URL(request.url);
  const q = (url.searchParams.get("q") || "").trim().toUpperCase().slice(0, 32);
  const page = Math.max(1, Number(url.searchParams.get("page")) || 1);
  const pageSize = Math.min(50, Math.max(5, Number(url.searchParams.get("page_size")) || 20));
  const where = q ? "WHERE code LIKE ?" : "";
  const binds = q ? [`%${q}%`] : [];
  const totalRow = await env.DB.prepare(
    `SELECT COUNT(*) AS total FROM codes ${where}`
  ).bind(...binds).first();
  const { results } = await env.DB.prepare(
    `SELECT code, remaining, claimed, worked, failed, status, created_at, expires_at
     FROM codes ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`
  ).bind(...binds, pageSize, (page - 1) * pageSize).all();
  const total = totalRow ? totalRow.total : 0;
  return json({
    ok: true,
    codes: results || [],
    total,
    page,
    page_size: pageSize,
    has_more: page * pageSize < total,
  });
}

export function renderAdminPage() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<title>运维看板 · Muse 邀请码共享池</title>
<style>
  :root{--primary:#3370ff;--text-1:#1f2329;--text-2:#646a73;--text-3:#8f959e;
    --bg:#f2f4f7;--card:#fff;--fill:#f7f8fa;--divider:#f0f1f3;--danger:#f54a45}
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  body{margin:0;background:var(--bg);color:var(--text-1);
    font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;font-size:15px}
  .app{max-width:560px;margin:0 auto;padding:16px 12px 40px}
  h1{font-size:19px;margin:6px 4px 14px;display:flex;align-items:center;gap:10px}
  h1 .sp{flex:1}
  .card{background:var(--card);border-radius:14px;box-shadow:0 2px 12px rgba(31,35,41,.045);
    padding:16px;margin-top:12px}
  .card h3{margin:0 0 12px;font-size:15.5px}
  label{display:block;font-size:13px;color:var(--text-2);margin:12px 0 6px}
  input{width:100%;border:1px solid transparent;background:var(--fill);border-radius:8px;
    padding:12px 14px;font-size:16px;outline:0;color:var(--text-1)}
  input:focus{border-color:var(--primary);background:#fff}
  .btn{display:flex;align-items:center;justify-content:center;width:100%;min-height:46px;border:0;
    border-radius:8px;background:var(--primary);color:#fff;font-size:15.5px;font-weight:600;
    cursor:pointer;margin-top:16px;font-family:inherit}
  .btn:active{opacity:.85}
  .btn-ghost{width:auto;min-height:34px;padding:0 16px;margin:0;background:var(--fill);
    color:var(--text-2);font-size:13px}
  .msg{font-size:13px;color:var(--danger);min-height:20px;margin:10px 0 0;text-align:center}
  .grid{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
  .metric{background:var(--fill);border-radius:10px;padding:12px 4px;text-align:center}
  .metric b{display:block;font-size:19px;color:var(--primary);font-variant-numeric:tabular-nums}
  .metric span{font-size:11.5px;color:var(--text-3)}
  .bar{height:6px;border-radius:3px;background:var(--fill);overflow:hidden;margin:8px 0 4px}
  .bar i{display:block;height:100%;background:var(--primary);border-radius:3px}
  .small{font-size:12.5px;color:var(--text-3);line-height:1.7}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  th{color:var(--text-3);font-weight:500;text-align:left;padding:6px 4px}
  td{padding:7px 4px;border-top:1px solid var(--divider);font-variant-numeric:tabular-nums}
  .mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:700;letter-spacing:.08em}
  .tag{font-size:11px;font-weight:600;padding:2px 8px;border-radius:999px;background:var(--fill);color:var(--text-2)}
  .tag-active{background:#e6f7ea;color:#1f9d3a}
  .hidden{display:none}
  .app{padding-bottom:96px}
  .tabbar{display:none;position:fixed;left:0;right:0;bottom:0;z-index:20;
    background:rgba(255,255,255,.94);backdrop-filter:blur(12px);
    border-top:1px solid var(--divider);padding:6px 12px calc(6px + env(safe-area-inset-bottom))}
  .tabbar.show{display:flex}
  .tabbar button{flex:1;border:0;background:none;font-family:inherit;cursor:pointer;
    font-size:13px;color:var(--text-3);padding:6px 0 2px;display:flex;flex-direction:column;
    align-items:center;gap:2px}
  .tabbar button svg{width:24px;height:24px}
  .tabbar button.active{color:var(--primary);font-weight:700}
  .search-wrap{position:relative;margin-bottom:12px}
  .search-wrap input{padding-left:40px}
  .search-wrap svg{position:absolute;left:13px;top:50%;transform:translateY(-50%);
    width:18px;height:18px;color:var(--text-3)}
  .code-item{padding:13px 2px;border-top:1px solid var(--divider)}
  .code-item:first-child{border-top:0;padding-top:2px}
  .code-top{display:flex;align-items:center;gap:10px}
  .code-top .mono{font-size:17px}
  .code-meta{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:8px;
    font-size:12.5px;color:var(--text-2);font-variant-numeric:tabular-nums}
  .load-more{text-align:center;color:var(--text-3);font-size:13px;padding:16px 0 4px}
  .input-wrap{position:relative}
  .input-wrap input{padding-right:40px}
  .clear-btn{display:none;position:absolute;right:8px;top:50%;transform:translateY(-50%);
    width:24px;height:24px;border:0;border-radius:50%;background:#e5e6eb;color:#646a73;
    font-size:14px;line-height:1;cursor:pointer;align-items:center;justify-content:center;padding:0}
  .clear-btn.show{display:flex}
  .clear-btn:active{background:#c9cdd4}
</style>
</head>
<body>
<div class="app">
  <h1>运维看板<span class="sp"></span>
    <button class="btn btn-ghost hidden" id="logoutBtn" type="button">退出登录</button></h1>

  <div class="card" id="loginCard">
    <h3>管理员登录</h3>
    <form id="loginForm">
      <label for="username">账号</label>
      <div class="input-wrap"><input id="username" autocomplete="username" required>
        <button class="clear-btn" type="button" data-clear="username" aria-label="清空账号">×</button></div>
      <label for="password">密码</label>
      <div class="input-wrap"><input id="password" type="password" autocomplete="current-password" required>
        <button class="clear-btn" type="button" data-clear="password" aria-label="清空密码">×</button></div>
      <button class="btn" type="submit" id="loginBtn">登录</button>
      <p class="msg" id="loginMsg"></p>
    </form>
    <p class="small">仅站长可见。登录失败 5 次将锁定 15 分钟，会话 12 小时过期。</p>
    <p class="small" style="text-align:center"><a href="#" id="showSetup" style="color:var(--primary);text-decoration:none">首次设置 / 重置管理员账号</a></p>
  </div>

  <div class="card hidden" id="setupCard">
    <h3>设置管理员账号</h3>
    <form id="setupForm">
      <label for="setupUsername">账号</label>
      <input id="setupUsername" value="musebro-admin" readonly>
      <label for="setupPassword">设置密码（至少 12 位）</label>
      <div class="input-wrap"><input id="setupPassword" type="password" autocomplete="new-password" required>
        <button class="clear-btn" type="button" data-clear="setupPassword" aria-label="清空密码">×</button></div>
      <label for="setupPassword2">再输一次密码</label>
      <div class="input-wrap"><input id="setupPassword2" type="password" autocomplete="new-password" required>
        <button class="clear-btn" type="button" data-clear="setupPassword2" aria-label="清空密码">×</button></div>
      <button class="btn" type="submit" id="setupBtn">保存并生效</button>
      <p class="msg" id="setupMsg"></p>
    </form>
    <p class="small">密码只以哈希形式存入数据库。设置窗口由站长助手限时开启，保存后立即关闭。</p>
  </div>

  <div id="dash" class="hidden">
   <div id="tabData">
    <div class="card">
      <h3>今日数据</h3>
      <div class="grid">
        <div class="metric"><b id="mViews">-</b><span>页面访问</span></div>
        <div class="metric"><b id="mDraws">-</b><span>抽取次数</span></div>
        <div class="metric"><b id="mSubmits">-</b><span>提交邀请码</span></div>
        <div class="metric"><b id="mReports">-</b><span>反馈次数</span></div>
      </div>
      <p class="small" id="weekViews"></p>
    </div>
    <div class="card">
      <h3>池子状态</h3>
      <div class="grid">
        <div class="metric"><b id="mActive">-</b><span>有效邀请码</span></div>
        <div class="metric"><b id="mRemaining">-</b><span>剩余次数</span></div>
        <div class="metric"><b id="mReserved">-</b><span>锁定中</span></div>
        <div class="metric"><b id="mInvalid">-</b><span>已失效</span></div>
        <div class="metric"><b id="mClaimed">-</b><span>累计抽取</span></div>
        <div class="metric"><b id="mWorked">-</b><span>累计兑换</span></div>
        <div class="metric"><b id="mFailed">-</b><span>失效标记</span></div>
        <div class="metric"><b id="mTotal">-</b><span>邀请码总数</span></div>
      </div>
    </div>
    <div class="card">
      <h3>免费额度估算</h3>
      <p class="small" id="quotaText">加载中…</p>
      <div class="bar"><i id="quotaBar" style="width:0%"></i></div>
      <p class="small">Workers 免费版每天 10 万次请求、D1 免费 5GB 存储；当前账号未绑支付方式，不会产生费用。此处为站内事件估算，精确用量以 Cloudflare 控制台为准。</p>
    </div>
   </div>
   <div id="tabCodes" class="hidden">
    <div class="card">
      <h3>邀请码明细 <span class="small" id="codeTotal"></span></h3>
      <div class="search-wrap">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
        <input id="codeSearch" placeholder="搜索邀请码" autocomplete="off">
        <button class="clear-btn" type="button" data-clear="codeSearch" aria-label="清空搜索">×</button>
      </div>
      <div id="codeList"></div>
      <div class="load-more" id="loadMore">上拉加载更多</div>
      <div id="sentinel" style="height:1px"></div>
    </div>
   </div>
  </div>
</div>
<nav class="tabbar" id="tabbar">
  <button type="button" id="tabBtnData" class="active">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/></svg>
    数据</button>
  <button type="button" id="tabBtnCodes">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M3 13h18"/></svg>
    邀请码</button>
</nav>
<script>
const $ = (id) => document.getElementById(id);
async function loadDash() {
  const res = await fetch("/api/admin/stats", { cache: "no-store" });
  if (!res.ok) return false;
  const data = await res.json();
  if (!data.ok) return false;
  $("loginCard").classList.add("hidden");
  $("dash").classList.remove("hidden");
  $("logoutBtn").classList.remove("hidden");
  const t = data.today || {};
  $("mViews").textContent = t.page_view || 0;
  $("mDraws").textContent = t.draw || 0;
  $("mSubmits").textContent = t.submit || 0;
  $("mReports").textContent = t.report || 0;
  $("weekViews").textContent = "近 7 天访问：" +
    (data.week_views.length ? data.week_views.map((d) => d.day.slice(5) + " " + d.n).join(" · ") : "暂无数据");
  const s = data.stats;
  $("mActive").textContent = s.active_codes;
  $("mRemaining").textContent = s.total_remaining;
  $("mReserved").textContent = s.active_reservations;
  $("mInvalid").textContent = s.invalid_codes;
  $("mClaimed").textContent = s.total_claimed;
  $("mWorked").textContent = s.total_worked;
  $("mFailed").textContent = s.total_failed;
  $("mTotal").textContent = s.total_codes;
  const todayReq = (t.page_view || 0) + (t.draw || 0) + (t.submit || 0) + (t.report || 0);
  const quota = data.free_quota.workers_requests_per_day;
  $("quotaText").textContent = "今日站内请求约 " + todayReq + " / " + quota.toLocaleString() +
    " 次（" + (todayReq / quota * 100).toFixed(2) + "%）" +
    (data.db_bytes ? " · 数据库约 " + (data.db_bytes / 1024).toFixed(0) + " KB / 5 GB" : "");
  $("quotaBar").style.width = Math.min(100, todayReq / quota * 100) + "%";
  $("tabbar").classList.add("show");
  loadCodes(true);
  return true;
}
document.querySelectorAll("[data-clear]").forEach((btn) => {
  const input = $(btn.dataset.clear);
  const sync = () => btn.classList.toggle("show", input.value.length > 0);
  input.addEventListener("input", sync);
  btn.addEventListener("click", () => { input.value = ""; sync(); input.focus(); });
  sync();
});
const statusText = { active: "有效", expired: "已过期", disabled: "已失效", exhausted: "已用完" };
let codePage = 0, codeHasMore = true, codeLoading = false, codeQuery = "";
async function loadCodes(reset) {
  if (codeLoading) return;
  if (reset) { codePage = 0; codeHasMore = true; $("codeList").innerHTML = ""; }
  if (!codeHasMore) return;
  codeLoading = true;
  $("loadMore").textContent = "加载中…";
  try {
    const res = await fetch("/api/admin/codes?q=" + encodeURIComponent(codeQuery) +
      "&page=" + (codePage + 1) + "&page_size=20", { cache: "no-store" });
    const data = await res.json();
    if (!data.ok) { $("loadMore").textContent = data.error || "加载失败"; return; }
    codePage = data.page;
    codeHasMore = data.has_more;
    $("codeTotal").textContent = "共 " + data.total + " 个";
    const html = data.codes.map((c) =>
      "<div class='code-item'><div class='code-top'><span class='mono'>" + c.code + "</span>" +
      "<span class='tag tag-" + c.status + "'>" + (statusText[c.status] || c.status) + "</span></div>" +
      "<div class='code-meta'><span>剩余 " + c.remaining + "</span><span>抽取 " + c.claimed +
      "</span><span>兑换 " + c.worked + "</span><span>失效标记 " + c.failed + "</span><span>过期 " +
      (c.expires_at ? new Date(c.expires_at).toLocaleString("zh-CN", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "-") +
      "</span></div></div>"
    ).join("");
    $("codeList").insertAdjacentHTML("beforeend", html);
    if (!data.codes.length && codePage === 1) {
      $("codeList").innerHTML = "<p class='small' style='text-align:center;padding:20px 0'>没有找到邀请码</p>";
    }
    $("loadMore").textContent = codeHasMore ? "上拉加载更多" : "已经到底了";
  } catch {
    $("loadMore").textContent = "网络出错，上拉重试";
  } finally {
    codeLoading = false;
  }
}
new IntersectionObserver((entries) => {
  if (entries[0].isIntersecting && !$("tabCodes").classList.contains("hidden")) loadCodes(false);
}, { rootMargin: "200px" }).observe($("sentinel"));
let searchTimer = null;
$("codeSearch").addEventListener("input", (e) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    codeQuery = e.target.value.trim().toUpperCase();
    loadCodes(true);
  }, 350);
});
function switchTab(codes) {
  $("tabData").classList.toggle("hidden", codes);
  $("tabCodes").classList.toggle("hidden", !codes);
  $("tabBtnData").classList.toggle("active", !codes);
  $("tabBtnCodes").classList.toggle("active", codes);
  window.scrollTo(0, 0);
}
$("tabBtnData").addEventListener("click", () => switchTab(false));
$("tabBtnCodes").addEventListener("click", () => switchTab(true));
loadDash();
$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("loginBtn").disabled = true;
  $("loginMsg").textContent = "";
  try {
    const res = await fetch("/api/admin/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: $("username").value.trim(), password: $("password").value }),
    });
    const data = await res.json();
    if (data.ok) { $("password").value = ""; await loadDash(); }
    else $("loginMsg").textContent = data.error || "登录失败。";
  } catch {
    $("loginMsg").textContent = "网络出错，请重试。";
  } finally {
    $("loginBtn").disabled = false;
  }
});
$("showSetup").addEventListener("click", (e) => {
  e.preventDefault();
  $("loginCard").classList.add("hidden");
  $("setupCard").classList.remove("hidden");
});
$("setupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if ($("setupPassword").value !== $("setupPassword2").value) {
    $("setupMsg").textContent = "两次输入的密码不一致。";
    return;
  }
  $("setupBtn").disabled = true;
  $("setupMsg").textContent = "";
  try {
    const res = await fetch("/api/admin/setup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        username: $("setupUsername").value.trim(),
        password: $("setupPassword").value,
      }),
    });
    const data = await res.json();
    if (data.ok) {
      $("setupCard").classList.add("hidden");
      $("loginCard").classList.remove("hidden");
      $("username").value = $("setupUsername").value.trim();
      $("loginMsg").style.color = "#1f9d3a";
      $("loginMsg").textContent = "设置成功，用新账号密码登录。";
    } else {
      $("setupMsg").textContent = data.error || "设置失败。";
    }
  } catch {
    $("setupMsg").textContent = "网络出错，请重试。";
  } finally {
    $("setupBtn").disabled = false;
  }
});
$("logoutBtn").addEventListener("click", async () => {
  await fetch("/api/admin/logout", { method: "POST" });
  location.reload();
});
</script>
</body>
</html>`;
}

export function renderPage(env = {}) {
  const siteKey = env.TURNSTILE_SITE_KEY || "";
  const turnstileWidget = siteKey
    ? `<div class="cf-turnstile" data-sitekey="${escapeHtml(siteKey)}"></div>
       <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`
    : "";
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Muse 邀请码共享池</title>
<meta name="description" content="免费领取和分享 Muse 邀请码的独立社区互助池。">
<meta name="theme-color" content="#3370ff">
<style>
  /* 设计参考字节跳动 Arco Design Mobile：克制简洁、手指友好、大触控区 */
  :root{
    color-scheme:light;
    --primary:#3370ff; --primary-dark:#245bdb; --primary-light:#eaf1ff;
    --violet:#7c5cff; --success:#34c724; --danger:#f54a45; --warning:#ff8800;
    --text-1:#1f2329; --text-2:#646a73; --text-3:#8f959e; --text-4:#bbbfc4;
    --bg:#f2f4f7; --card:#fff; --fill:#f7f8fa; --border:#eef0f2; --divider:#f0f1f3;
    --radius:14px; --nav-h:48px; --tab-h:54px;
    --shadow:0 2px 12px rgba(31,35,41,.045);
  }
  @media (prefers-color-scheme:dark){
    :root{ color-scheme:dark;
      --primary:#3c7eff; --primary-light:#1c2b4a;
      --text-1:#f2f3f5; --text-2:#c9cdd4; --text-3:#86909c; --text-4:#4e5969;
      --bg:#141416; --card:#1f1f22; --fill:#28282d; --border:#2a2a2e; --divider:#2a2a2e;
      --shadow:none;
    }
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html{scroll-behavior:smooth}
  body{margin:0;background:var(--bg);color:var(--text-1);
    font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
    font-size:15px;line-height:1.55;-webkit-font-smoothing:antialiased}
  .app{max-width:480px;margin:0 auto;min-height:100dvh;background:var(--bg);position:relative}
  @media (min-width:520px){.app{box-shadow:0 0 32px rgba(29,33,41,.12)}}

  /* 顶部导航栏（NavBar） */
  .navbar{position:sticky;top:0;z-index:20;height:calc(var(--nav-h) + env(safe-area-inset-top));
    padding-top:env(safe-area-inset-top);display:flex;align-items:center;gap:10px;padding-left:16px;padding-right:16px;
    background:color-mix(in srgb,var(--card) 88%,transparent);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
    border-bottom:1px solid var(--divider)}
  .logo{width:32px;height:32px;border-radius:9px;flex:none;display:grid;place-items:center;color:#fff;
    font-weight:800;font-size:17px;background:linear-gradient(135deg,var(--primary),var(--violet))}
  .navbar h1{font-size:17px;font-weight:600;margin:0;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .nav-share{border:0;background:var(--primary-light);color:var(--primary);font-size:13px;font-weight:600;
    padding:7px 14px;border-radius:999px;cursor:pointer;min-height:32px}
  .nav-share:active{transform:scale(.96)}

  main{padding:10px 12px calc(var(--tab-h) + env(safe-area-inset-bottom) + 28px)}

  /* 头部数据卡 */
  .hero{border-radius:var(--radius);padding:14px 16px 12px;background:var(--card);
    box-shadow:var(--shadow)}
  .hero h2{margin:0;font-size:17px;font-weight:600;display:flex;align-items:center;gap:8px}
  .hero h2::before{content:"";width:4px;height:16px;border-radius:2px;background:var(--primary)}
  .hero p{margin:3px 0 0 12px;font-size:12.5px;color:var(--text-3)}
  .stats{display:flex;margin-top:12px;background:var(--fill);border-radius:10px;padding:10px 0}
  .stat{flex:1;text-align:center}
  .stat + .stat{border-left:1px solid var(--divider)}
  .stat b{display:block;font-size:19px;font-weight:700;line-height:1.2;color:var(--primary);
    font-variant-numeric:tabular-nums}
  .stat span{font-size:11.5px;color:var(--text-3)}
  .stat b.bump{animation:bump .35s ease}
  @keyframes bump{40%{transform:scale(1.18)}}
  .skeleton b{color:transparent;border-radius:6px;background:var(--border);
    animation:pulse 1.2s ease-in-out infinite}
  @keyframes pulse{50%{opacity:.45}}

  /* 通知栏（NoticeBar） */
  .notice{display:flex;gap:7px;align-items:flex-start;margin-top:10px;padding:9px 12px;border-radius:10px;
    background:#fff8ec;color:#8a5a00;font-size:12.5px;line-height:1.5}
  @media (prefers-color-scheme:dark){.notice{background:#3a2c14;color:#ffcf8a}
    .ticket{border-color:#3a3a40}}
  .notice svg{flex:none;margin-top:2px}

  .card{background:var(--card);border-radius:var(--radius);box-shadow:var(--shadow);
    padding:14px 16px;margin-top:10px}
  .card h3{margin:0 0 4px;font-size:16px;font-weight:600}
  .card .desc{margin:0 0 10px;font-size:12.5px;color:var(--text-3)}

  /* 票券式邀请码 */
  .ticket{border:1.5px dashed #d7dbe0;border-radius:12px;padding:12px 12px 10px;text-align:center;
    background:var(--fill);position:relative;transition:border-color .25s}
  .ticket.has-code{border-color:var(--primary);background:var(--primary-light)}
  .ticket .label{font-size:12px;color:var(--text-3);letter-spacing:.12em}
  .ticket .code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    font-size:clamp(28px,8.5vw,34px);font-weight:700;letter-spacing:.22em;text-indent:.22em;
    line-height:1.3;margin:4px 0 2px;color:var(--text-1);user-select:all}
  .ticket:not(.has-code) .code{color:var(--text-4)}
  .ticket .remain{font-size:12px;color:var(--text-3);min-height:18px}
  .ticket.pop{animation:pop .35s ease}
  @keyframes pop{40%{transform:scale(1.025)}}

  /* 按钮：大触控区、胶囊形（抖音/头条式主按钮） */
  .btn{display:flex;align-items:center;justify-content:center;gap:8px;width:100%;min-height:46px;
    border:0;border-radius:8px;font-size:15.5px;font-weight:600;cursor:pointer;
    transition:transform .12s,opacity .12s;font-family:inherit}
  .btn:active{transform:scale(.975)}
  .btn:disabled{opacity:.45;cursor:not-allowed;transform:none}
  .btn-primary{background:var(--primary);color:#fff;margin-top:12px}
  .btn-primary:active{background:var(--primary-dark)}
  .btn-ghost{background:var(--fill);color:var(--text-1)}
  .spinner{width:18px;height:18px;border-radius:50%;border:2.5px solid rgba(255,255,255,.35);
    border-top-color:#fff;animation:spin .7s linear infinite}
  @keyframes spin{to{transform:rotate(360deg)}}

  .feedback{margin-top:14px;display:none}
  .feedback.show{display:block;animation:fadeUp .3s ease}
  @keyframes fadeUp{from{opacity:0;transform:translateY(6px)}}
  .feedback p{margin:0 0 8px;font-size:12.5px;color:var(--text-3);text-align:center}
  .feedback .row{display:flex;gap:8px;background:var(--fill);border-radius:10px;padding:4px}
  .btn-ok,.btn-bad{flex:1;min-height:40px;font-size:14px;border-radius:7px;background:transparent}
  .btn-ok{color:#1f9d3a}
  .btn-bad{color:var(--danger)}
  .btn-ok:active{background:#e6f7ea}
  .btn-bad:active{background:#ffece8}
  .btn-ok.done{background:#e6f7ea;box-shadow:inset 0 0 0 1px #9fe3ae}
  .btn-bad.done{background:#ffece8;box-shadow:inset 0 0 0 1px #ffb3ad}
  @media (prefers-color-scheme:dark){
    .btn-ok:active,.btn-ok.done{background:#17301d}
    .btn-bad:active,.btn-bad.done{background:#3d1d1d}
  }
  .lock-actions{display:none;margin-top:12px}
  .lock-actions.show{display:block;animation:fadeUp .3s ease}
  .lock-actions .btn{margin-top:0}
  .lock-progress{height:3px;border-radius:2px;background:var(--fill);margin-top:10px;overflow:hidden}
  .lock-progress i{display:block;height:100%;border-radius:2px;background:var(--primary);
    transition:width .25s linear}
  .countdown-pill{display:none;position:absolute;top:10px;right:10px;align-items:center;gap:4px;
    background:rgba(51,112,255,.10);color:var(--primary);font-size:11.5px;font-weight:600;
    padding:3px 9px;border-radius:999px;font-variant-numeric:tabular-nums}
  .countdown-pill.show{display:inline-flex}
  .countdown-pill::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--primary);
    animation:pulse 1.2s ease-in-out infinite}
  .msg{font-size:13px;color:var(--text-2);text-align:center;margin:12px 0 0;min-height:20px}
  .msg:empty{margin:0;min-height:0}

  /* 列表项（Cell） */
  .cells{background:var(--card);border-radius:var(--radius);box-shadow:var(--shadow);
    margin-top:10px;overflow:hidden}
  .cells-title{padding:13px 16px 4px;font-size:15.5px;font-weight:600}
  .cell{display:flex;gap:11px;padding:11px 16px;align-items:flex-start}
  .cell{position:relative}
  .cell + .cell::before{content:"";position:absolute;top:0;left:44px;right:0;height:1px;background:var(--divider)}
  .cell .num{flex:none;width:22px;height:22px;border-radius:50%;background:var(--primary-light);
    color:var(--primary);font-size:12px;font-weight:700;display:grid;place-items:center;margin-top:1px}
  .cell .body{flex:1;font-size:14px;color:var(--text-2)}
  .cell .body b{color:var(--text-1)}
  .cell .dot{flex:none;width:6px;height:6px;border-radius:50%;background:var(--text-4);margin-top:8px}

  /* 表单（Cell 式输入组） */
  .form-group{background:var(--card);border-radius:var(--radius);box-shadow:var(--shadow);
    margin-top:10px;overflow:hidden}
  .field{display:flex;align-items:center;gap:12px;padding:6px 16px;min-height:58px}
  .field{position:relative}
  .field + .field::before{content:"";position:absolute;top:0;left:16px;right:0;height:1px;background:var(--divider)}
  .field label{flex:none;width:76px;font-size:15px;font-weight:500}
  .field input{flex:1;min-width:0;border:0;outline:0;background:transparent;color:var(--text-1);
    font-size:16px;font-family:inherit;padding:10px 0}
  .field input::placeholder{color:var(--text-4)}
  .field input[name="code"]{text-transform:uppercase;letter-spacing:.18em;font-weight:600;
    font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .counter{flex:none;font-size:12px;color:var(--text-4);font-variant-numeric:tabular-nums}
  .stepper{display:flex;align-items:center;gap:4px;margin-left:auto}
  .stepper button{width:34px;height:34px;border-radius:50%;border:0;background:var(--fill);
    color:var(--text-1);font-size:18px;line-height:1;cursor:pointer;display:grid;place-items:center}
  .stepper button:active{transform:scale(.92)}
  .stepper button:disabled{opacity:.35}
  .stepper input{width:44px;text-align:center;font-weight:600;font-variant-numeric:tabular-nums}
  .helper{font-size:12px;color:var(--text-3);margin:10px 4px 0;line-height:1.6}
  .shake{animation:shake .35s ease}
  @keyframes shake{20%,60%{transform:translateX(-5px)}40%,80%{transform:translateX(5px)}}
  .cf-turnstile{margin-top:12px;display:flex;justify-content:center}

  .panel{display:none}
  .panel.active{display:block;animation:fadeUp .25s ease}

  /* 底部标签栏（TabBar） */
  .tabbar{position:fixed;left:50%;transform:translateX(-50%);bottom:0;z-index:20;width:100%;max-width:480px;
    display:flex;background:color-mix(in srgb,var(--card) 92%,transparent);
    backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
    border-top:1px solid var(--divider);padding-bottom:env(safe-area-inset-bottom)}
  .tab{flex:1;border:0;background:none;cursor:pointer;font-family:inherit;
    height:var(--tab-h);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;
    color:var(--text-3);font-size:11px;font-weight:500}
  .tab svg{width:23px;height:23px}
  .tab.active{color:var(--primary)}
  .tab:active{transform:scale(.94)}

  /* 功能菜单行：次要功能收进一行，点击弹底部抽屉，减少滚动 */
  .menu-row{display:flex;align-items:center;gap:12px;width:100%;padding:13px 16px;
    background:none;border:0;cursor:pointer;font-family:inherit;text-align:left;color:var(--text-1)}
  .menu-row{position:relative}
  .menu-row + .menu-row::before{content:"";position:absolute;top:0;left:60px;right:0;height:1px;background:var(--divider)}
  .menu-row:active{background:var(--fill)}
  .menu-icon{flex:none;width:32px;height:32px;border-radius:8px;display:grid;place-items:center}
  .menu-icon svg{width:18px;height:18px}
  .mi-red{background:#ffece8;color:#f54a45}
  .mi-gray{background:var(--fill);color:var(--text-2)}
  .mi-blue{background:var(--primary-light);color:var(--primary)}
  .menu-row .mt{flex:1;font-size:14.5px;font-weight:500}
  .menu-row .mh{font-size:12.5px;color:var(--text-3)}
  .menu-row .chev{flex:none;color:var(--text-4);font-size:16px;line-height:1}
  @media (prefers-color-scheme:dark){.mi-red{background:#3d1d1d}}

  /* 底部弹层（Bottom Sheet） */
  .sheet-mask{position:fixed;inset:0;z-index:40;background:rgba(31,35,41,.45);
    opacity:0;pointer-events:none;transition:opacity .25s}
  .sheet-mask.show{opacity:1;pointer-events:auto}
  .sheet{position:fixed;left:50%;bottom:0;z-index:41;width:100%;max-width:480px;
    background:var(--card);border-radius:16px 16px 0 0;
    padding:8px 16px calc(18px + env(safe-area-inset-bottom));
    transform:translate(-50%,105%);transition:transform .32s cubic-bezier(.32,.72,.24,1);
    max-height:82dvh;overflow-y:auto;overscroll-behavior:contain}
  .sheet.show{transform:translate(-50%,0)}
  .sheet-handle{width:36px;height:4px;border-radius:2px;background:var(--border);margin:4px auto 10px}
  .sheet-head{display:flex;align-items:center;margin-bottom:6px}
  .sheet-head h3{flex:1;margin:0;font-size:16px;font-weight:600}
  .sheet-close{flex:none;width:30px;height:30px;border:0;border-radius:50%;background:var(--fill);
    color:var(--text-2);font-size:15px;cursor:pointer;display:grid;place-items:center}
  .sheet .desc{font-size:12.5px;color:var(--text-3);margin:0 0 12px}
  .sheet .cell{padding-left:0;padding-right:0}

  /* Toast */
  .toast{position:fixed;left:50%;bottom:calc(var(--tab-h) + env(safe-area-inset-bottom) + 22px);z-index:30;
    transform:translate(-50%,16px);background:rgba(29,33,41,.92);color:#fff;font-size:14px;
    padding:11px 20px;border-radius:999px;opacity:0;pointer-events:none;transition:.25s;
    max-width:calc(100vw - 48px);text-align:center;box-shadow:0 8px 24px rgba(0,0,0,.2)}
  .toast.show{opacity:1;transform:translate(-50%,0)}

  .invalid-head{display:flex;align-items:center;gap:8px}
  .badge{background:var(--fill);color:var(--text-2);font-size:12px;font-weight:600;
    padding:2px 10px;border-radius:999px}
  .invalid-row{display:flex;align-items:center;gap:10px;padding:11px 16px}
  .invalid-row{position:relative}
  .invalid-row + .invalid-row::before{content:"";position:absolute;top:0;left:16px;right:0;height:1px;background:var(--divider)}
  .invalid-row .mcode{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    font-weight:700;letter-spacing:.14em;color:var(--text-3);text-decoration:line-through}
  .tag{margin-left:auto;flex:none;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px}
  .tag-expired{background:#fff1e5;color:#b25e09}
  .tag-disabled{background:#ffece8;color:#cb272d}
  .tag-exhausted{background:var(--fill);color:var(--text-3)}
  @media (prefers-color-scheme:dark){
    .tag-expired{background:#3a2c14;color:#ffcf8a}
    .tag-disabled{background:#3d1d1d;color:#ff9a9e}
  }
  .empty{padding:14px 16px;text-align:center;color:var(--text-4);font-size:13px}
  .report-row{display:flex;gap:10px}
  .report-row input{flex:1;min-width:0;border:1px solid transparent;border-radius:8px;
    background:var(--fill);color:var(--text-1);font-size:16px;padding:0 14px;min-height:44px;
    text-transform:uppercase;letter-spacing:.16em;font-weight:600;outline:0;
    font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .report-row input:focus{border-color:var(--danger)}
  .report-row .btn{width:auto;flex:none;padding:0 20px;min-height:44px;font-size:14.5px;
    background:#ffece8;border:0;color:var(--danger)}
  @media (prefers-color-scheme:dark){.report-row .btn{background:#3d1d1d}}
  footer{text-align:center;font-size:12px;color:var(--text-4);margin-top:22px;line-height:1.8}
  footer a{color:var(--text-3)}
  @media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style>
</head>
<body>
<div class="app">
  <header class="navbar">
    <div class="logo">M</div>
    <h1>Muse 邀请码共享池</h1>
    <button class="nav-share" id="shareBtn" type="button">分享本站</button>
  </header>

  <main>
    <div class="hero">
      <h2>免费领取邀请码</h2>
      <p>有多的也留一个给下一位 · 互惠分享，兑换成功双方得奖励</p>
      <div class="stats skeleton" id="stats">
        <div class="stat"><b id="statActive">0</b><span>有效邀请码</span></div>
        <div class="stat"><b id="statRemaining">0</b><span>合计剩余次数</span></div>
        <div class="stat"><b id="statInvalid">0</b><span>已失效</span></div>
        <div class="stat"><b id="statWorked">0</b><span>已成功兑换</span></div>
      </div>
    </div>

    <div class="notice">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>
      <div>抽到码后<strong>先保存再加入 Muse</strong>，并在加入后 <strong>48 小时内</strong>手动填码兑换，只打开加入链接不算兑换。池中邀请码入池 <strong>48 小时后自动失效</strong>，保证池子里都是新鲜的码。</div>
    </div>

    <!-- 领码 -->
    <section class="panel active" id="panel-draw">
      <div class="card">
        <h3>领取邀请码</h3>
        <p class="desc">抽到后锁定 2 分钟，同一名额不会发给两个人；超时未兑换自动释放。</p>
        <div class="ticket" id="ticket">
          <span class="countdown-pill" id="countdownPill">02:00 后可抽取</span>
          <div class="label">INVITE CODE</div>
          <div class="code" id="drawnCode">------</div>
          <div class="remain" id="codeRemain">点下方按钮抽取</div>
        </div>
        <button class="btn btn-primary" id="drawBtn" type="button">抽一个邀请码</button>
        <div class="lock-actions" id="lockActions">
          <button class="btn btn-primary" id="usedBtn" type="button">码已使用，再抽一个</button>
          <div class="lock-progress"><i id="lockBar" style="width:100%"></i></div>
        </div>
        <button class="btn btn-ghost" id="copyBtn" type="button" disabled style="margin-top:10px">一键复制邀请码</button>
        <p class="msg" id="drawMsg"></p>
      </div>

      <div class="cells">
        <button class="menu-row" data-sheet="sheet-report" type="button">
          <span class="menu-icon mi-red"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg></span>
          <span class="mt">报告失效邀请码</span>
          <span class="mh">码用不了？</span><span class="chev">›</span>
        </button>
        <button class="menu-row" data-sheet="sheet-invalid" type="button">
          <span class="menu-icon mi-gray"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="m5.5 5.5 13 13"/></svg></span>
          <span class="mt">失效列表</span>
          <span class="badge" id="invalidBadge">0 个</span><span class="chev">›</span>
        </button>
        <button class="menu-row" data-sheet="sheet-steps" type="button">
          <span class="menu-icon mi-blue"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V4H6.5A2.5 2.5 0 0 0 4 6.5v13z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/></svg></span>
          <span class="mt">三步兑换</span>
          <span class="mh">48 小时内</span><span class="chev">›</span>
        </button>
      </div>

      <div class="sheet-mask" id="sheetMask"></div>
      <div class="sheet" id="sheet-report" role="dialog" aria-label="报告失效邀请码">
        <div class="sheet-handle"></div>
        <div class="sheet-head"><h3>报告失效邀请码</h3><button class="sheet-close" data-close type="button">✕</button></div>
        <p class="desc">发现池子里的码用不了？填进来报告，被标记失效 3 次后自动移入失效列表。</p>
        <div class="report-row">
          <input id="reportInput" maxlength="6" placeholder="6 位邀请码" autocomplete="off"
            autocapitalize="characters" spellcheck="false" enterkeyhint="send">
          <button class="btn" id="reportCodeBtn" type="button">报告失效</button>
        </div>
        <p class="msg" id="reportCodeMsg"></p>
      </div>
      <div class="sheet" id="sheet-invalid" role="dialog" aria-label="失效列表">
        <div class="sheet-handle"></div>
        <div class="sheet-head"><h3>失效列表</h3><button class="sheet-close" data-close type="button">✕</button></div>
        <p class="desc">超过 48 小时过期、多次被标记失效或次数用完的码会移到这里。</p>
        <div id="invalidList"><div class="empty">正在加载…</div></div>
      </div>
      <div class="sheet" id="sheet-steps" role="dialog" aria-label="三步兑换">
        <div class="sheet-handle"></div>
        <div class="sheet-head"><h3>三步兑换</h3><button class="sheet-close" data-close type="button">✕</button></div>
        <div class="cell"><div class="num">1</div><div class="body"><b>先保存邀请码</b>，再加入 Muse，48 小时倒计时从账号创建开始</div></div>
        <div class="cell"><div class="num">2</div><div class="body">手机 App：<b>设置 &gt; Redeem referral code</b>，手动填码确认</div></div>
        <div class="cell"><div class="num">3</div><div class="body">网页版：<b>Settings &gt; General &gt; Usage &gt; Redeem invite code</b></div></div>
      </div>
    </section>

    <!-- 分享 -->
    <section class="panel" id="panel-share">
      <form id="submitForm" novalidate>
        <div class="form-group" id="formGroup">
          <div class="field">
            <label for="codeInput">邀请码</label>
            <input id="codeInput" name="code" maxlength="6" placeholder="6 位邀请码"
              autocomplete="off" autocapitalize="characters" spellcheck="false" enterkeyhint="next">
            <span class="counter" id="codeCounter">0/6</span>
          </div>
          <div class="field">
            <label>剩余次数</label>
            <div class="stepper">
              <button type="button" id="minusBtn" aria-label="减少">−</button>
              <input name="remaining" id="remainingInput" type="number" inputmode="numeric"
                min="1" max="30" step="1" value="3" enterkeyhint="done">
              <button type="button" id="plusBtn" aria-label="增加">＋</button>
            </div>
          </div>
        </div>
        ${turnstileWidget}
        <button class="btn btn-primary" id="submitBtn" type="submit">提交到池子</button>
        <p class="msg" id="submitMsg"></p>
        <p class="helper">只提交你本人有权公开分享的邀请码，并如实填写剩余次数。有人兑换成功时，你也会获得相应奖励。次数变化后可重新提交同一邀请码更新。</p>
      </form>

      <div class="cells">
        <div class="cells-title">分享说明</div>
        <div class="cell"><div class="dot"></div><div class="body">提交后立即进入池子，按被领取次数轮换发放</div></div>
        <div class="cell"><div class="dot"></div><div class="body">兑换成功反馈会自动扣减剩余次数，用完自动下架</div></div>
        <div class="cell"><div class="dot"></div><div class="body">邀请码入池 <b>48 小时后自动失效</b>并移入失效列表，重新提交可刷新有效期</div></div>
        <div class="cell"><div class="dot"></div><div class="body">被标记失效 3 次后自动移入失效列表，重新提交可恢复</div></div>
      </div>
    </section>

    <!-- 说明 -->
    <section class="panel" id="panel-guide">
      <div class="cells" style="margin-top:0">
        <div class="cells-title">如何兑换</div>
        <div class="cell"><div class="num">1</div><div class="body"><b>先保存邀请码</b>，再加入 Muse。48 小时倒计时从账号创建那一刻开始。</div></div>
        <div class="cell"><div class="num">2</div><div class="body">新用户必须在加入后 <b>48 小时内</b>手动填码兑换，只打开加入链接不算兑换。</div></div>
        <div class="cell"><div class="num">3</div><div class="body">手机 App：<b>设置 &gt; Redeem referral code</b>，手动输入邀请码并确认。</div></div>
        <div class="cell"><div class="num">4</div><div class="body">网页版：<b>Settings &gt; General &gt; Usage &gt; Redeem invite code</b>，手动输入并确认。</div></div>
        <div class="cell"><div class="num">5</div><div class="body">一个账号只能兑换一次，超过 48 小时兑换入口会消失。奖励及条款以 Muse 邀请/兑换页面显示为准。</div></div>
      </div>

      <div class="cells">
        <div class="cells-title">披露与提醒</div>
        <div class="cell"><div class="dot"></div><div class="body">这是独立社区项目，与 Meta 无关，Meta 和 Muse 是其各自所有者的名称。</div></div>
        <div class="cell"><div class="dot"></div><div class="body">邀请码完全免费，<b>请勿付费买码</b>，也不要向任何人提供密码或验证码。</div></div>
        <div class="cell"><div class="dot"></div><div class="body">你兑换成功时，分享邀请码的人也会获得相应奖励，属于互惠分享。</div></div>
        <div class="cell"><div class="dot"></div><div class="body">本站没有账号系统，不收集个人信息；防刷只保存 IP 的哈希值。</div></div>
        <div class="cell"><div class="dot"></div><div class="body">邀请码不能绕过地区可用性限制，剩余次数以 Muse 邀请页显示为准。</div></div>
      </div>
    </section>

    <footer>
      独立社区项目 · 与 Meta 无关<br>
      <a href="https://github.com/HTMLzf/muse-invite-pool" target="_blank" rel="noopener">开源代码 GitHub</a>
    </footer>
  </main>

  <nav class="tabbar" role="tablist">
    <button class="tab active" data-panel="panel-draw" role="tab" aria-selected="true" type="button">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9V7a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v2a3 3 0 0 0 0 6v2a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-2a3 3 0 0 0 0-6z"/><path d="M13 5v2M13 11v2M13 17v2"/></svg>
      领邀请码
    </button>
    <button class="tab" data-panel="panel-share" role="tab" aria-selected="false" type="button">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/></svg>
      分享邀请码
    </button>
    <button class="tab" data-panel="panel-guide" role="tab" aria-selected="false" type="button">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V4H6.5A2.5 2.5 0 0 0 4 6.5v13z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/></svg>
      兑换说明
    </button>
  </nav>
  <div class="toast" id="toast"></div>
</div>

<script>
let currentCode = "";
let currentToken = "";
const $ = (id) => document.getElementById(id);
const buzz = (ms) => { try { navigator.vibrate && navigator.vibrate(ms); } catch {} };

let toastTimer;
function toast(text) {
  const el = $("toast");
  el.textContent = text;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

/* 底部标签切换 */
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => {
      t.classList.toggle("active", t === tab);
      t.setAttribute("aria-selected", t === tab ? "true" : "false");
    });
    document.querySelectorAll(".panel").forEach((p) =>
      p.classList.toggle("active", p.id === tab.dataset.panel));
    window.scrollTo({ top: 0, behavior: "smooth" });
    buzz(8);
  });
});

/* 底部弹层 */
function closeSheets() {
  document.querySelectorAll(".sheet").forEach((el) => el.classList.remove("show"));
  $("sheetMask").classList.remove("show");
}
document.querySelectorAll("[data-sheet]").forEach((row) => {
  row.addEventListener("click", () => {
    closeSheets();
    $(row.dataset.sheet).classList.add("show");
    $("sheetMask").classList.add("show");
    buzz(8);
  });
});
$("sheetMask").addEventListener("click", closeSheets);
document.querySelectorAll("[data-close]").forEach((btn) =>
  btn.addEventListener("click", closeSheets));

/* 分享本站 */
$("shareBtn").addEventListener("click", async () => {
  const shareData = { title: "Muse 邀请码共享池", text: "免费领取 Muse 邀请码，有多的也留一个给下一位", url: location.href };
  try {
    if (navigator.share) { await navigator.share(shareData); return; }
    throw new Error("no-share");
  } catch (err) {
    if (err && err.name === "AbortError") return;
    try { await navigator.clipboard.writeText(location.href); toast("链接已复制，去分享吧"); }
    catch { toast("复制失败，请手动复制地址栏链接"); }
  }
});

async function loadStats() {
  try {
    const res = await fetch("/api/stats", { cache: "no-store" });
    const data = await res.json();
    if (data.ok) {
      const setStat = (id, value) => {
        const el = $(id);
        if (el.textContent !== String(value)) {
          el.textContent = value;
          el.classList.remove("bump"); void el.offsetWidth; el.classList.add("bump");
        }
      };
      setStat("statActive", data.stats.active_codes);
      setStat("statRemaining", data.stats.total_remaining);
      setStat("statInvalid", data.stats.invalid_codes);
      setStat("statWorked", data.stats.total_worked);
      $("invalidBadge").textContent = data.stats.invalid_codes + " 个";
    }
  } catch { /* 保持占位 */ }
  $("stats").classList.remove("skeleton");
}
loadStats();

async function loadInvalid() {
  try {
    const res = await fetch("/api/invalid", { cache: "no-store" });
    const data = await res.json();
    const list = $("invalidList");
    if (!data.ok || !data.invalid.length) {
      list.innerHTML = '<div class="empty">暂无失效邀请码，池子很新鲜 ✨</div>';
      return;
    }
    list.innerHTML = data.invalid.map((item) =>
      '<div class="invalid-row"><span class="mcode">' + item.code + '</span>' +
      '<span class="tag tag-' + item.status + '">' + item.reason + '</span></div>'
    ).join("");
  } catch {
    $("invalidList").innerHTML = '<div class="empty">加载失败，下拉刷新试试</div>';
  }
}
loadInvalid();

function setLoading(btn, loading, text) {
  btn.disabled = loading;
  btn.innerHTML = loading ? '<span class="spinner"></span>' + text : text;
}

/* 锁定状态：抽码后锁定 2 分钟，倒计时用时间戳差计算，
   定时器只更新文案不阻塞页面；切后台/刷新后按剩余时间恢复。 */
const LOCK_KEY = "pool_lock_v1";
let holdUntil = 0;
let lockTimer = null;

function fmtCountdown(ms) {
  const total = Math.max(0, Math.ceil(ms / 1000));
  const m = String(Math.floor(total / 60)).padStart(2, "0");
  const sec = String(total % 60).padStart(2, "0");
  return m + ":" + sec;
}

function renderLock() {
  const left = holdUntil - Date.now();
  if (left <= 0) { endLock(true); return; }
  $("countdownPill").textContent = fmtCountdown(left) + " 后可抽取";
  $("lockBar").style.width = Math.min(100, (left / (2 * 60 * 1000)) * 100) + "%";
}

function startLock(code, token, until) {
  currentCode = code;
  currentToken = token || "";
  holdUntil = until;
  try {
    localStorage.setItem(LOCK_KEY, JSON.stringify({ code, token: currentToken, holdUntil }));
  } catch {}
  $("drawnCode").textContent = code;
  $("codeRemain").textContent = "已锁定 2 分钟，请尽快兑换 · 点「码已使用」可立即再抽";
  const ticket = $("ticket");
  ticket.classList.add("has-code");
  ticket.classList.remove("pop"); void ticket.offsetWidth; ticket.classList.add("pop");
  $("copyBtn").disabled = false;
  $("drawBtn").style.display = "none";
  $("lockActions").classList.add("show");
  $("countdownPill").classList.add("show");
  $("usedBtn").disabled = false;
  clearInterval(lockTimer);
  renderLock();
  lockTimer = setInterval(renderLock, 250);
}

function endLock(expired) {
  clearInterval(lockTimer);
  lockTimer = null;
  holdUntil = 0;
  try { localStorage.removeItem(LOCK_KEY); } catch {}
  $("lockActions").classList.remove("show");
  $("countdownPill").classList.remove("show");
  $("drawBtn").style.display = "";
  $("drawBtn").disabled = false;
  $("drawBtn").textContent = "抽一个邀请码";
  if (expired) {
    $("codeRemain").textContent = "锁定已结束，名额已释放，可重新抽取";
    toast("锁定结束，可重新抽取");
    loadStats();
  }
}

async function drawCode() {
  const btn = $("drawBtn");
  setLoading(btn, true, "正在抽取…");
  $("drawMsg").textContent = "";
  try {
    const res = await fetch("/api/draw");
    const data = await res.json();
    if (!data.ok) {
      toast(data.error || "抽取失败");
      $("drawMsg").textContent = data.error || "抽取失败，请稍后再试。";
      btn.textContent = "抽一个邀请码";
      return false;
    }
    startLock(data.code, data.token, Date.parse(data.hold_until) || Date.now() + 2 * 60 * 1000);
    toast("已抽取并锁定 2 分钟，请尽快兑换");
    buzz(15);
    loadStats();
    return true;
  } catch {
    toast("网络出错，请重试");
    btn.textContent = "抽一个邀请码";
    return false;
  } finally {
    btn.disabled = false;
    if (btn.querySelector(".spinner")) btn.textContent = "抽一个邀请码";
  }
}
$("drawBtn").addEventListener("click", drawCode);

/* 码已使用：此号立刻标记失效，立即自动抽下一个 */
$("usedBtn").addEventListener("click", async () => {
  if (!currentCode) return;
  const btn = $("usedBtn");
  btn.disabled = true;
  btn.textContent = "处理中…";
  try {
    const res = await fetch("/api/report", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: currentCode, result: "worked", consume_all: true, token: currentToken }),
    });
    const data = await res.json();
    if (!data.ok) {
      toast(data.error || "处理失败，请重试");
      btn.disabled = false;
      btn.textContent = "码已使用，再抽一个";
      return;
    }
    toast("已标记失效，正在抽下一个");
    buzz(12);
    endLock(false);
    loadStats();
    loadInvalid();
    await drawCode();
  } catch {
    toast("网络出错，请重试");
    btn.disabled = false;
    btn.textContent = "码已使用，再抽一个";
  }
});

$("copyBtn").addEventListener("click", async () => {
  if (!currentCode) return;
  try {
    await navigator.clipboard.writeText(currentCode);
    toast("已复制 " + currentCode);
    $("copyBtn").textContent = "✓ 已复制";
    setTimeout(() => { $("copyBtn").textContent = "一键复制邀请码"; }, 2000);
    buzz(10);
  } catch {
    toast("复制失败，请长按邀请码手动复制");
  }
});

/* 刷新恢复锁定状态 */
try {
  const saved = JSON.parse(localStorage.getItem(LOCK_KEY) || "null");
  if (saved && saved.code && saved.holdUntil > Date.now()) {
    startLock(saved.code, saved.token, saved.holdUntil);
  } else if (saved) {
    localStorage.removeItem(LOCK_KEY);
  }
} catch {}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && holdUntil) renderLock();
});

$("reportInput").addEventListener("input", (e) => {
  e.target.value = e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6);
});
$("reportCodeBtn").addEventListener("click", async () => {
  const code = $("reportInput").value.trim().toUpperCase();
  if (!/^[A-Z0-9]{6}$/.test(code)) { toast("请输入 6 位邀请码"); $("reportInput").focus(); return; }
  const btn = $("reportCodeBtn");
  btn.disabled = true;
  try {
    const res = await fetch("/api/report", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code, result: "failed" }),
    });
    const data = await res.json();
    if (data.ok) {
      $("reportCodeMsg").textContent = data.status === "disabled"
        ? "已收到，这个码已被标记失效并移入失效列表。"
        : "已记录失效标记（" + data.failed + "/" + data.failed_limit + "），满 3 次自动失效。";
      toast("报告成功");
      $("reportInput").value = "";
      buzz(12);
      loadStats();
      loadInvalid();
    } else {
      $("reportCodeMsg").textContent = data.error || "报告失败。";
      toast(data.error || "报告失败");
    }
  } catch {
    toast("网络出错，请重试");
  } finally {
    btn.disabled = false;
  }
});

/* 分享表单：自动大写 + 计数 + 步进器 */
const codeInput = $("codeInput");
codeInput.addEventListener("input", () => {
  codeInput.value = codeInput.value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6);
  $("codeCounter").textContent = codeInput.value.length + "/6";
});
const remainingInput = $("remainingInput");
function clampRemaining() {
  let v = parseInt(remainingInput.value, 10);
  if (Number.isNaN(v)) v = 1;
  v = Math.min(30, Math.max(1, v));
  remainingInput.value = v;
  $("minusBtn").disabled = v <= 1;
  $("plusBtn").disabled = v >= 30;
  return v;
}
$("minusBtn").addEventListener("click", () => { remainingInput.value = clampRemaining() - 1; clampRemaining(); buzz(6); });
$("plusBtn").addEventListener("click", () => { remainingInput.value = clampRemaining() + 1; clampRemaining(); buzz(6); });
remainingInput.addEventListener("change", clampRemaining);
clampRemaining();

$("submitForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const code = codeInput.value.trim().toUpperCase();
  if (!/^[A-Z0-9]{6}$/.test(code)) {
    const group = $("formGroup");
    group.classList.remove("shake"); void group.offsetWidth; group.classList.add("shake");
    toast("邀请码必须是 6 位字母或数字");
    codeInput.focus();
    return;
  }
  const payload = { code, remaining: clampRemaining() };
  const tokenInput = document.querySelector('[name="cf-turnstile-response"]');
  if (tokenInput) payload.turnstileToken = tokenInput.value;
  const btn = $("submitBtn");
  setLoading(btn, true, "正在提交…");
  $("submitMsg").textContent = "";
  try {
    const res = await fetch("/api/submit", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (data.ok) {
      $("submitMsg").textContent = "提交成功，谢谢分享！邀请码 " + data.code + " 已进入池子，剩余 " + data.remaining + " 次，48 小时内有效，过期前重新提交可刷新。";
      toast("提交成功，谢谢分享");
      buzz(15);
      codeInput.value = "";
      $("codeCounter").textContent = "0/6";
      loadStats();
      loadInvalid();
    } else {
      $("submitMsg").textContent = data.error || "提交失败。";
      toast(data.error || "提交失败");
    }
  } catch {
    $("submitMsg").textContent = "网络出错，请重试。";
    toast("网络出错，请重试");
  } finally {
    setLoading(btn, false, "提交到池子");
  }
});
</script>
</body>
</html>`;
}

export default {
  async fetch(request, env, ctx) {
    const track = (type) => {
      const p = logEvent(env, type);
      if (ctx && ctx.waitUntil) ctx.waitUntil(p);
    };
    const url = new URL(request.url);
    try {
      if (url.pathname === "/" && request.method === "GET") {
        track("page_view");
        return new Response(renderPage(env), {
          headers: {
            "content-type": "text/html; charset=utf-8",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
          },
        });
      }
      if (url.pathname === "/api/draw" && request.method === "GET") {
        const res = await handleDraw(env, request);
        if (res.ok) track("draw");
        return res;
      }
      if (url.pathname === "/api/submit" && request.method === "POST") {
        const res = await handleSubmit(env, request);
        if (res.ok) track("submit");
        return res;
      }
      if (url.pathname === "/api/report" && request.method === "POST") {
        const res = await handleReport(env, request);
        if (res.ok) track("report");
        return res;
      }
      if (url.pathname === "/admin" && request.method === "GET") {
        return new Response(renderAdminPage(), {
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "x-robots-tag": "noindex, nofollow",
            "referrer-policy": "no-referrer",
          },
        });
      }
      if (url.pathname === "/api/admin/setup" && request.method === "POST") {
        return await handleAdminSetup(env, request);
      }
      if (url.pathname === "/api/admin/login" && request.method === "POST") {
        return await handleAdminLogin(env, request);
      }
      if (url.pathname === "/api/admin/logout" && request.method === "POST") {
        return handleAdminLogout();
      }
      if (url.pathname === "/api/admin/codes" && request.method === "GET") {
        return await handleAdminCodes(env, request);
      }
      if (url.pathname === "/api/admin/stats" && request.method === "GET") {
        return await handleAdminStats(env, request);
      }
      if (url.pathname === "/api/stats" && request.method === "GET") {
        return await handleStats(env);
      }
      if (url.pathname === "/api/invalid" && request.method === "GET") {
        return await handleInvalidList(env);
      }
      if (url.pathname.startsWith("/api/")) {
        return json({ ok: false, error: "接口不存在或方法不正确。" }, 404);
      }
      return new Response("Not Found", { status: 404 });
    } catch (err) {
      console.error(err);
      return json({ ok: false, error: "服务器出错，请稍后再试。" }, 500);
    }
  },
};
