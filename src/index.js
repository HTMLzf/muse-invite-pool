// Muse 邀请码共享池 — Cloudflare Worker + D1
// 独立社区项目，与 Meta 无关。无账号系统，不收集个人信息；IP 只存哈希。

export const CODE_PATTERN = /^[A-Z0-9]{6}$/;
export const MAX_FAILED = 3; // 被标记失效达到此次数后自动移入失效列表
export const CODE_TTL_MS = 48 * 60 * 60 * 1000; // 邀请码在池中有效期 48 小时
export const SUBMIT_LIMIT = 10; // 每 IP 每小时最多提交次数
export const REPORT_LIMIT = 30; // 每 IP 每小时最多反馈次数
export const RATE_WINDOW_MS = 60 * 60 * 1000;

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
export function applyReport(row, result) {
  const next = { ...row };
  if (result === "worked") {
    next.worked += 1;
    next.remaining = Math.max(0, next.remaining - 1);
    if (next.remaining === 0) next.status = "exhausted";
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
}

async function handleDraw(env) {
  await sweepExpired(env);
  const row = await env.DB.prepare(
    `SELECT code, remaining, claimed, worked, failed, created_at, last_drawn_at, status, expires_at
     FROM codes
     WHERE status = 'active' AND remaining > 0 AND failed < ?
     ORDER BY claimed ASC, COALESCE(last_drawn_at, '') ASC, created_at ASC
     LIMIT 1`
  )
    .bind(MAX_FAILED)
    .first();
  if (!row) {
    return json(
      { ok: false, error: "池子里暂时没有可用邀请码，请稍后再来，或分享你的邀请码。" },
      404
    );
  }
  const nowIso = new Date().toISOString();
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
  const next = applyReport(row, result);
  await env.DB.prepare(
    "UPDATE codes SET remaining = ?, worked = ?, failed = ?, status = ? WHERE code = ?"
  )
    .bind(next.remaining, next.worked, next.failed, next.status, code)
    .run();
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
       COALESCE(SUM(CASE WHEN status = 'active' THEN remaining ELSE 0 END), 0) AS total_remaining,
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
<meta name="theme-color" content="#165dff">
<style>
  /* 设计参考字节跳动 Arco Design Mobile：克制简洁、手指友好、大触控区 */
  :root{
    color-scheme:light;
    --primary:#165dff; --primary-dark:#0e42d2; --primary-light:#e8f3ff;
    --violet:#722ed1; --success:#00b42a; --danger:#f53f3f; --warning:#ff7d00;
    --text-1:#1d2129; --text-2:#4e5969; --text-3:#86909c; --text-4:#c9cdd4;
    --bg:#f2f3f5; --card:#fff; --fill:#f2f3f5; --border:#e5e6eb;
    --radius:16px; --nav-h:52px; --tab-h:56px;
    --shadow:0 2px 12px rgba(29,33,41,.06);
  }
  @media (prefers-color-scheme:dark){
    :root{ color-scheme:dark;
      --primary:#3c7eff; --primary-light:#1c2b4a;
      --text-1:#f2f3f5; --text-2:#c9cdd4; --text-3:#86909c; --text-4:#4e5969;
      --bg:#17171a; --card:#232327; --fill:#2e2e33; --border:#333338;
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
    border-bottom:1px solid var(--border)}
  .logo{width:32px;height:32px;border-radius:9px;flex:none;display:grid;place-items:center;color:#fff;
    font-weight:800;font-size:17px;background:linear-gradient(135deg,var(--primary),var(--violet))}
  .navbar h1{font-size:17px;font-weight:600;margin:0;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .nav-share{border:0;background:var(--primary-light);color:var(--primary);font-size:13px;font-weight:600;
    padding:7px 14px;border-radius:999px;cursor:pointer;min-height:32px}
  .nav-share:active{transform:scale(.96)}

  main{padding:14px 14px calc(var(--tab-h) + env(safe-area-inset-bottom) + 28px)}

  /* 头部数据卡 */
  .hero{border-radius:20px;padding:20px 18px 16px;color:#fff;position:relative;overflow:hidden;
    background:linear-gradient(130deg,#165dff 0%,#4080ff 45%,#722ed1 110%)}
  .hero::after{content:"";position:absolute;right:-46px;top:-46px;width:150px;height:150px;border-radius:50%;
    background:rgba(255,255,255,.14)}
  .hero::before{content:"";position:absolute;right:34px;bottom:-64px;width:110px;height:110px;border-radius:50%;
    background:rgba(255,255,255,.10)}
  .hero h2{margin:0 0 4px;font-size:21px;font-weight:700;position:relative;z-index:1}
  .hero p{margin:0;font-size:13px;opacity:.88;position:relative;z-index:1}
  .stats{display:flex;margin-top:18px;background:rgba(255,255,255,.16);border-radius:14px;
    padding:12px 0;position:relative;z-index:1;backdrop-filter:blur(6px)}
  .stat{flex:1;text-align:center}
  .stat + .stat{border-left:1px solid rgba(255,255,255,.22)}
  .stat b{display:block;font-size:22px;font-weight:700;line-height:1.15;font-variant-numeric:tabular-nums}
  .stat span{font-size:12px;opacity:.85}
  .skeleton b{color:transparent;border-radius:6px;background:rgba(255,255,255,.35);
    animation:pulse 1.2s ease-in-out infinite}
  @keyframes pulse{50%{opacity:.45}}

  /* 通知栏（NoticeBar） */
  .notice{display:flex;gap:8px;align-items:flex-start;margin-top:12px;padding:11px 14px;border-radius:12px;
    background:#fff7e8;color:#7a4a00;font-size:13px;line-height:1.5}
  @media (prefers-color-scheme:dark){.notice{background:#3a2c14;color:#ffcf8a}}
  .notice svg{flex:none;margin-top:2px}

  .card{background:var(--card);border-radius:var(--radius);box-shadow:var(--shadow);
    padding:18px 16px;margin-top:12px}
  .card h3{margin:0 0 4px;font-size:16px;font-weight:600}
  .card .desc{margin:0 0 14px;font-size:13px;color:var(--text-3)}

  /* 票券式邀请码 */
  .ticket{border:1.5px dashed var(--text-4);border-radius:14px;padding:18px 12px 14px;text-align:center;
    background:var(--fill);position:relative;transition:border-color .25s}
  .ticket.has-code{border-color:var(--primary);background:var(--primary-light)}
  .ticket .label{font-size:12px;color:var(--text-3);letter-spacing:.12em}
  .ticket .code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    font-size:clamp(30px,9.5vw,38px);font-weight:700;letter-spacing:.22em;text-indent:.22em;
    line-height:1.3;margin:4px 0 2px;color:var(--text-1);user-select:all}
  .ticket:not(.has-code) .code{color:var(--text-4)}
  .ticket .remain{font-size:12px;color:var(--text-3);min-height:18px}
  .ticket.pop{animation:pop .35s ease}
  @keyframes pop{40%{transform:scale(1.025)}}

  /* 按钮：大触控区、胶囊形（抖音/头条式主按钮） */
  .btn{display:flex;align-items:center;justify-content:center;gap:8px;width:100%;min-height:50px;
    border:0;border-radius:999px;font-size:16px;font-weight:600;cursor:pointer;
    transition:transform .12s,opacity .12s;font-family:inherit}
  .btn:active{transform:scale(.975)}
  .btn:disabled{opacity:.45;cursor:not-allowed;transform:none}
  .btn-primary{background:linear-gradient(90deg,var(--primary),#4080ff);color:#fff;margin-top:14px;
    box-shadow:0 6px 16px rgba(22,93,255,.28)}
  .btn-ghost{background:var(--fill);color:var(--text-1)}
  .spinner{width:18px;height:18px;border-radius:50%;border:2.5px solid rgba(255,255,255,.35);
    border-top-color:#fff;animation:spin .7s linear infinite}
  @keyframes spin{to{transform:rotate(360deg)}}

  .feedback{margin-top:16px;display:none}
  .feedback.show{display:block;animation:fadeUp .3s ease}
  @keyframes fadeUp{from{opacity:0;transform:translateY(6px)}}
  .feedback p{margin:0 0 10px;font-size:13px;color:var(--text-2);text-align:center}
  .feedback .row{display:flex;gap:10px}
  .btn-ok{flex:1;background:transparent;border:1.5px solid var(--success);color:var(--success);min-height:46px;font-size:15px}
  .btn-bad{flex:1;background:transparent;border:1.5px solid var(--danger);color:var(--danger);min-height:46px;font-size:15px}
  .btn-ok.done{background:var(--success);color:#fff}
  .btn-bad.done{background:var(--danger);color:#fff}
  .msg{font-size:13px;color:var(--text-2);text-align:center;margin:12px 0 0;min-height:20px}
  .msg:empty{margin:0;min-height:0}

  /* 列表项（Cell） */
  .cells{background:var(--card);border-radius:var(--radius);box-shadow:var(--shadow);
    margin-top:12px;overflow:hidden}
  .cells-title{padding:16px 16px 6px;font-size:16px;font-weight:600}
  .cell{display:flex;gap:12px;padding:13px 16px;align-items:flex-start}
  .cell + .cell{border-top:1px solid var(--border)}
  .cell .num{flex:none;width:22px;height:22px;border-radius:50%;background:var(--primary-light);
    color:var(--primary);font-size:12px;font-weight:700;display:grid;place-items:center;margin-top:1px}
  .cell .body{flex:1;font-size:14px;color:var(--text-2)}
  .cell .body b{color:var(--text-1)}
  .cell .dot{flex:none;width:6px;height:6px;border-radius:50%;background:var(--text-4);margin-top:8px}

  /* 表单（Cell 式输入组） */
  .form-group{background:var(--card);border-radius:var(--radius);box-shadow:var(--shadow);
    margin-top:12px;overflow:hidden}
  .field{display:flex;align-items:center;gap:12px;padding:6px 16px;min-height:58px}
  .field + .field{border-top:1px solid var(--border)}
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
    border-top:1px solid var(--border);padding-bottom:env(safe-area-inset-bottom)}
  .tab{flex:1;border:0;background:none;cursor:pointer;font-family:inherit;
    height:var(--tab-h);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;
    color:var(--text-3);font-size:11px;font-weight:500}
  .tab svg{width:23px;height:23px}
  .tab.active{color:var(--primary)}
  .tab:active{transform:scale(.94)}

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
  .invalid-row + .invalid-row{border-top:1px solid var(--border)}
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
  .empty{padding:20px 16px;text-align:center;color:var(--text-4);font-size:13px}
  .report-row{display:flex;gap:10px}
  .report-row input{flex:1;min-width:0;border:1.5px solid var(--border);border-radius:999px;
    background:var(--fill);color:var(--text-1);font-size:16px;padding:0 18px;min-height:48px;
    text-transform:uppercase;letter-spacing:.16em;font-weight:600;outline:0;
    font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .report-row input:focus{border-color:var(--danger)}
  .report-row .btn{width:auto;flex:none;padding:0 22px;min-height:48px;font-size:15px;
    background:transparent;border:1.5px solid var(--danger);color:var(--danger)}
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
        <p class="desc">优先发放被领取次数最少的码，轮换发放，先到先得。</p>
        <div class="ticket" id="ticket">
          <div class="label">INVITE CODE</div>
          <div class="code" id="drawnCode">------</div>
          <div class="remain" id="codeRemain">点下方按钮抽取</div>
        </div>
        <button class="btn btn-primary" id="drawBtn" type="button">抽一个邀请码</button>
        <button class="btn btn-ghost" id="copyBtn" type="button" disabled style="margin-top:10px">一键复制邀请码</button>
        <p class="msg" id="drawMsg"></p>
        <div class="feedback" id="feedback">
          <p>兑换结果如何？反馈能帮池子把失效的码移出去</p>
          <div class="row">
            <button class="btn btn-ok" id="workedBtn" type="button">✓ 兑换成功</button>
            <button class="btn btn-bad" id="failedBtn" type="button">✕ 已失效 / 用完了</button>
          </div>
          <p class="msg" id="reportMsg"></p>
        </div>
      </div>

      <div class="card">
        <h3>报告失效邀请码</h3>
        <p class="desc">发现池子里的码用不了？填进来报告，被标记失效 3 次后自动移入失效列表。</p>
        <div class="report-row">
          <input id="reportInput" maxlength="6" placeholder="6 位邀请码" autocomplete="off"
            autocapitalize="characters" spellcheck="false" enterkeyhint="send">
          <button class="btn" id="reportCodeBtn" type="button">报告失效</button>
        </div>
        <p class="msg" id="reportCodeMsg"></p>
      </div>

      <div class="cells">
        <div class="cells-title invalid-head">失效列表 <span class="badge" id="invalidBadge">0 个</span></div>
        <div id="invalidList"><div class="empty">正在加载…</div></div>
      </div>

      <div class="cells">
        <div class="cells-title">三步兑换</div>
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
    const res = await fetch("/api/stats");
    const data = await res.json();
    if (data.ok) {
      $("statActive").textContent = data.stats.active_codes;
      $("statRemaining").textContent = data.stats.total_remaining;
      $("statInvalid").textContent = data.stats.invalid_codes;
      $("statWorked").textContent = data.stats.total_worked;
      $("invalidBadge").textContent = data.stats.invalid_codes + " 个";
    }
  } catch { /* 保持占位 */ }
  $("stats").classList.remove("skeleton");
}
loadStats();

async function loadInvalid() {
  try {
    const res = await fetch("/api/invalid");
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

$("drawBtn").addEventListener("click", async () => {
  const btn = $("drawBtn");
  setLoading(btn, true, "正在抽取…");
  $("drawMsg").textContent = "";
  try {
    const res = await fetch("/api/draw");
    const data = await res.json();
    if (!data.ok) {
      toast(data.error || "抽取失败");
      $("drawMsg").textContent = data.error || "抽取失败，请稍后再试。";
      return;
    }
    currentCode = data.code;
    $("drawnCode").textContent = data.code;
    const exp = data.expires_at ? new Date(data.expires_at) : null;
    $("codeRemain").textContent = "还可使用 " + data.remaining + " 次" +
      (exp ? " · 池中有效期至 " + exp.toLocaleString("zh-CN", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "") +
      " · 先保存，48 小时内兑换";
    const ticket = $("ticket");
    ticket.classList.add("has-code");
    ticket.classList.remove("pop"); void ticket.offsetWidth; ticket.classList.add("pop");
    $("copyBtn").disabled = false;
    $("feedback").classList.add("show");
    $("workedBtn").disabled = false;
    $("failedBtn").disabled = false;
    $("workedBtn").classList.remove("done");
    $("failedBtn").classList.remove("done");
    $("reportMsg").textContent = "";
    btn.textContent = "再抽一个";
    buzz(15);
  } catch {
    toast("网络出错，请重试");
  } finally {
    btn.disabled = false;
    if (btn.querySelector(".spinner")) btn.textContent = currentCode ? "再抽一个" : "抽一个邀请码";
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

async function report(result) {
  if (!currentCode) return;
  const btn = result === "worked" ? $("workedBtn") : $("failedBtn");
  $("workedBtn").disabled = true;
  $("failedBtn").disabled = true;
  try {
    const res = await fetch("/api/report", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: currentCode, result }),
    });
    const data = await res.json();
    if (data.ok) {
      btn.classList.add("done");
      $("reportMsg").textContent = result === "worked"
        ? "谢谢反馈，祝使用愉快！"
        : (data.status === "disabled"
            ? "谢谢反馈，这个码已被标记失效并移入失效列表。"
            : "谢谢反馈，已记录失效标记（" + data.failed + "/" + data.failed_limit + "），满 3 次自动失效。");
      toast("反馈成功");
      buzz(12);
      loadStats();
      loadInvalid();
    } else {
      $("reportMsg").textContent = data.error || "反馈失败。";
      $("workedBtn").disabled = false;
      $("failedBtn").disabled = false;
    }
  } catch {
    $("reportMsg").textContent = "网络出错，请重试。";
    $("workedBtn").disabled = false;
    $("failedBtn").disabled = false;
  }
}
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
$("workedBtn").addEventListener("click", () => report("worked"));
$("failedBtn").addEventListener("click", () => report("failed"));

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
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/" && request.method === "GET") {
        return new Response(renderPage(env), {
          headers: {
            "content-type": "text/html; charset=utf-8",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
          },
        });
      }
      if (url.pathname === "/api/draw" && request.method === "GET") {
        return await handleDraw(env);
      }
      if (url.pathname === "/api/submit" && request.method === "POST") {
        return await handleSubmit(env, request);
      }
      if (url.pathname === "/api/report" && request.method === "POST") {
        return await handleReport(env, request);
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
