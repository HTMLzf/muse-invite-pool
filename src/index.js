// Muse 邀请码共享池 — Cloudflare Worker + D1
// 独立社区项目，与 Meta 无关。无账号系统，不收集个人信息；IP 只存哈希。

export const CODE_PATTERN = /^[A-Z0-9]{6}$/;
export const MAX_FAILED = 2;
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

export function isDrawable(row) {
  return (
    row != null &&
    row.status === "active" &&
    row.remaining > 0 &&
    row.failed < MAX_FAILED
  );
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

async function handleDraw(env) {
  const row = await env.DB.prepare(
    `SELECT code, remaining, claimed, worked, failed, created_at, last_drawn_at, status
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
  // 同一邀请码重复提交视为更新剩余次数并重新启用，同时清零失败计数，
  // 方便码主在次数变化后回来更新。
  await env.DB.prepare(
    `INSERT INTO codes (code, remaining, claimed, worked, failed, created_at, last_drawn_at, status)
     VALUES (?, ?, 0, 0, 0, ?, NULL, 'active')
     ON CONFLICT(code) DO UPDATE SET
       remaining = excluded.remaining,
       failed = 0,
       status = 'active'`
  )
    .bind(code, remaining, nowIso)
    .run();
  return json({ ok: true, code, remaining });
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
    "SELECT code, remaining, claimed, worked, failed, created_at, last_drawn_at, status FROM codes WHERE code = ?"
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
  });
}

async function handleStats(env) {
  const row = await env.DB.prepare(
    `SELECT
       COUNT(*) AS total_codes,
       COALESCE(SUM(CASE WHEN status = 'active' AND remaining > 0 AND failed < ? THEN 1 ELSE 0 END), 0) AS active_codes,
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
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Muse 邀请码共享池</title>
<meta name="description" content="免费领取和分享 Muse 邀请码的独立社区互助池。">
<style>
  :root { color-scheme: light dark; --accent: #6c4cf1; --muted: #888; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
         max-width: 640px; margin: 0 auto; padding: 24px 16px 48px; line-height: 1.6; }
  h1 { font-size: 1.6rem; margin-bottom: 4px; }
  .sub { color: var(--muted); margin-top: 0; }
  section { border: 1px solid #8884; border-radius: 12px; padding: 16px; margin: 16px 0; }
  button { background: var(--accent); color: #fff; border: 0; border-radius: 8px;
           padding: 10px 18px; font-size: 1rem; cursor: pointer; }
  button:disabled { opacity: .45; cursor: not-allowed; }
  button.secondary { background: transparent; color: inherit; border: 1px solid #8888; }
  .code { font-family: ui-monospace, monospace; font-size: 2rem; letter-spacing: .2em;
          text-align: center; padding: 12px; border: 1px dashed #8888; border-radius: 12px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  input { font-size: 1rem; padding: 10px; border-radius: 8px; border: 1px solid #8888;
          background: transparent; color: inherit; }
  input[name="code"] { text-transform: uppercase; font-family: ui-monospace, monospace; width: 9em; }
  input[name="remaining"] { width: 7em; }
  .msg { min-height: 1.6em; }
  .small { font-size: .9rem; color: var(--muted); }
</style>
</head>
<body>
<h1>Muse 邀请码共享池</h1>
<p class="sub">免费领取 Muse 邀请码，有多的也留一个给下一位。</p>
<p class="small" id="stats">正在加载池子状态…</p>

<section>
  <h2>领取邀请码</h2>
  <p>优先发放被领取次数最少的邀请码，轮换发放，先到先得。</p>
  <div class="code" id="drawnCode">------</div>
  <p class="msg" id="drawMsg"></p>
  <div class="row">
    <button id="drawBtn" type="button">抽一个邀请码</button>
    <button id="copyBtn" type="button" class="secondary" disabled>一键复制</button>
  </div>
  <p>兑换结果如何？反馈能帮池子把失效的码移出去。</p>
  <div class="row">
    <button id="workedBtn" type="button" class="secondary" disabled>兑换成功</button>
    <button id="failedBtn" type="button" class="secondary" disabled>已失效 / 用完了</button>
  </div>
  <p class="msg" id="reportMsg"></p>
</section>

<section>
  <h2>如何兑换</h2>
  <ol>
    <li><strong>先保存邀请码</strong>，再加入 Muse。48 小时倒计时从账号创建那一刻开始。</li>
    <li>新用户必须在加入后 <strong>48 小时内</strong>手动填码兑换，只打开加入链接不算兑换。</li>
    <li>手机 App：设置 &gt; Redeem referral code，手动输入邀请码并确认。</li>
    <li>网页版：Settings &gt; General &gt; Usage &gt; Redeem invite code，手动输入邀请码并确认。</li>
    <li>一个账号只能兑换一次，超过 48 小时兑换入口会消失。奖励及条款以 Muse 邀请/兑换页面显示为准。</li>
  </ol>
</section>

<section>
  <h2>分享你的邀请码</h2>
  <form id="submitForm">
    <div class="row">
      <input name="code" maxlength="6" pattern="[A-Za-z0-9]{6}" placeholder="6 位邀请码" required autocomplete="off">
      <input name="remaining" type="number" min="1" max="30" step="1" placeholder="剩余次数" required>
      <button type="submit">提交到池子</button>
    </div>
    ${turnstileWidget}
  </form>
  <p class="msg" id="submitMsg"></p>
  <p class="small">只提交你本人有权公开分享的邀请码，并如实填写剩余次数。次数变化后可重新提交同一邀请码更新。</p>
</section>

<section>
  <h2>披露与提醒</h2>
  <ul>
    <li>这是独立社区项目，与 Meta 无关，Meta 和 Muse 是其各自所有者的名称。</li>
    <li>邀请码完全免费，<strong>请勿付费买码</strong>，也不要向任何人提供密码或验证码。</li>
    <li>你兑换成功时，分享邀请码的人也会获得相应奖励，属于互惠分享。</li>
    <li>本站没有账号系统，不收集个人信息；防刷只保存 IP 的哈希值。</li>
    <li>邀请码不能绕过地区可用性限制，剩余次数以 Muse 邀请页显示为准。</li>
  </ul>
</section>

<script>
let currentCode = "";
const $ = (id) => document.getElementById(id);

async function loadStats() {
  try {
    const res = await fetch("/api/stats");
    const data = await res.json();
    if (data.ok) {
      const s = data.stats;
      $("stats").textContent =
        "池中共有 " + s.total_codes + " 个邀请码，其中 " + s.active_codes +
        " 个可领取，合计剩余 " + s.total_remaining + " 次；已成功兑换 " +
        s.total_worked + " 次。";
    }
  } catch { $("stats").textContent = ""; }
}
loadStats();

$("drawBtn").addEventListener("click", async () => {
  $("drawMsg").textContent = "正在抽取…";
  try {
    const res = await fetch("/api/draw");
    const data = await res.json();
    if (!data.ok) { $("drawMsg").textContent = data.error || "抽取失败。"; return; }
    currentCode = data.code;
    $("drawnCode").textContent = data.code;
    $("drawMsg").textContent = "这个邀请码还可使用 " + data.remaining + " 次。先保存，再按下面步骤在 48 小时内兑换。";
    $("copyBtn").disabled = false;
    $("workedBtn").disabled = false;
    $("failedBtn").disabled = false;
    $("reportMsg").textContent = "";
  } catch { $("drawMsg").textContent = "网络出错，请重试。"; }
});

$("copyBtn").addEventListener("click", async () => {
  if (!currentCode) return;
  try {
    await navigator.clipboard.writeText(currentCode);
    $("drawMsg").textContent = "已复制 " + currentCode + "，记得在加入后 48 小时内手动填码兑换。";
  } catch { $("drawMsg").textContent = "复制失败，请手动抄下邀请码。"; }
});

async function report(result) {
  if (!currentCode) return;
  try {
    const res = await fetch("/api/report", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: currentCode, result }),
    });
    const data = await res.json();
    $("reportMsg").textContent = data.ok
      ? (result === "worked" ? "谢谢反馈，祝使用愉快！" : "谢谢反馈，这个码会被降权或移出池子。")
      : (data.error || "反馈失败。");
    if (data.ok) {
      $("workedBtn").disabled = true;
      $("failedBtn").disabled = true;
      loadStats();
    }
  } catch { $("reportMsg").textContent = "网络出错，请重试。"; }
}
$("workedBtn").addEventListener("click", () => report("worked"));
$("failedBtn").addEventListener("click", () => report("failed"));

$("submitForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const payload = {
    code: String(form.get("code") || "").trim().toUpperCase(),
    remaining: Number(form.get("remaining")),
  };
  const tokenInput = document.querySelector('[name="cf-turnstile-response"]');
  if (tokenInput) payload.turnstileToken = tokenInput.value;
  $("submitMsg").textContent = "正在提交…";
  try {
    const res = await fetch("/api/submit", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    $("submitMsg").textContent = data.ok
      ? "提交成功，谢谢分享！邀请码 " + data.code + " 已进入池子，剩余 " + data.remaining + " 次。"
      : (data.error || "提交失败。");
    if (data.ok) { event.target.reset(); loadStats(); }
  } catch { $("submitMsg").textContent = "网络出错，请重试。"; }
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
