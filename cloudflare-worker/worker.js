/**
 * S.H.A.D.E — Cloudflare Worker Tracker + Obsidian Admin Panel
 * Zero-build-step ES module backed by a single Durable Object (`ShadeTrackerDO`).
 *
 * Tracker code format:
 *   https://<your-worker>.workers.dev#<64-hex-key>
 *
 * Endpoints:
 *   POST /api/rpc   (and POST /)  — S.H.A.D.E JSON RPC API
 *   GET  /panel     (and GET / when Accept includes text/html) — Admin Web Panel
 *   GET  /panel/api/state         — Admin JSON state (auth required)
 *   POST /panel/api/login         — Cookie login (ADMIN_TOKEN or DO-generated token)
 *   POST /panel/api/logout        — Clear session cookie
 *   POST /panel/api/action        — Admin actions: prune, rotate_invite, toggles, limits
 *   OPTIONS *                     — Safe CORS preflight
 */

const MAX_BLOB_DEFAULT = 262144; // 256 KiB
const MAX_BOX_DEFAULT = 256;
const MAIL_TTL_DEFAULT = 7 * 24 * 3600; // 7 days
const CHUNK_TTL_DEFAULT = 14 * 24 * 3600; // 14 days
const CHAN_TTL_DEFAULT = 30 * 24 * 3600; // 30 days
const MAX_CHAN_POSTS_DEFAULT = 200;
const REPLAY_TTL_SEC = 600;
const FETCH_SKEW_SEC = 300;
const RATE_WINDOW_SEC = 60;
const RATE_MAX_DEFAULT = 240;
const SESSION_COOKIE = "shade_panel_sess";
const MAX_REQUEST_BYTES = 1024 * 1024; // 1 MiB

function jsonResp(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Shade-Token",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function corsPreflight() {
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Shade-Token",
      "Access-Control-Max-Age": "86400",
    },
  });
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function isHex64(s) {
  return typeof s === "string" && s.length === 64 && /^[0-9a-fA-F]{64}$/.test(s);
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function randomHex(numBytes) {
  const b = new Uint8Array(numBytes);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

function b64ToBytes(b64) {
  if (typeof b64 !== "string") return null;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function bytesToB64(bytes) {
  let s = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    s += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(s);
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

function getCookie(req, name) {
  const raw = req.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return "";
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function verifyEd25519(rawPub32, sig64, msgBytes) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      rawPub32,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig64, msgBytes);
  } catch {
    return false;
  }
}

function panelSecurityHeaders(extra = {}) {
  return {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy":
      "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    ...extra,
  };
}

function renderPanelHtml() {
  return `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>S.H.A.D.E — Cloudflare Tracker Panel</title>
<style>
  :root{
    --bg:#090b10;--panel:#11151d;--panel2:#161b26;--border:#232a3a;
    --text:#e6ecf5;--muted:#8a94a8;--accent:#7c5cff;--ok:#22c55e;
    --warn:#f59e0b;--bad:#ef4444;--code:#0b0e14;
  }
  *{box-sizing:border-box}
  body{margin:0;background:radial-gradient(circle at top right,#161a2c 0%,var(--bg) 52%);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;min-height:100vh}
  .wrap{max-width:1080px;margin:0 auto;padding:24px 18px 48px}
  .top{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:20px}
  .brand{display:flex;align-items:center;gap:10px}
  .dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 12px var(--ok)}
  h1{font-size:20px;margin:0;letter-spacing:.4px}
  .sub{font-size:12px;color:var(--muted)}
  .card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--border);border-radius:14px;padding:16px;margin-bottom:14px;box-shadow:0 10px 30px rgba(0,0,0,.35)}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:14px}
  .stat{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px}
  .stat .k{font-size:11px;color:var(--muted);margin-bottom:6px}
  .stat .v{font-size:24px;font-weight:700;font-variant-numeric:tabular-nums}
  .row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
  .code{direction:ltr;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;background:var(--code);border:1px solid var(--border);border-radius:9px;padding:10px 12px;color:#c7d2fe;word-break:break-all;flex:1;min-width:220px}
  button{background:#1f2737;color:var(--text);border:1px solid var(--border);border-radius:9px;padding:8px 13px;font-size:12px;font-weight:600;cursor:pointer;transition:.15s}
  button:hover{border-color:#3a4661;background:#263044}
  button.primary{background:var(--accent);border-color:transparent;color:#fff}
  button.primary:hover{filter:brightness(1.1)}
  button.danger{border-color:#5b232a;color:#fca5a5}
  input[type=password],input[type=text],input[type=number]{background:var(--code);color:var(--text);border:1px solid var(--border);border-radius:9px;padding:9px 11px;font-size:13px;outline:none}
  input:focus{border-color:var(--accent)}
  .toggle{display:flex;align-items:center;gap:8px;background:var(--code);border:1px solid var(--border);border-radius:9px;padding:8px 12px;font-size:12px;cursor:pointer}
  table{width:100%;border-collapse:collapse;font-size:12px;direction:ltr}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}
  th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase}
  .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;background:#1e293b;color:#cbd5e1}
  .pill.ok{background:rgba(34,197,94,.16);color:#86efac}
  .pill.off{background:rgba(239,68,68,.16);color:#fca5a5}
  .hidden{display:none}
  .msg{font-size:12px;color:var(--ok);margin-top:8px;min-height:16px}
  .msg.err{color:var(--bad)}
  label.lbl{display:flex;flex-direction:column;gap:4px;font-size:11px;color:var(--muted)}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div class="brand">
      <div class="dot"></div>
      <div>
        <h1>S.H.A.D.E Cloudflare Tracker</h1>
        <div class="sub">پنل مدیریت ابری (بدون ذخیره کلید خصوصی یا متن پیام‌ها)</div>
      </div>
    </div>
    <div class="row" id="topActions">
      <label class="toggle"><input type="checkbox" id="autoRef" checked /> بروزرسانی خودکار</label>
      <button onclick="loadState()">تازه‌سازی</button>
      <button class="danger hidden" id="logoutBtn" onclick="doLogout()">خروج</button>
    </div>
  </div>

  <div class="card" id="loginCard">
    <div style="font-size:14px;font-weight:700;margin-bottom:8px">ورود به پنل مدیریت</div>
    <div class="sub" style="margin-bottom:12px">مقدار <code>ADMIN_TOKEN</code> تنظیم‌شده در Worker (یا توکن تولیدشده خودکار در Durable Object) را وارد کنید.</div>
    <div class="row">
      <input type="password" id="tokInput" placeholder="Admin Token..." style="flex:1;min-width:220px;direction:ltr" />
      <button class="primary" onclick="doLogin()">ورود</button>
    </div>
    <div class="msg err" id="loginErr"></div>
  </div>

  <div id="dash" class="hidden">
    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:8px">کد ترکر اختصاصی (Cloudflare Worker)</div>
      <div class="row">
        <div class="code" id="trackerCode">—</div>
        <button onclick="toggleMask()" id="maskBtn">مخفی‌سازی</button>
        <button class="primary" onclick="copyCode()">کپی کد</button>
      </div>
      <div class="sub" style="margin-top:8px">این کد را در بخش <b>تنظیمات متفرقه — ترکر کاستوم</b> کلاینت S.H.A.D.E وارد کنید.</div>
    </div>

    <div class="grid">
      <div class="stat"><div class="k">وضعیت رله</div><div class="v" style="color:var(--ok);font-size:18px">آنلاین • کور</div></div>
      <div class="stat"><div class="k">حالت ذخیره‌سازی</div><div class="v" style="font-size:16px">Durable Object</div></div>
      <div class="stat"><div class="k">کل درخواست‌ها</div><div class="v" id="sReqs">0</div></div>
      <div class="stat"><div class="k">محدودشده (Rate-Limit)</div><div class="v" id="sRate">0</div></div>
    </div>

    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:10px">کلیدهای سرویس و عملیات سریع</div>
      <div class="row" style="margin-bottom:12px">
        <label class="toggle"><input type="checkbox" id="tgPex" onchange="saveToggles()" /> PEX (همتایابی)</label>
        <label class="toggle"><input type="checkbox" id="tgMail" onchange="saveToggles()" /> Mail (صندوق رمز‌شده)</label>
        <label class="toggle"><input type="checkbox" id="tgChunks" onchange="saveToggles()" /> Chunks (فایل)</label>
        <label class="toggle"><input type="checkbox" id="tgChans" onchange="saveToggles()" /> Channels (کانال)</label>
        <label class="toggle"><input type="checkbox" id="tgDirect" onchange="saveToggles()" /> Direct Sends (ارسال مستقیم)</label>
      </div>
      <div class="row">
        <button onclick="doAction('prune')">پاکسازی داده‌های منقضی (Prune Now)</button>
        <button onclick="doAction('rotate_invite')">چرخاندن کد دعوت (Rotate Invite)</button>
        <span class="sub">کد دعوت فعلی: <code id="invCode" style="direction:ltr;color:#cbd5e1">—</code></span>
      </div>
      <div class="msg" id="actMsg"></div>
    </div>

    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:10px">محدودیت‌های قابل تنظیم</div>
      <div class="row">
        <label class="lbl">حداکثر سایز بسته (بایت)<input type="number" id="limBlob" min="1024" max="524288" /></label>
        <label class="lbl">حداکثر بسته در صندوق<input type="number" id="limBox" min="8" max="2048" /></label>
        <label class="lbl">حداکثر پست در کانال<input type="number" id="limPosts" min="10" max="2000" /></label>
        <label class="lbl">نرخ درخواست در دقیقه<input type="number" id="limRate" min="10" max="5000" /></label>
        <button class="primary" style="margin-top:16px" onclick="saveLimits()">ذخیره محدودیت‌ها</button>
      </div>
    </div>


  </div>
</div>

<script>
let rawCode = "";
let masked = false;
let timer = null;

function setMsg(id, text, isErr=false){
  const el = document.getElementById(id);
  el.textContent = text || "";
  el.className = "msg" + (isErr ? " err" : "");
}

function renderCode(){
  const el = document.getElementById("trackerCode");
  if (!rawCode) { el.textContent = "—"; return; }
  if (!masked) { el.textContent = rawCode; return; }
  const idx = rawCode.indexOf("#");
  el.textContent = idx === -1 ? "••••••" : rawCode.slice(0, idx+1) + "•".repeat(16);
}

function toggleMask(){
  masked = !masked;
  document.getElementById("maskBtn").textContent = masked ? "نمایش" : "مخفی‌سازی";
  renderCode();
}

async function copyCode(){
  if (!rawCode) return;
  await navigator.clipboard.writeText(rawCode);
  setMsg("actMsg", "کد ترکر کپی شد.");
}

async function doLogin(){
  setMsg("loginErr", "");
  const token = document.getElementById("tokInput").value.trim();
  const r = await fetch("/panel/api/login", {
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({token})
  });
  const d = await r.json().catch(()=>({ok:false}));
  if (!r.ok || !d.ok){
    setMsg("loginErr", d.err || "توکن نامعتبر است.", true);
    return;
  }
  document.getElementById("tokInput").value = "";
  await loadState();
}

async function doLogout(){
  await fetch("/panel/api/logout", {method:"POST"});
  document.getElementById("dash").classList.add("hidden");
  document.getElementById("logoutBtn").classList.add("hidden");
  document.getElementById("loginCard").classList.remove("hidden");
}

async function loadState(){
  const r = await fetch("/panel/api/state", {cache:"no-store"});
  if (r.status === 401){
    document.getElementById("dash").classList.add("hidden");
    document.getElementById("logoutBtn").classList.add("hidden");
    document.getElementById("loginCard").classList.remove("hidden");
    return;
  }
  const d = await r.json();
  if (!d.ok) return;
  document.getElementById("loginCard").classList.add("hidden");
  document.getElementById("dash").classList.remove("hidden");
  document.getElementById("logoutBtn").classList.remove("hidden");

  rawCode = d.tracker_code || "";
  renderCode();
  document.getElementById("sReqs").textContent = d.stats.requests;
  document.getElementById("sRate").textContent = d.stats.rate_limited;
  document.getElementById("invCode").textContent = d.invite_code || "none";

  document.getElementById("tgPex").checked = !!d.toggles.pex;
  document.getElementById("tgMail").checked = !!d.toggles.mail;
  document.getElementById("tgChunks").checked = !!d.toggles.chunks;
  document.getElementById("tgChans").checked = !!d.toggles.chans;
  document.getElementById("tgDirect").checked = d.toggles.allow_direct !== false;

  document.getElementById("limBlob").value = d.limits.max_blob;
  document.getElementById("limBox").value = d.limits.max_box;
  document.getElementById("limPosts").value = d.limits.max_chan_posts;
  document.getElementById("limRate").value = d.limits.rate_max;


}

function esc(s){
  return String(s||"").replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

async function doAction(action, payload={}){
  const r = await fetch("/panel/api/action", {
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({action, ...payload})
  });
  const d = await r.json().catch(()=>({ok:false}));
  if (!r.ok || !d.ok){
    setMsg("actMsg", d.err || "خطا در اجرای عملیات.", true);
    return;
  }
  setMsg("actMsg", d.msg || "انجام شد.");
  await loadState();
}

function saveToggles(){
  doAction("set_toggles", {
    pex: document.getElementById("tgPex").checked,
    mail: document.getElementById("tgMail").checked,
    chunks: document.getElementById("tgChunks").checked,
    chans: document.getElementById("tgChans").checked,
    allow_direct: document.getElementById("tgDirect").checked,
  });
}

function saveLimits(){
  doAction("set_limits", {
    max_blob: Number(document.getElementById("limBlob").value),
    max_box: Number(document.getElementById("limBox").value),
    max_chan_posts: Number(document.getElementById("limPosts").value),
    rate_max: Number(document.getElementById("limRate").value),
  });
}

function setupTimer(){
  if (timer) clearInterval(timer);
  timer = setInterval(() => {
    if (document.getElementById("autoRef").checked && !document.getElementById("dash").classList.contains("hidden")){
      loadState();
    }
  }, 5000);
}

loadState();
setupTimer();
</script>
</body>
</html>`;
}

export class ShadeTrackerDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.ready = this.state.blockConcurrencyWhile(async () => {
      await this.init();
    });
  }

  async init() {
    this.serverKey = await this.state.storage.get("server_key");
    if (!isHex64(this.serverKey)) {
      this.serverKey = randomHex(32);
      await this.state.storage.put("server_key", this.serverKey);
    }

    this.generatedAdminToken = await this.state.storage.get("admin_token");
    if (!this.generatedAdminToken) {
      this.generatedAdminToken = randomHex(20);
      await this.state.storage.put("admin_token", this.generatedAdminToken);
    }

    this.inviteCode = (await this.state.storage.get("invite_code")) || randomHex(8);
    this.toggles = (await this.state.storage.get("toggles")) || {
      pex: true,
      mail: true,
      chunks: true,
      chans: true,
    };
    this.limits = (await this.state.storage.get("limits")) || {
      max_blob: MAX_BLOB_DEFAULT,
      max_box: MAX_BOX_DEFAULT,
      max_chan_posts: MAX_CHAN_POSTS_DEFAULT,
      rate_max: RATE_MAX_DEFAULT,
    };
    this.stats = (await this.state.storage.get("stats")) || {
      requests: 0,
      rate_limited: 0,
    };

    // In-memory hot maps backed by storage keys
    this.peers = (await this.state.storage.get("peers")) || {};
    this.mail = (await this.state.storage.get("mail")) || {};
    this.chunks = (await this.state.storage.get("chunks")) || {};
    this.chans = (await this.state.storage.get("chans")) || {};
    this.sessions = (await this.state.storage.get("sessions")) || {};
    this.replay = {};
    this.rateMap = new Map();
  }

  effectiveAdminToken() {
    return (this.env.ADMIN_TOKEN && String(this.env.ADMIN_TOKEN).trim()) || this.generatedAdminToken;
  }

  checkAuth(req) {
    const expected = this.effectiveAdminToken();
    const hdr = req.headers.get("X-Shade-Token") || "";
    if (hdr && timingSafeEqual(hdr, expected)) return true;
    const auth = req.headers.get("Authorization") || "";
    if (auth.startsWith("Bearer ") && timingSafeEqual(auth.slice(7).trim(), expected)) return true;
    const sid = getCookie(req, SESSION_COOKIE);
    if (sid && this.sessions[sid] && this.sessions[sid] > nowSec()) return true;
    return false;
  }

  checkRate() {
    // Blind global bucket: never reads, hashes, or stores client IPs.
    const t = nowSec();
    let e = this.rateMap.get("global");
    if (!e || t - e.start >= RATE_WINDOW_SEC) {
      e = { start: t, count: 0 };
      this.rateMap.set("global", e);
    }
    e.count += 1;
    if (e.count > (this.limits.rate_max || RATE_MAX_DEFAULT) * 4) {
      this.stats.rate_limited += 1;
      return false;
    }
    return true;
  }

  prune(now = nowSec()) {
    let removed = 0;

    for (const [k, p] of Object.entries(this.peers)) {
      if (now - (p.ts || 0) > 3600) {
        delete this.peers[k];
        removed++;
      }
    }

    for (const [box, items] of Object.entries(this.mail)) {
      const kept = items.filter((it) => now - it.ts <= MAIL_TTL_DEFAULT);
      removed += items.length - kept.length;
      if (kept.length === 0) delete this.mail[box];
      else this.mail[box] = kept;
    }

    for (const [h, item] of Object.entries(this.chunks)) {
      if (now - item.ts > CHUNK_TTL_DEFAULT) {
        delete this.chunks[h];
        removed++;
      }
    }

    for (const [cid, ch] of Object.entries(this.chans)) {
      const kept = (ch.posts || []).filter((p) => now - p.ts <= CHAN_TTL_DEFAULT);
      removed += (ch.posts || []).length - kept.length;
      ch.posts = kept;
      if (kept.length === 0 && !ch.meta) delete this.chans[cid];
    }

    for (const [rk, ts] of Object.entries(this.replay)) {
      if (now - ts > REPLAY_TTL_SEC) delete this.replay[rk];
    }

    for (const [sid, exp] of Object.entries(this.sessions)) {
      if (exp <= now) delete this.sessions[sid];
    }

    return removed;
  }

  async persistData() {
    await this.state.storage.put({
      peers: this.peers,
      mail: this.mail,
      chunks: this.chunks,
      chans: this.chans,
      stats: this.stats,
      toggles: this.toggles,
      limits: this.limits,
      invite_code: this.inviteCode,
      sessions: this.sessions,
    });
  }

  async fetch(req) {
    await this.ready;
    if (req.method === "OPTIONS") return corsPreflight();

    const url = new URL(req.url);
    const path = url.pathname;
    const originHost = url.host;

    // ── Admin Panel HTML ───────────────────────────────────────────
    const accept = req.headers.get("Accept") || "";
    if (req.method === "GET" && (path === "/panel" || (path === "/" && accept.includes("text/html")))) {
      return new Response(renderPanelHtml(), { status: 200, headers: panelSecurityHeaders() });
    }

    if (req.method === "GET" && path === "/health") {
      return jsonResp({ ok: true, service: "shade-cf-worker" });
    }

    // ── Admin Panel API ────────────────────────────────────────────
    if (path === "/panel/api/login" && req.method === "POST") {
      const body = await req.json().catch(() => ({}));
      const tok = String(body.token || "").trim();
      if (!timingSafeEqual(tok, this.effectiveAdminToken())) {
        return jsonResp({ ok: false, err: "توکن نامعتبر است." }, 401);
      }
      const sid = randomHex(24);
      this.sessions[sid] = nowSec() + 12 * 3600;
      await this.state.storage.put("sessions", this.sessions);
      const cookie = `${SESSION_COOKIE}=${sid}; Path=/panel; HttpOnly; SameSite=Strict; Secure; Max-Age=43200`;
      return jsonResp({ ok: true }, 200, { "Set-Cookie": cookie });
    }

    if (path === "/panel/api/logout" && req.method === "POST") {
      const sid = getCookie(req, SESSION_COOKIE);
      if (sid && this.sessions[sid]) {
        delete this.sessions[sid];
        await this.state.storage.put("sessions", this.sessions);
      }
      const cookie = `${SESSION_COOKIE}=; Path=/panel; HttpOnly; SameSite=Strict; Secure; Max-Age=0`;
      return jsonResp({ ok: true }, 200, { "Set-Cookie": cookie });
    }

    if (path === "/panel/api/state" && req.method === "GET") {
      if (!this.checkAuth(req)) return jsonResp({ ok: false, err: "unauthorized" }, 401);
      return jsonResp({
        ok: true,
        storage: "durable_object",
        tracker_code: `https://${originHost}#${this.serverKey}`,
        invite_code: this.inviteCode,
        toggles: this.toggles,
        limits: this.limits,
        stats: {
          requests: this.stats.requests,
          rate_limited: this.stats.rate_limited,
        },
      });
    }

    if (path === "/panel/api/action" && req.method === "POST") {
      if (!this.checkAuth(req)) return jsonResp({ ok: false, err: "unauthorized" }, 401);
      const body = await req.json().catch(() => ({}));
      const action = String(body.action || "");
      let msg = "انجام شد.";
      if (action === "prune") {
        const n = this.prune();
        msg = `پاکسازی کامل شد (${n} مورد منقضی حذف شد).`;
      } else if (action === "rotate_invite") {
        this.inviteCode = randomHex(8);
        msg = "کد دعوت جدید ساخته شد.";
      } else if (action === "set_toggles") {
        this.toggles = {
          pex: body.pex !== false,
          mail: body.mail !== false,
          chunks: body.chunks !== false,
          chans: body.chans !== false,
        };
        msg = "کلیدهای سرویس ذخیره شدند.";
      } else if (action === "set_limits") {
        const clamp = (v, lo, hi, fb) => {
          const n = Number(v);
          return Number.isFinite(n) ? Math.max(lo, Math.min(hi, Math.floor(n))) : fb;
        };
        this.limits = {
          max_blob: clamp(body.max_blob, 1024, 524288, MAX_BLOB_DEFAULT),
          max_box: clamp(body.max_box, 8, 2048, MAX_BOX_DEFAULT),
          max_chan_posts: clamp(body.max_chan_posts, 10, 2000, MAX_CHAN_POSTS_DEFAULT),
          rate_max: clamp(body.rate_max, 10, 5000, RATE_MAX_DEFAULT),
        };
        msg = "محدودیت‌ها ذخیره شدند.";
      } else {
        return jsonResp({ ok: false, err: "unknown action" }, 400);
      }
      await this.persistData();
      return jsonResp({ ok: true, msg });
    }

    // ── S.H.A.D.E JSON RPC API ─────────────────────────────────────
    if (req.method === "POST" && (path === "/api/rpc" || path === "/")) {
      this.stats.requests += 1;
      if (!this.checkRate()) {
        return jsonResp({ ok: false, err: "rate_limited" }, 429);
      }

      const raw = await req.text();
      if (raw.length > MAX_REQUEST_BYTES) {
        return jsonResp({ ok: false, err: "request too large" }, 413);
      }
      let payload;
      try {
        payload = JSON.parse(raw);
      } catch {
        return jsonResp({ ok: false, err: "bad json" }, 400);
      }
      if (!payload || typeof payload !== "object") {
        return jsonResp({ ok: false, err: "bad request" }, 400);
      }

      const res = await this.handleRpc(payload, originHost);
      return jsonResp(res);
    }

    // Minimal GET / fallback for non-browser clients
    if (req.method === "GET" && path === "/") {
      return jsonResp({
        ok: true,
        service: "shade-cf-worker",
        rpc: "/api/rpc",
        panel: "/panel",
        tracker_code: `https://${originHost}#${this.serverKey}`,
      });
    }

    return jsonResp({ ok: false, err: "not found" }, 404);
  }

  async handleRpc(req, originHost) {
    const op = String(req.op || "");
    const t = nowSec();
    const maxBlob = this.limits.max_blob || MAX_BLOB_DEFAULT;
    const maxBox = this.limits.max_box || MAX_BOX_DEFAULT;

    if (op === "ping") {
      return { ok: true, key: this.serverKey };
    }

    if (op === "whoami") {
      return { ok: true, host: "", port: 0 };
    }

    if (op === "peers") {
      if (!this.toggles.pex) return { ok: false, err: "pex disabled" };
      if (req.add && Array.isArray(req.add) && req.add.length >= 2) {
        const h = String(req.add[0] || "").trim().slice(0, 128);
        const p = Number(req.add[1]);
        const k = req.add[2] ? String(req.add[2]).trim().toLowerCase() : "";
        if (h && Number.isFinite(p) && p > 0 && p <= 65535 && (!k || isHex64(k))) {
          this.peers[`${h}:${p}`] = { host: h, port: p, key: k, ts: t };
          await this.state.storage.put("peers", this.peers);
        }
      }
      const list = Object.values(this.peers)
        .filter((p) => t - (p.ts || 0) <= 3600)
        .slice(0, 64)
        .map((p) => (p.key ? [p.host, p.port, p.key] : [p.host, p.port]));
      return { ok: true, peers: list };
    }

    if (this.toggles.allow_direct === false && !req.__via_proxy && ["put", "put_chunk", "chan_put", "gxput"].includes(op)) {
      return { ok: false, err: "tracker requires relays-only mode" };
    }
    if (op === "put") {
      if (!this.toggles.mail) return { ok: false, err: "mail disabled" };
      const box = req.box;
      const blobB64 = req.blob;
      const boxRaw = b64ToBytes(box);
      const blob = b64ToBytes(blobB64);
      if (!boxRaw || boxRaw.length !== 32 || !blob) {
        return { ok: false, err: "bad request" };
      }
      if (blob.length > maxBlob) return { ok: false, err: "quota" };
      if (!this.mail[box]) this.mail[box] = [];
      if (this.mail[box].length >= maxBox) return { ok: false, err: "mailbox full" };
      this.mail[box].push({ ts: t, blob: blobB64 });
      await this.state.storage.put("mail", this.mail);
      return { ok: true };
    }

    if (op === "fetch") {
      if (!this.toggles.mail) return { ok: false, err: "mail disabled" };
      if (!Array.isArray(req.reqs) || req.reqs.length > 64) {
        return { ok: false, err: "bad" };
      }
      const out = {};
      let mutated = false;
      for (const q of req.reqs) {
        if (!q || typeof q !== "object") continue;
        const { box, ts, nonce, sig } = q;
        if (typeof box !== "string" || typeof nonce !== "string" || typeof sig !== "string") continue;
        const tsNum = Number(ts);
        if (!Number.isFinite(tsNum) || Math.abs(t - tsNum) > FETCH_SKEW_SEC) continue;
        const rk = `${box}|${nonce}`;
        if (this.replay[rk]) continue;
        const pubRaw = b64ToBytes(box);
        const sigRaw = b64ToBytes(sig);
        if (!pubRaw || pubRaw.length !== 32 || !sigRaw || sigRaw.length !== 64) continue;
        const msgStr = `fetch|${box}|${ts}|${nonce}`;
        const valid = await verifyEd25519(pubRaw, sigRaw, new TextEncoder().encode(msgStr));
        if (!valid) continue;
        this.replay[rk] = t;
        const items = this.mail[box] || [];
        delete this.mail[box];
        if (items.length > 0) mutated = true;
        out[box] = items.map((it) => it.blob);
      }
      if (mutated) await this.state.storage.put("mail", this.mail);
      return { ok: true, blobs: out };
    }

    if (op === "put_chunk") {
      if (!this.toggles.chunks) return { ok: false, err: "chunks disabled" };
      const blob = b64ToBytes(req.blob);
      if (!blob) return { ok: false, err: "bad request" };
      if (blob.length > maxBlob) return { ok: false, err: "quota" };
      const h = await sha256Hex(blob);
      if (!this.chunks[h]) {
        this.chunks[h] = { ts: t, blob: req.blob };
      } else {
        this.chunks[h].ts = t;
      }
      await this.state.storage.put("chunks", this.chunks);
      return { ok: true, h };
    }

    if (op === "get_chunk") {
      if (!this.toggles.chunks) return { ok: false, err: "chunks disabled" };
      const h = String(req.h || "").toLowerCase();
      if (!isHex64(h)) return { ok: false, blob: null };
      const item = this.chunks[h];
      if (!item) return { ok: false, blob: null };
      item.ts = t;
      return { ok: true, blob: item.blob };
    }

    if (op === "chan_put") {
      if (!this.toggles.chans) return { ok: false, err: "channels disabled" };
      const cid = String(req.id || "").toLowerCase();
      if (!isHex64(cid)) return { ok: false, err: "bad id" };
      const blobB64 = req.blob;
      const blob = b64ToBytes(blobB64);
      if (!blob || blob.length > maxBlob) return { ok: false, err: "bad blob" };

      if (!this.chans[cid]) this.chans[cid] = { seq: 0, meta: null, rot: [], posts: [] };
      const ch = this.chans[cid];

      if (req.meta === true || req.kind === "meta") {
        ch.meta = blobB64;
        await this.state.storage.put("chans", this.chans);
        return { ok: true };
      }

      ch.seq = (ch.seq || 0) + 1;
      ch.posts.push({ seq: ch.seq, ts: t, blob: blobB64 });
      const cap = this.limits.max_chan_posts || MAX_CHAN_POSTS_DEFAULT;
      if (ch.posts.length > cap) ch.posts = ch.posts.slice(-cap);
      await this.state.storage.put("chans", this.chans);
      return { ok: true, seq: ch.seq };
    }

    if (op === "chan_meta") {
      if (!this.toggles.chans) return { ok: false, err: "channels disabled" };
      const cid = String(req.id || "").toLowerCase();
      const ch = this.chans[cid];
      return { ok: true, meta: ch ? ch.meta : null, rot: ch ? ch.rot || [] : [] };
    }

    if (op === "chan_get") {
      if (!this.toggles.chans) return { ok: false, err: "channels disabled" };
      const cid = String(req.id || "").toLowerCase();
      if (!isHex64(cid)) return { ok: false, err: "bad" };
      const since = Number(req.since || 0);
      const limit = Math.max(0, Math.min(100, Number(req.limit ?? 100)));
      const ch = this.chans[cid];
      if (!ch) return { ok: true, posts: [], meta: null, rot: [] };
      const posts = (ch.posts || [])
        .filter((p) => p.seq > since)
        .slice(0, limit)
        .map((p) => [p.seq, p.blob]);
      return { ok: true, posts, meta: ch.meta || null, rot: ch.rot || [] };
    }

    if (op === "proxy") {
      const target = req.target;
      const innerReq = req.req;
      if (!Array.isArray(target) || target.length < 2 || !innerReq) {
        return { ok: false, err: "bad target" };
      }
      const thost = String(target[0] || "").trim();
      const tport = Number(target[1] || 443);
      if (thost === originHost || thost === `${originHost}:${tport}`) {
        return { ok: false, err: "loop" };
      }
      if (thost.startsWith("https://") || thost.startsWith("http://")) {
        try {
          const url = new URL(thost);
          if (url.host === originHost) return { ok: false, err: "loop" };
          const rpcUrl = url.pathname && url.pathname !== "/" ? url.toString() : `${url.origin}/api/rpc`;
          const fwd = await fetch(rpcUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(innerReq),
          });
          const data = await fwd.json();
          return { ok: true, resp: data };
        } catch (e) {
          return { ok: false, err: `proxy failed: ${e.message}` };
        }
      }
      return { ok: false, err: "raw TCP proxy unsupported on Cloudflare Workers; use HTTPS target" };
    }

    if (op === "onion") {
      return {
        ok: false,
        err: "onion unsealing requires an X25519 static secret configured in Worker env (ONION_PRIV_HEX); use direct HTTPS RPC or TCP Noise relay",
      };
    }

    return { ok: false, err: "unknown op" };
  }
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return corsPreflight();
    const id = env.SHADE_TRACKER.idFromName("global");
    const stub = env.SHADE_TRACKER.get(id);
    return stub.fetch(request);
  },
};
