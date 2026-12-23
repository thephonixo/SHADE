/**
 * S.H.A.D.E — Single-File Cloudflare Worker Tracker (Dashboard Paste/Upload Edition)
 * NO Durable Objects, NO wrangler CLI, NO migrations required!
 *
 * How to deploy:
 *   1. Cloudflare Dashboard -> Workers & Pages -> Create Worker -> Edit code
 *   2. Replace everything with this file's contents.
 *   3. Change DEFAULT_ADMIN_TOKEN below (OR set secret `ADMIN_TOKEN` in Settings -> Variables & Secrets).
 *   4. (Optional for persistence across restarts) Settings -> Bindings -> Add KV Namespace named `SHADE_KV`.
 *   5. Click Deploy -> Open `https://<your-worker>.workers.dev/panel` -> Copy the tracker code!
 */

// ╔══════════════════════════════════════════════════════════════════════════╗
// ║ IMPORTANT: CHANGE THIS TOKEN BEFORE CLICKING DEPLOY!                     ║
// ║ (Or leave it and set `ADMIN_TOKEN` in Worker Settings -> Variables.)     ║
// ╚══════════════════════════════════════════════════════════════════════════╝
const DEFAULT_ADMIN_TOKEN = "CHANGE_ME_BEFORE_DEPLOY";

const KV_KEY = "shade_tracker_state_v1";
const MAX_BLOB_DEFAULT = 262144; // 256 KiB
const MAX_BOX_DEFAULT = 256;
const MAIL_TTL_DEFAULT = 7 * 24 * 3600;
const CHUNK_TTL_DEFAULT = 14 * 24 * 3600;
const CHAN_TTL_DEFAULT = 30 * 24 * 3600;
const MAX_CHAN_POSTS_DEFAULT = 200;
const REPLAY_TTL_SEC = 600;
const FETCH_SKEW_SEC = 300;
const RATE_WINDOW_SEC = 60;
const RATE_MAX_DEFAULT = 240;
const SESSION_COOKIE = "shade_panel_sess";
const MAX_REQUEST_BYTES = 1024 * 1024; // 1 MiB

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function isHex64(s) {
  return typeof s === "string" && s.length === 64 && /^[0-9a-fA-F]{64}$/.test(s);
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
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
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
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

function panelSecurityHeaders() {
  return {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy":
      "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
  };
}

function freshState() {
  return {
    server_key: randomHex(32),
    invite_code: randomHex(8),
    toggles: { pex: true, mail: true, chunks: true, chans: true, allow_direct: true },
    limits: {
      max_blob: MAX_BLOB_DEFAULT,
      max_box: MAX_BOX_DEFAULT,
      max_chan_posts: MAX_CHAN_POSTS_DEFAULT,
      rate_max: RATE_MAX_DEFAULT,
    },
    stats: { requests: 0, rate_limited: 0 },
    peers: {},
    mail: {},
    chunks: {},
    chans: {},
    sessions: {},
    replay: {},
  };
}

function hasKV(env) {
  return !!(env && env.SHADE_KV && typeof env.SHADE_KV.get === "function" && typeof env.SHADE_KV.put === "function");
}

async function loadState(env) {
  if (hasKV(env)) {
    const raw = await env.SHADE_KV.get(KV_KEY, "json").catch(() => null);
    if (raw && typeof raw === "object" && isHex64(raw.server_key)) {
      raw.toggles = raw.toggles || { pex: true, mail: true, chunks: true, chans: true, allow_direct: true };
      raw.limits = raw.limits || {
        max_blob: MAX_BLOB_DEFAULT,
        max_box: MAX_BOX_DEFAULT,
        max_chan_posts: MAX_CHAN_POSTS_DEFAULT,
        rate_max: RATE_MAX_DEFAULT,
      };
      raw.stats = raw.stats || { requests: 0, rate_limited: 0 };
      raw.peers = raw.peers || {};
      raw.mail = raw.mail || {};
      raw.chunks = raw.chunks || {};
      raw.chans = raw.chans || {};
      raw.sessions = raw.sessions || {};
      raw.replay = raw.replay || {};
      return raw;
    }
    const init = freshState();
    await env.SHADE_KV.put(KV_KEY, JSON.stringify(init));
    return init;
  }

  if (!globalThis.__SHADE_STATE) {
    globalThis.__SHADE_STATE = freshState();
  }
  return globalThis.__SHADE_STATE;
}

async function saveState(env, st) {
  if (hasKV(env)) {
    await env.SHADE_KV.put(KV_KEY, JSON.stringify(st));
  } else {
    globalThis.__SHADE_STATE = st;
  }
}

function getRateMap() {
  if (!globalThis.__SHADE_RATE) globalThis.__SHADE_RATE = new Map();
  return globalThis.__SHADE_RATE;
}

function checkRate(st) {
  // Blind global bucket: never reads, hashes, or stores client IPs.
  const rm = getRateMap();
  const t = nowSec();
  let e = rm.get("global");
  if (!e || t - e.start >= RATE_WINDOW_SEC) {
    e = { start: t, count: 0 };
    rm.set("global", e);
  }
  e.count += 1;
  if (e.count > (st.limits.rate_max || RATE_MAX_DEFAULT) * 4) {
    st.stats.rate_limited += 1;
    return false;
  }
  return true;
}

function effectiveAdminToken(env) {
  const fromEnv = env && env.ADMIN_TOKEN ? String(env.ADMIN_TOKEN).trim() : "";
  return fromEnv || DEFAULT_ADMIN_TOKEN;
}

function checkAuth(req, env, st) {
  const expected = effectiveAdminToken(env);
  const hdr = req.headers.get("X-Shade-Token") || "";
  if (hdr && timingSafeEqual(hdr, expected)) return true;
  const auth = req.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ") && timingSafeEqual(auth.slice(7).trim(), expected)) return true;
  const sid = getCookie(req, SESSION_COOKIE);
  if (sid && st.sessions[sid] && st.sessions[sid] > nowSec()) return true;
  return false;
}

function pruneState(st, now = nowSec()) {
  let removed = 0;
  for (const [k, p] of Object.entries(st.peers)) {
    if (now - (p.ts || 0) > 3600) { delete st.peers[k]; removed++; }
  }
  for (const [box, items] of Object.entries(st.mail)) {
    const kept = items.filter((it) => now - it.ts <= MAIL_TTL_DEFAULT);
    removed += items.length - kept.length;
    if (kept.length === 0) delete st.mail[box];
    else st.mail[box] = kept;
  }
  for (const [h, item] of Object.entries(st.chunks)) {
    if (now - item.ts > CHUNK_TTL_DEFAULT) { delete st.chunks[h]; removed++; }
  }
  for (const [cid, ch] of Object.entries(st.chans)) {
    const kept = (ch.posts || []).filter((p) => now - p.ts <= CHAN_TTL_DEFAULT);
    removed += (ch.posts || []).length - kept.length;
    ch.posts = kept;
    if (kept.length === 0 && !ch.meta) delete st.chans[cid];
  }
  for (const [rk, ts] of Object.entries(st.replay)) {
    if (now - ts > REPLAY_TTL_SEC) delete st.replay[rk];
  }
  for (const [sid, exp] of Object.entries(st.sessions)) {
    if (exp <= now) delete st.sessions[sid];
  }
  return removed;
}

async function handleRpc(st, req, originHost) {
  const op = String(req.op || "");
  const t = nowSec();
  const maxBlob = st.limits.max_blob || MAX_BLOB_DEFAULT;
  const maxBox = st.limits.max_box || MAX_BOX_DEFAULT;
  let dirty = false;

  if (op === "ping") {
    return { resp: { ok: true, key: st.server_key }, dirty };
  }

  if (op === "whoami") {
    return { resp: { ok: true, host: "", port: 0 }, dirty };
  }

  if (op === "peers") {
    if (!st.toggles.pex) return { resp: { ok: false, err: "pex disabled" }, dirty };
    if (req.add && Array.isArray(req.add) && req.add.length >= 2) {
      const h = String(req.add[0] || "").trim().slice(0, 128);
      const p = Number(req.add[1]);
      const k = req.add[2] ? String(req.add[2]).trim().toLowerCase() : "";
      if (h && Number.isFinite(p) && p > 0 && p <= 65535 && (!k || isHex64(k))) {
        st.peers[`${h}:${p}`] = { host: h, port: p, key: k, ts: t };
        dirty = true;
      }
    }
    const list = Object.values(st.peers)
      .filter((p) => t - (p.ts || 0) <= 3600)
      .slice(0, 64)
      .map((p) => (p.key ? [p.host, p.port, p.key] : [p.host, p.port]));
    return { resp: { ok: true, peers: list }, dirty };
  }

  if (st.toggles.allow_direct === false && !req.__via_proxy && ["put", "put_chunk", "chan_put", "gxput"].includes(op)) {
    return { resp: { ok: false, err: "tracker requires relays-only mode" }, dirty };
  }
  if (op === "put") {
    if (!st.toggles.mail) return { resp: { ok: false, err: "mail disabled" }, dirty };
    const box = req.box;
    const blobB64 = req.blob;
    const boxRaw = b64ToBytes(box);
    const blob = b64ToBytes(blobB64);
    if (!boxRaw || boxRaw.length !== 32 || !blob) {
      return { resp: { ok: false, err: "bad request" }, dirty };
    }
    if (blob.length > maxBlob) return { resp: { ok: false, err: "quota" }, dirty };
    if (!st.mail[box]) st.mail[box] = [];
    if (st.mail[box].length >= maxBox) return { resp: { ok: false, err: "mailbox full" }, dirty };
    st.mail[box].push({ ts: t, blob: blobB64 });
    dirty = true;
    return { resp: { ok: true }, dirty };
  }

  if (op === "fetch") {
    if (!st.toggles.mail) return { resp: { ok: false, err: "mail disabled" }, dirty };
    if (!Array.isArray(req.reqs) || req.reqs.length > 64) {
      return { resp: { ok: false, err: "bad" }, dirty };
    }
    const out = {};
    for (const q of req.reqs) {
      if (!q || typeof q !== "object") continue;
      const { box, ts, nonce, sig } = q;
      if (typeof box !== "string" || typeof nonce !== "string" || typeof sig !== "string") continue;
      const tsNum = Number(ts);
      if (!Number.isFinite(tsNum) || Math.abs(t - tsNum) > FETCH_SKEW_SEC) continue;
      const rk = `${box}|${nonce}`;
      if (st.replay[rk]) continue;
      const pubRaw = b64ToBytes(box);
      const sigRaw = b64ToBytes(sig);
      if (!pubRaw || pubRaw.length !== 32 || !sigRaw || sigRaw.length !== 64) continue;
      const msgStr = `fetch|${box}|${ts}|${nonce}`;
      const valid = await verifyEd25519(pubRaw, sigRaw, new TextEncoder().encode(msgStr));
      if (!valid) continue;
      st.replay[rk] = t;
      const items = st.mail[box] || [];
      delete st.mail[box];
      if (items.length > 0) dirty = true;
      out[box] = items.map((it) => it.blob);
    }
    return { resp: { ok: true, blobs: out }, dirty };
  }

  if (op === "put_chunk") {
    if (!st.toggles.chunks) return { resp: { ok: false, err: "chunks disabled" }, dirty };
    const blob = b64ToBytes(req.blob);
    if (!blob) return { resp: { ok: false, err: "bad request" }, dirty };
    if (blob.length > maxBlob) return { resp: { ok: false, err: "quota" }, dirty };
    const h = await sha256Hex(blob);
    if (!st.chunks[h]) {
      st.chunks[h] = { ts: t, blob: req.blob };
      dirty = true;
    } else {
      st.chunks[h].ts = t;
    }
    return { resp: { ok: true, h }, dirty };
  }

  if (op === "get_chunk") {
    if (!st.toggles.chunks) return { resp: { ok: false, err: "chunks disabled" }, dirty };
    const h = String(req.h || "").toLowerCase();
    if (!isHex64(h)) return { resp: { ok: false, blob: null }, dirty };
    const item = st.chunks[h];
    if (!item) return { resp: { ok: false, blob: null }, dirty };
    item.ts = t;
    return { resp: { ok: true, blob: item.blob }, dirty };
  }

  if (op === "chan_put") {
    if (!st.toggles.chans) return { resp: { ok: false, err: "channels disabled" }, dirty };
    const cid = String(req.id || "").toLowerCase();
    if (!isHex64(cid)) return { resp: { ok: false, err: "bad id" }, dirty };
    const blob = b64ToBytes(req.blob);
    if (!blob || blob.length > maxBlob) return { resp: { ok: false, err: "bad blob" }, dirty };
    if (!st.chans[cid]) st.chans[cid] = { seq: 0, meta: null, rot: [], posts: [] };
    const ch = st.chans[cid];
    if (req.meta === true || req.kind === "meta") {
      ch.meta = req.blob;
      dirty = true;
      return { resp: { ok: true }, dirty };
    }
    ch.seq = (ch.seq || 0) + 1;
    ch.posts.push({ seq: ch.seq, ts: t, blob: req.blob });
    const cap = st.limits.max_chan_posts || MAX_CHAN_POSTS_DEFAULT;
    if (ch.posts.length > cap) ch.posts = ch.posts.slice(-cap);
    dirty = true;
    return { resp: { ok: true, seq: ch.seq }, dirty };
  }

  if (op === "chan_meta") {
    if (!st.toggles.chans) return { resp: { ok: false, err: "channels disabled" }, dirty };
    const cid = String(req.id || "").toLowerCase();
    const ch = st.chans[cid];
    return { resp: { ok: true, meta: ch ? ch.meta : null, rot: ch ? ch.rot || [] : [] }, dirty };
  }

  if (op === "chan_get") {
    if (!st.toggles.chans) return { resp: { ok: false, err: "channels disabled" }, dirty };
    const cid = String(req.id || "").toLowerCase();
    if (!isHex64(cid)) return { resp: { ok: false, err: "bad" }, dirty };
    const since = Number(req.since || 0);
    const limit = Math.max(0, Math.min(100, Number(req.limit ?? 100)));
    const ch = st.chans[cid];
    if (!ch) return { resp: { ok: true, posts: [], meta: null, rot: [] }, dirty };
    const posts = (ch.posts || [])
      .filter((p) => p.seq > since)
      .slice(0, limit)
      .map((p) => [p.seq, p.blob]);
    return { resp: { ok: true, posts, meta: ch.meta || null, rot: ch.rot || [] }, dirty };
  }

  if (op === "proxy") {
    const target = req.target;
    const innerReq = req.req;
    if (!Array.isArray(target) || target.length < 2 || !innerReq) {
      return { resp: { ok: false, err: "bad target" }, dirty };
    }
    const thost = String(target[0] || "").trim();
    const tport = Number(target[1] || 443);
    if (thost === originHost || thost === `${originHost}:${tport}`) {
      return { resp: { ok: false, err: "loop" }, dirty };
    }
    if (thost.startsWith("https://") || thost.startsWith("http://")) {
      try {
        const u = new URL(thost);
        if (u.host === originHost) return { resp: { ok: false, err: "loop" }, dirty };
        const rpcUrl = u.pathname && u.pathname !== "/" ? u.toString() : `${u.origin}/api/rpc`;
        const fwd = await fetch(rpcUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(innerReq),
        });
        return { resp: { ok: true, resp: await fwd.json() }, dirty };
      } catch (e) {
        return { resp: { ok: false, err: `proxy failed: ${e.message}` }, dirty };
      }
    }
    return { resp: { ok: false, err: "raw TCP proxy unsupported on Cloudflare Workers; use HTTPS target" }, dirty };
  }

  if (op === "onion") {
    return {
      resp: {
        ok: false,
        err: "onion unsealing requires an X25519 static secret; use direct HTTPS RPC or TCP Noise relay",
      },
      dirty,
    };
  }

  return { resp: { ok: false, err: "unknown op" }, dirty };
}

function renderPanelHtml() {
  return `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>S.H.A.D.E — Dashboard Worker Panel</title>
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
  h1{font-size:20px;margin:0}
  .sub{font-size:12px;color:var(--muted)}
  .badge{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700;background:#1e293b;color:#cbd5e1;border:1px solid var(--border)}
  .badge.kv{background:rgba(34,197,94,.16);color:#86efac;border-color:rgba(34,197,94,.35)}
  .badge.mem{background:rgba(245,158,11,.16);color:#fcd34d;border-color:rgba(245,158,11,.35)}
  .card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--border);border-radius:14px;padding:16px;margin-bottom:14px;box-shadow:0 10px 30px rgba(0,0,0,.35)}
  .warnbox{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.35);color:#fde68a;border-radius:10px;padding:10px 12px;font-size:12px;margin-bottom:12px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:14px}
  .stat{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px}
  .stat .k{font-size:11px;color:var(--muted);margin-bottom:6px}
  .stat .v{font-size:24px;font-weight:700;font-variant-numeric:tabular-nums}
  .row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
  .code{direction:ltr;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;background:var(--code);border:1px solid var(--border);border-radius:9px;padding:10px 12px;color:#c7d2fe;word-break:break-all;flex:1;min-width:220px}
  button{background:#1f2737;color:var(--text);border:1px solid var(--border);border-radius:9px;padding:8px 13px;font-size:12px;font-weight:600;cursor:pointer;transition:.15s}
  button:hover{border-color:#3a4661;background:#263044}
  button.primary{background:var(--accent);border-color:transparent;color:#fff}
  button.danger{border-color:#5b232a;color:#fca5a5}
  input[type=password],input[type=number]{background:var(--code);color:var(--text);border:1px solid var(--border);border-radius:9px;padding:9px 11px;font-size:13px;outline:none}
  .toggle{display:flex;align-items:center;gap:8px;background:var(--code);border:1px solid var(--border);border-radius:9px;padding:8px 12px;font-size:12px;cursor:pointer}
  table{width:100%;border-collapse:collapse;font-size:12px;direction:ltr}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}
  th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase}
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
        <h1>S.H.A.D.E Worker Tracker</h1>
        <div class="sub">نسخه تک‌فایل داشبورد Cloudflare (بدون نیاز به wrangler یا Durable Object)</div>
      </div>
    </div>
    <div class="row">
      <span class="badge hidden" id="storageBadge">—</span>
      <label class="toggle"><input type="checkbox" id="autoRef" checked /> بروزرسانی خودکار</label>
      <button onclick="loadState()">تازه‌سازی</button>
      <button class="danger hidden" id="logoutBtn" onclick="doLogout()">خروج</button>
    </div>
  </div>

  <div class="card" id="loginCard">
    <div style="font-size:14px;font-weight:700;margin-bottom:8px">ورود به پنل مدیریت</div>
    <div class="sub" style="margin-bottom:12px">مقدار <code>ADMIN_TOKEN</code> (یا <code>DEFAULT_ADMIN_TOKEN</code> بالای فایل) را وارد کنید.</div>
    <div class="row">
      <input type="password" id="tokInput" placeholder="Admin Token..." style="flex:1;min-width:220px;direction:ltr" />
      <button class="primary" onclick="doLogin()">ورود</button>
    </div>
    <div class="msg err" id="loginErr"></div>
  </div>

  <div id="dash" class="hidden">
    <div class="warnbox hidden" id="defaultTokWarn">هشدار امنیتی: هنوز از توکن پیش‌فرض استفاده می‌کنید! حتماً در تنظیمات Worker متغیر <code>ADMIN_TOKEN</code> را تنظیم کنید یا <code>DEFAULT_ADMIN_TOKEN</code> را تغییر دهید.</div>

    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:8px">کد ترکر کاستوم (Cloudflare Worker)</div>
      <div class="row">
        <div class="code" id="trackerCode">—</div>
        <button onclick="toggleMask()" id="maskBtn">مخفی‌سازی</button>
        <button class="primary" onclick="copyCode()">کپی کد</button>
      </div>
      <div class="sub" style="margin-top:8px">این کد را در S.H.A.D.E ← <b>تنظیمات متفرقه — ترکر کاستوم</b> وارد کنید.</div>
    </div>

    <div class="grid">
      <div class="stat"><div class="k">وضعیت رله</div><div class="v" style="color:var(--ok);font-size:18px">آنلاین • کور</div></div>
      <div class="stat"><div class="k">کل درخواست‌ها</div><div class="v" id="sReqs">0</div></div>
      <div class="stat"><div class="k">محدودشده (Rate-Limit)</div><div class="v" id="sRate">0</div></div>
    </div>

    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:10px">کلیدهای سرویس و عملیات سریع</div>
      <div class="row" style="margin-bottom:12px">
        <label class="toggle"><input type="checkbox" id="tgPex" onchange="saveToggles()" /> PEX</label>
        <label class="toggle"><input type="checkbox" id="tgMail" onchange="saveToggles()" /> Mail</label>
        <label class="toggle"><input type="checkbox" id="tgChunks" onchange="saveToggles()" /> Chunks</label>
        <label class="toggle"><input type="checkbox" id="tgChans" onchange="saveToggles()" /> Channels</label>
        <label class="toggle"><input type="checkbox" id="tgDirect" onchange="saveToggles()" /> Direct Sends</label>
      </div>
      <div class="row">
        <button onclick="doAction('prune')">پاکسازی داده‌های منقضی (Prune Now)</button>
        <button onclick="doAction('rotate_invite')">چرخاندن کد دعوت (Rotate Invite)</button>
        <span class="sub">کد دعوت: <code id="invCode" style="direction:ltr;color:#cbd5e1">—</code></span>
      </div>
      <div class="msg" id="actMsg"></div>
    </div>

    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:10px">محدودیت‌های قابل تنظیم</div>
      <div class="row">
        <label class="lbl">حداکثر سایز بسته<input type="number" id="limBlob" min="1024" max="524288" /></label>
        <label class="lbl">حداکثر بسته در صندوق<input type="number" id="limBox" min="8" max="2048" /></label>
        <label class="lbl">حداکثر پست کانال<input type="number" id="limPosts" min="10" max="2000" /></label>
        <label class="lbl">درخواست در دقیقه<input type="number" id="limRate" min="10" max="5000" /></label>
        <button class="primary" style="margin-top:16px" onclick="saveLimits()">ذخیره</button>
      </div>
    </div>


  </div>
</div>

<script>
let rawCode = "", masked = false, timer = null;
function setMsg(id, t, err=false){ const el=document.getElementById(id); el.textContent=t||""; el.className="msg"+(err?" err":""); }
function esc(s){ return String(s||"").replace(/[&<>"']/g, m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
function renderCode(){
  const el=document.getElementById("trackerCode");
  if(!rawCode){el.textContent="—";return;}
  if(!masked){el.textContent=rawCode;return;}
  const i=rawCode.indexOf("#");
  el.textContent=i===-1?"••••••":rawCode.slice(0,i+1)+"•".repeat(16);
}
function toggleMask(){ masked=!masked; document.getElementById("maskBtn").textContent=masked?"نمایش":"مخفی‌سازی"; renderCode(); }
async function copyCode(){ if(!rawCode)return; await navigator.clipboard.writeText(rawCode); setMsg("actMsg","کد ترکر کپی شد."); }
async function doLogin(){
  setMsg("loginErr","");
  const token=document.getElementById("tokInput").value.trim();
  const r=await fetch("/panel/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token})});
  const d=await r.json().catch(()=>({ok:false}));
  if(!r.ok||!d.ok){ setMsg("loginErr",d.err||"توکن نامعتبر است.",true); return; }
  document.getElementById("tokInput").value="";
  await loadState();
}
async function doLogout(){
  await fetch("/panel/api/logout",{method:"POST"});
  document.getElementById("dash").classList.add("hidden");
  document.getElementById("logoutBtn").classList.add("hidden");
  document.getElementById("storageBadge").classList.add("hidden");
  document.getElementById("loginCard").classList.remove("hidden");
}
async function loadState(){
  const r=await fetch("/panel/api/state",{cache:"no-store"});
  if(r.status===401){
    document.getElementById("dash").classList.add("hidden");
    document.getElementById("logoutBtn").classList.add("hidden");
    document.getElementById("storageBadge").classList.add("hidden");
    document.getElementById("loginCard").classList.remove("hidden");
    return;
  }
  const d=await r.json(); if(!d.ok)return;
  document.getElementById("loginCard").classList.add("hidden");
  document.getElementById("dash").classList.remove("hidden");
  document.getElementById("logoutBtn").classList.remove("hidden");
  const sb=document.getElementById("storageBadge");
  sb.classList.remove("hidden");
  if(d.storage==="kv"){ sb.textContent="KV Persistent"; sb.className="badge kv"; }
  else { sb.textContent="In-Memory (bind SHADE_KV for persistence)"; sb.className="badge mem"; }
  document.getElementById("defaultTokWarn").classList.toggle("hidden", !d.using_default_token);
  rawCode=d.tracker_code||""; renderCode();
  document.getElementById("sReqs").textContent=d.stats.requests;
  document.getElementById("sRate").textContent=d.stats.rate_limited;
  document.getElementById("invCode").textContent=d.invite_code||"none";
  document.getElementById("tgPex").checked=!!d.toggles.pex;
  document.getElementById("tgMail").checked=!!d.toggles.mail;
  document.getElementById("tgChunks").checked=!!d.toggles.chunks;
  document.getElementById("tgChans").checked=!!d.toggles.chans;
  document.getElementById("tgDirect").checked=d.toggles.allow_direct!==false;
  document.getElementById("limBlob").value=d.limits.max_blob;
  document.getElementById("limBox").value=d.limits.max_box;
  document.getElementById("limPosts").value=d.limits.max_chan_posts;
  document.getElementById("limRate").value=d.limits.rate_max;

}
async function doAction(action, payload={}){
  const r=await fetch("/panel/api/action",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action,...payload})});
  const d=await r.json().catch(()=>({ok:false}));
  if(!r.ok||!d.ok){ setMsg("actMsg",d.err||"خطا",true); return; }
  setMsg("actMsg",d.msg||"انجام شد."); await loadState();
}
function saveToggles(){ doAction("set_toggles",{pex:tgPex.checked,mail:tgMail.checked,chunks:tgChunks.checked,chans:tgChans.checked,allow_direct:tgDirect.checked}); }
function saveLimits(){ doAction("set_limits",{max_blob:Number(limBlob.value),max_box:Number(limBox.value),max_chan_posts:Number(limPosts.value),rate_max:Number(limRate.value)}); }
function setupTimer(){ if(timer)clearInterval(timer); timer=setInterval(()=>{ if(autoRef.checked && !dash.classList.contains("hidden")) loadState(); },5000); }
loadState(); setupTimer();
</script>
</body>
</html>`;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return corsPreflight();

    const url = new URL(request.url);
    const path = url.pathname;
    const originHost = url.host;
    const accept = request.headers.get("Accept") || "";

    if (request.method === "GET" && (path === "/panel" || (path === "/" && accept.includes("text/html")))) {
      return new Response(renderPanelHtml(), { status: 200, headers: panelSecurityHeaders() });
    }
    if (request.method === "GET" && path === "/health") {
      return jsonResp({ ok: true, service: "shade-cf-dashboard-worker", storage: hasKV(env) ? "kv" : "memory" });
    }

    const st = await loadState(env);

    if (path === "/panel/api/login" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const tok = String(body.token || "").trim();
      if (!timingSafeEqual(tok, effectiveAdminToken(env))) {
        return jsonResp({ ok: false, err: "توکن نامعتبر است." }, 401);
      }
      const sid = randomHex(24);
      st.sessions[sid] = nowSec() + 12 * 3600;
      await saveState(env, st);
      const cookie = `${SESSION_COOKIE}=${sid}; Path=/panel; HttpOnly; SameSite=Strict; Secure; Max-Age=43200`;
      return jsonResp({ ok: true }, 200, { "Set-Cookie": cookie });
    }

    if (path === "/panel/api/logout" && request.method === "POST") {
      const sid = getCookie(request, SESSION_COOKIE);
      if (sid && st.sessions[sid]) {
        delete st.sessions[sid];
        await saveState(env, st);
      }
      const cookie = `${SESSION_COOKIE}=; Path=/panel; HttpOnly; SameSite=Strict; Secure; Max-Age=0`;
      return jsonResp({ ok: true }, 200, { "Set-Cookie": cookie });
    }

    if (path === "/panel/api/state" && request.method === "GET") {
      if (!checkAuth(request, env, st)) return jsonResp({ ok: false, err: "unauthorized" }, 401);
      const usingDefault = !(env && env.ADMIN_TOKEN) && DEFAULT_ADMIN_TOKEN === "CHANGE_ME_BEFORE_DEPLOY";
      return jsonResp({
        ok: true,
        storage: hasKV(env) ? "kv" : "memory",
        using_default_token: usingDefault,
        tracker_code: `https://${originHost}#${st.server_key}`,
        invite_code: st.invite_code,
        toggles: st.toggles,
        limits: st.limits,
        stats: {
          requests: st.stats.requests,
          rate_limited: st.stats.rate_limited,
        },
      });
    }

    if (path === "/panel/api/action" && request.method === "POST") {
      if (!checkAuth(request, env, st)) return jsonResp({ ok: false, err: "unauthorized" }, 401);
      const body = await request.json().catch(() => ({}));
      const action = String(body.action || "");
      let msg = "انجام شد.";
      if (action === "prune") {
        const n = pruneState(st);
        msg = `پاکسازی کامل شد (${n} مورد منقضی حذف شد).`;
      } else if (action === "rotate_invite") {
        st.invite_code = randomHex(8);
        msg = "کد دعوت جدید ساخته شد.";
      } else if (action === "set_toggles") {
        st.toggles = {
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
        st.limits = {
          max_blob: clamp(body.max_blob, 1024, 524288, MAX_BLOB_DEFAULT),
          max_box: clamp(body.max_box, 8, 2048, MAX_BOX_DEFAULT),
          max_chan_posts: clamp(body.max_chan_posts, 10, 2000, MAX_CHAN_POSTS_DEFAULT),
          rate_max: clamp(body.rate_max, 10, 5000, RATE_MAX_DEFAULT),
        };
        msg = "محدودیت‌ها ذخیره شدند.";
      } else {
        return jsonResp({ ok: false, err: "unknown action" }, 400);
      }
      await saveState(env, st);
      return jsonResp({ ok: true, msg });
    }

    if (request.method === "POST" && (path === "/api/rpc" || path === "/")) {
      st.stats.requests += 1;
      if (!checkRate(st)) {
        return jsonResp({ ok: false, err: "rate_limited" }, 429);
      }
      const raw = await request.text();
      if (raw.length > MAX_REQUEST_BYTES) {
        return jsonResp({ ok: false, err: "request too large" }, 413);
      }
      let payload;
      try { payload = JSON.parse(raw); } catch { return jsonResp({ ok: false, err: "bad json" }, 400); }
      if (!payload || typeof payload !== "object") {
        return jsonResp({ ok: false, err: "bad request" }, 400);
      }
      const { resp, dirty } = await handleRpc(st, payload, originHost);
      if (dirty) await saveState(env, st);
      return jsonResp(resp);
    }

    if (request.method === "GET" && path === "/") {
      return jsonResp({
        ok: true,
        service: "shade-cf-dashboard-worker",
        storage: hasKV(env) ? "kv" : "memory",
        rpc: "/api/rpc",
        panel: "/panel",
        tracker_code: `https://${originHost}#${st.server_key}`,
      });
    }

    return jsonResp({ ok: false, err: "not found" }, 404);
  },
};
