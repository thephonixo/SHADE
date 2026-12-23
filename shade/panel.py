"""Password-protected Web Admin Dashboard for the S.H.A.D.E Tracker.

Bound to 127.0.0.1 by default (or custom --panel-host). Requires an admin password:
- On first run (no tracker_admin.json and no --admin-pass), the web UI lets the operator
  set the admin password (stored as PBKDF2-HMAC-SHA256 + salt in tracker_admin.json).
- All /api/state, /api/set, /api/flush routes require a valid authenticated session cookie
  or X-Session header.
"""
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.parse

CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)
STATUS = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    413: "Payload Too Large",
}
TOGGLES = ("pex", "mail", "chunks", "chans", "nat_relay", "punch")
LIMITS = {
    "peer_ttl": (30, 7 * 86400),
    "max_store_mb": (1, 4096),
    "rate": (1, 100000),
    "write_rate": (1, 100000),
}
FLUSH = ("mail", "chunks", "chans", "peers", "all")


def _hash_pw(pw: str, salt: bytes | None = None) -> dict:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 120_000)
    return {"salt": salt.hex(), "hash": dk.hex()}


def _verify_pw(pw: str, rec: dict) -> bool:
    try:
        salt = bytes.fromhex(rec["salt"])
        expected = bytes.fromhex(rec["hash"])
        got = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(got, expected)
    except Exception:
        return False


def _flush(srv, what):
    """Wipe what the tracker keeps in RAM."""
    if what in ("mail", "all"):
        srv.mail.clear()
        srv.mail_bytes = 0
    if what in ("chunks", "all"):
        srv.chunks.clear()
        srv.chunk_bytes = 0
    if what in ("chans", "all"):
        srv.chans.clear()
        srv.chan_bytes = 0
    if what in ("peers", "all"):
        srv.peers.clear()
        srv.nat.clear()
    if what == "all":
        for v in srv.results.values():
            if v["resp"] is None:
                v["ev"].set()
        srv.results.clear()
        srv.relay_bytes = 0


class Panel:
    def __init__(
        self,
        srv,
        port=7788,
        public_host=None,
        admin_pass=None,
        admin_file="tracker_admin.json",
    ):
        self.srv = srv
        self.public_host = public_host
        self.port = port
        self.t0 = time.time()
        self.admin_file = admin_file
        self.sessions: dict[str, float] = {}
        self._cli_admin = _hash_pw(admin_pass) if admin_pass else None

    def _load_admin(self) -> dict | None:
        if self._cli_admin:
            return self._cli_admin
        if os.path.exists(self.admin_file):
            try:
                with open(self.admin_file, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if "salt" in d and "hash" in d:
                    return d
            except Exception:
                pass
        return None

    def _save_admin(self, pw: str):
        rec = _hash_pw(pw)
        tmp = self.admin_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rec, f)
        os.replace(tmp, self.admin_file)

    def _new_session(self) -> str:
        tok = secrets.token_urlsafe(32)
        now = time.time()
        # prune expired sessions (>12h)
        self.sessions = {k: v for k, v in self.sessions.items() if now - v < 43200}
        self.sessions[tok] = now
        return tok

    def _check_session(self, hd: dict) -> bool:
        tok = hd.get("x-session") or ""
        if not tok and "cookie" in hd:
            for part in hd["cookie"].split(";"):
                k, _, v = part.strip().partition("=")
                if k == "shade_adm":
                    tok = v.strip()
                    break
        if not tok:
            return False
        ts = self.sessions.get(tok)
        if ts is None or time.time() - ts > 43200:
            self.sessions.pop(tok, None)
            return False
        return True

    # ------------------------------------------------------------ lifecycle
    async def start(self, tries=20):
        for k in range(tries):
            try:
                self.h = await asyncio.start_server(self._conn, "127.0.0.1", self.port + k)
                self.port += k
                return
            except OSError:
                continue
        raise OSError("no free port for the local control panel")

    async def stop(self):
        h = getattr(self, "h", None)
        if h:
            h.close()
            await h.wait_closed()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/"

    # ------------------------------------------------------------ state
    def state(self):
        s, now = self.srv, time.time()
        code = f"{self.public_host if self.public_host else s.host}:{s.port}#{s.spub}"
        return {
            "code": code,
            "toggles": {
                "pex": bool(s.pex),
                "mail": not s.directory_only,
                "chunks": bool(s.store_chunks),
                "chans": bool(s.chan_store),
                "nat_relay": bool(s.nat_relay),
                "punch": bool(s.punch),
            },
            "limits": {
                "peer_ttl": s.peer_ttl,
                "max_store_mb": max(1, s.max_store >> 20),
                "rate": s.rate,
                "write_rate": s.write_rate,
            },
            "stats": {
                "uptime": now - self.t0,
                "conns": s.seen_conns,
                "reqs": s.seen_reqs,
                "peers": sum(1 for _, (_, t) in s.peers.items() if now - t < s.peer_ttl),
                "nat_relays": sum(1 for v in s.nat.values() if v["auth"]),
                "punch_reqs": s.punch_reqs,
                "boxes": len(s.mail),
                "mail_b": s.mail_bytes,
                "chunks_n": len(s.chunks),
                "chunk_b": s.chunk_bytes,
                "chans_n": len(s.chans),
                "chan_b": s.chan_bytes,
                "relay_b": s.relay_bytes,
                "total_ram_b": s.mail_bytes + s.chunk_bytes + s.chan_bytes + s.relay_bytes,
                "max_ram_b": s.max_store,
            },
        }

    def apply(self, key, value):
        s = self.srv
        if key in TOGGLES:
            if not isinstance(value, bool):
                raise ValueError(key)
            if key == "pex":
                s.pex = value
            elif key == "mail":
                s.directory_only = not value
            elif key == "chunks":
                s.store_chunks = value
            elif key == "chans":
                s.chan_store = value
            elif key == "nat_relay":
                s.nat_relay = value
            elif key == "punch":
                s.punch = value
            return self.state()
        if key in LIMITS:
            lo, hi = LIMITS[key]
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(key)
            v = min(hi, max(lo, value))
            if key == "peer_ttl":
                s.peer_ttl = v
            elif key == "max_store_mb":
                s.max_store = v << 20
            elif key == "rate":
                s.rate = v
            elif key == "write_rate":
                s.write_rate = v
            return self.state()
        raise KeyError(key)

    # ------------------------------------------------------------ http
    async def _conn(self, r, w):
        try:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            hd = {
                k.strip().lower(): v.strip()
                for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)
            }
            u = urllib.parse.urlsplit(target)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            ln = int(hd.get("content-length", 0) or 0)
            if ln > 8192:
                return await self._send(w, 413, "text/plain", b"too large")
            body = await asyncio.wait_for(r.readexactly(ln), 10) if ln else b""
            await self._route(w, method, u.path, q, hd, body)
        except Exception:
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass

    async def _send(self, w, code, ctype, data, extra_headers=None):
        h = [
            f"HTTP/1.1 {code} {STATUS.get(code, 'OK')}",
            f"Content-Type: {ctype}",
            f"Content-Length: {len(data)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            f"Content-Security-Policy: {CSP}",
            "Connection: close",
        ]
        if extra_headers:
            h.extend(extra_headers)
        w.write(("\r\n".join(h) + "\r\n\r\n").encode("latin-1") + data)
        await w.drain()

    async def _json(self, w, code, obj, extra_headers=None):
        await self._send(w, code, "application/json", json.dumps(obj).encode(), extra_headers)

    def _ok_host(self, h):
        host, _, port = (h or "").partition(":")
        return host in ("127.0.0.1", "localhost") and port == str(self.port)

    async def _route(self, w, method, path, q, hd, body):
        if not self._ok_host(hd.get("host", "")):
            return await self._send(w, 403, "text/plain", b"forbidden host")
        if method == "POST":
            o = hd.get("origin")
            if o and o not in (f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"):
                return await self._send(w, 403, "text/plain", b"forbidden origin")

        if method == "GET" and path == "/":
            return await self._send(w, 200, "text/html; charset=utf-8", PAGE.encode())

        if method == "GET" and path == "/api/auth/status":
            rec = self._load_admin()
            return await self._json(
                w,
                200,
                {
                    "need_setup": rec is None,
                    "authenticated": self._check_session(hd),
                },
            )

        if method == "POST" and path == "/api/auth/login":
            try:
                d = json.loads(body or b"{}")
                pw = str(d.get("password") or "")
            except Exception:
                return await self._json(w, 400, {"error": "Invalid JSON"})
            rec = self._load_admin()
            if rec is None:
                if len(pw) < 4:
                    return await self._json(
                        w, 400, {"error": "رمز ادمین باید حداقل ۴ کاراکتر باشد"}
                    )
                self._save_admin(pw)
            elif not _verify_pw(pw, rec):
                return await self._json(w, 401, {"error": "رمز عبور ادمین اشتباه است"})
            tok = self._new_session()
            cookie = f"Set-Cookie: shade_adm={tok}; HttpOnly; SameSite=Strict; Path=/"
            return await self._json(w, 200, {"ok": True, "token": tok}, [cookie])

        if method == "POST" and path == "/api/auth/logout":
            tok = hd.get("x-session") or ""
            if not tok and "cookie" in hd:
                for part in hd["cookie"].split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "shade_adm":
                        tok = v.strip()
                        break
            self.sessions.pop(tok, None)
            cookie = "Set-Cookie: shade_adm=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            return await self._json(w, 200, {"ok": True}, [cookie])

        if not self._check_session(hd):
            return await self._json(w, 401, {"error": "Unauthorized"})

        if method == "GET" and path == "/api/state":
            return await self._json(w, 200, self.state())

        if method == "POST" and path == "/api/set":
            try:
                d = json.loads(body or b"{}")
                return await self._json(w, 200, self.apply(d.get("key"), d.get("value")))
            except (ValueError, KeyError, TypeError):
                return await self._json(w, 400, {"error": "bad key/value"})

        if method == "POST" and path == "/api/flush":
            try:
                d = json.loads(body or b"{}")
                what = d.get("what")
                if what not in FLUSH:
                    raise ValueError
                _flush(self.srv, what)
                return await self._json(w, 200, self.state())
            except ValueError:
                return await self._json(w, 400, {"error": "bad what"})

        return await self._send(w, 404, "text/plain", b"not found")


PAGE = """<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>S.H.A.D.E — Tracker Admin Dashboard</title>
<style>
:root{
  --bg:#07090e; --panel:#101521; --glass:rgba(22,29,44,0.78); --line:rgba(255,255,255,0.08);
  --text:#ecf0fa; --muted:#8996b2; --accent:#6c5ce7; --accent2:#3b82f6; --teal:#2ed4bc;
  --ok:#38cc84; --warn:#f0b244; --danger:#ec5e68;
}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;background:var(--bg);color:var(--text)}
body{background-image:radial-gradient(circle at 15% 15%,rgba(108,92,231,.14),transparent 42%),radial-gradient(circle at 85% 85%,rgba(46,212,188,.10),transparent 42%);padding:24px 16px}
.hidden{display:none!important}
.wrap{max-width:1040px;margin:0 auto;display:grid;gap:16px}
.card{background:var(--glass);backdrop-filter:blur(14px);border:1px solid var(--line);border-top:1px solid rgba(255,255,255,0.14);border-radius:18px;padding:20px;box-shadow:0 16px 40px rgba(0,0,0,.35)}
.login-box{max-width:420px;margin:8vh auto;text-align:center;display:grid;gap:14px}
.shield{width:64px;height:64px;margin:0 auto;border-radius:18px;background:linear-gradient(135deg,rgba(108,92,231,.28),rgba(46,212,188,.22));border:1px solid rgba(46,212,188,.4);display:grid;place-items:center;font-size:28px;animation:float 3.2s ease-in-out infinite}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-5px)}}
h1{margin:0;font-size:20px;font-weight:700}
h2{margin:0 0 12px;font-size:13px;color:var(--muted);letter-spacing:.03em;text-transform:uppercase}
.sub{color:var(--muted);font-size:13px;line-height:1.6}
input[type=password],input[type=number]{width:100%;background:#0a0e17;color:var(--text);border:1px solid var(--line);border-radius:11px;padding:11px 14px;font:inherit;outline:none;transition:.15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(108,92,231,.2)}
.btn{cursor:pointer;border:1px solid var(--line);background:#171e2e;color:var(--text);border-radius:11px;padding:10px 16px;font:inherit;font-weight:600;transition:.15s}
.btn:hover{background:#1f283d;transform:translateY(-1px)}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent2));border-color:transparent;color:#fff}
.btn-danger{background:rgba(236,94,104,.14);border-color:rgba(236,94,104,.4);color:var(--danger)}
.btn-warn{background:rgba(240,178,68,.12);border-color:rgba(240,178,68,.35);color:var(--warn)}
.err{color:var(--danger);font-size:13px;min-height:18px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px}
.dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok)}
.code-bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px}
.code-bar code{flex:1;min-width:220px;background:#090c14;border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:12.5px;color:var(--teal);word-break:break-all;direction:ltr;text-align:left}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(165px,1fr));gap:10px}
.kpi{background:#0b0f19;border:1px solid var(--line);border-radius:14px;padding:12px 14px;transition:.15s}
.kpi:hover{border-color:rgba(108,92,231,.45)}
.kpi .v{font-size:20px;font-weight:700;color:var(--text)}
.kpi .k{font-size:12px;color:var(--muted);margin-top:3px}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}
.sw-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 0;border-bottom:1px solid var(--line)}
.sw-row:last-child{border-bottom:0;padding-bottom:0}
.sw-t{font-weight:600;font-size:14px}
.sw-d{font-size:12px;color:var(--muted);margin-top:2px}
.switch{position:relative;width:46px;height:26px;flex:none}
.switch input{opacity:0;width:100%;height:100%;margin:0;cursor:pointer;position:absolute;z-index:2}
.slider{position:absolute;inset:0;border-radius:99px;background:#1c2333;border:1px solid var(--line);transition:.2s}
.slider::after{content:"";position:absolute;top:2px;right:2px;width:20px;height:20px;border-radius:50%;background:var(--muted);transition:.2s}
.switch input:checked + .slider{background:var(--ok);border-color:var(--ok)}
.switch input:checked + .slider::after{right:22px;background:#fff}
.lim-row{display:grid;grid-template-columns:1fr 120px;gap:10px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line)}
.lim-row:last-child{border-bottom:0}
.ram-bar{height:8px;border-radius:99px;background:#090c14;border:1px solid var(--line);overflow:hidden;margin-top:10px}
.ram-fill{height:100%;background:linear-gradient(90deg,var(--teal),var(--accent));transition:width .3s}
.btns{display:flex;gap:8px;flex-wrap:wrap}
</style></head><body>

<div id="login-view" class="card login-box hidden">
  <div class="shield">🛡</div>
  <h1 id="login-title">داشبورد ادمین ترکر S.H.A.D.E</h1>
  <div class="sub" id="login-sub">برای دسترسی به آمار زنده و کنترل ترکر، رمز عبور ادمین را وارد کنید.</div>
  <input id="pw" type="password" placeholder="رمز عبور ادمین…">
  <button id="login-btn" class="btn btn-primary" type="button">ورود به داشبورد</button>
  <div id="login-err" class="err"></div>
</div>

<div id="dash-view" class="wrap hidden">
  <div class="card">
    <div class="topbar">
      <div class="brand">
        <span class="dot"></span>
        <div>
          <h1>پنل مدیریت ترکر S.H.A.D.E</h1>
          <div class="sub">کنترل زنده، مانیتورینگ رم و تنظیمات امنیتی ترکر</div>
        </div>
      </div>
      <div class="btns">
        <button id="refresh-btn" class="btn" type="button">↻ بروزرسانی</button>
        <button id="logout-btn" class="btn btn-danger" type="button">خروج</button>
      </div>
    </div>
    <div class="code-bar">
      <code id="t-code">...</code>
      <button id="copy-btn" class="btn" type="button">📋 کپی کد ترکر</button>
    </div>
    <div class="ram-bar"><div id="ram-fill" class="ram-fill" style="width:0%"></div></div>
    <div class="sub" id="ram-txt" style="margin-top:6px"></div>
  </div>

  <div class="card">
    <h2>آمار زنده شبکه و حافظه</h2>
    <div class="kpi-grid" id="stats"></div>
  </div>

  <div class="cols">
    <div class="card">
      <h2>کلیدهای عملیاتی زنده</h2>
      <div id="switches"></div>
    </div>
    <div class="card">
      <h2>محدودیت‌ها و ضدسیل</h2>
      <div id="limits"></div>
    </div>
  </div>

  <div class="card">
    <h2>پاک‌سازی حافظه موقت (RAM)</h2>
    <div class="btns" id="flushes"></div>
  </div>
</div>

<script>
"use strict";
let TOKEN = "";
let TIMER = null;
const $ = id => document.getElementById(id);
const fmtB = b => b < 1024 ? b + " B" : b < 1048576 ? (b/1024).toFixed(1) + " KB" : (b/1048576).toFixed(2) + " MB";
const fmtUp = s => { s = Math.floor(s); const h = Math.floor(s/3600), m = Math.floor((s%3600)/60), sc = s%60; return h+"س "+m+"د "+sc+"ث"; };

async function api(path, method="GET", body=null){
  const opt = {method, headers:{"Content-Type":"application/json"}};
  if(TOKEN) opt.headers["X-Session"] = TOKEN;
  if(body !== null) opt.body = JSON.stringify(body);
  const r = await fetch(path, opt);
  const d = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error || "خطا");
  return d;
}

async function boot(){
  const st = await api("/api/auth/status");
  if(st.authenticated){
    showDash();
  } else {
    $("login-view").classList.remove("hidden");
    $("dash-view").classList.add("hidden");
    if(st.need_setup){
      $("login-title").textContent = "تنظیم رمز ادمین ترکر";
      $("login-sub").textContent = "اولین اجراست؛ یک رمز عبور امن (حداقل ۴ کاراکتر) برای داشبورد ادمین تعیین کنید.";
      $("login-btn").textContent = "ثبت رمز و ورود";
    } else {
      $("login-title").textContent = "ورود به داشبورد ادمین ترکر";
      $("login-sub").textContent = "برای دسترسی به کنترل پنل ترکر S.H.A.D.E رمز عبور ادمین را وارد کنید.";
      $("login-btn").textContent = "ورود به داشبورد";
    }
  }
}

async function doLogin(){
  $("login-err").textContent = "";
  try{
    const res = await api("/api/auth/login", "POST", {password: $("pw").value});
    TOKEN = res.token || "";
    $("pw").value = "";
    showDash();
  }catch(e){
    $("login-err").textContent = e.message;
  }
}

function showDash(){
  $("login-view").classList.add("hidden");
  $("dash-view").classList.remove("hidden");
  loadState();
  if(TIMER) clearInterval(TIMER);
  TIMER = setInterval(loadState, 3000);
}

const SW_META = [
  ["pex", "لیست رله‌ها (PEX)", "معرفی همتاهای دسترس‌پذیر به کاربران"],
  ["mail", "صندوق نامه رمزنگاری‌شده", "نگه‌داری موقت نامه‌های مهروموم در رم"],
  ["chunks", "تکه‌های فایل", "نگه‌داری تکه‌های فایل رمزنگاری‌شده در رم"],
  ["chans", "کانال‌ها", "نگه‌داری پروفایل و پست‌های کانال‌ها"],
  ["nat_relay", "کمک رله NAT", "اجازه رله از پشت این ترکر برای کاربران پشت NAT"],
  ["punch", "معرفی Punch", "هماهنگی اتصال مستقیم بین کاربران پشت NAT"]
];

const LIM_META = [
  ["peer_ttl", "زمان فراموشی رله (ثانیه)", 30, 604800],
  ["max_store_mb", "سقف حافظه رم (مگابایت)", 1, 4096],
  ["rate", "سقف درخواست در ثانیه", 1, 100000],
  ["write_rate", "سقف نوشتن در ثانیه", 1, 100000]
];

function render(d){
  $("t-code").textContent = d.code;
  const st = d.stats;
  const pct = st.max_ram_b ? Math.min(100, (st.total_ram_b / st.max_ram_b) * 100) : 0;
  $("ram-fill").style.width = pct.toFixed(1) + "%";
  $("ram-txt").textContent = `مصرف رم: ${fmtB(st.total_ram_b)} از ${fmtB(st.max_ram_b)} (${pct.toFixed(1)}%)`;

  const kpis = [
    ["رله‌های فعال", st.peers],
    ["رله‌های NAT", st.nat_relays],
    ["معرفی Punch", st.punch_reqs],
    ["صندوق‌ها", st.boxes],
    ["حجم نامه", fmtB(st.mail_b)],
    ["تکه‌های فایل", st.chunks_n],
    ["کانال‌ها", st.chans_n],
    ["اتصال‌ها", st.conns],
    ["درخواست‌ها", st.reqs],
    ["کارکرد", fmtUp(st.uptime)]
  ];
  $("stats").innerHTML = kpis.map(([k,v])=>`<div class="kpi"><div class="v">${v}</div><div class="k">${k}</div></div>`).join("");

  $("switches").innerHTML = SW_META.map(([k,t,desc])=>`
    <div class="sw-row">
      <div><div class="sw-t">${t}</div><div class="sw-d">${desc}</div></div>
      <label class="switch"><input type="checkbox" ${d.toggles[k]?"checked":""} data-sw="${k}"><span class="slider"></span></label>
    </div>`).join("");
  document.querySelectorAll("[data-sw]").forEach(el=>{
    el.onchange = async () => render(await api("/api/set","POST",{key:el.dataset.sw,value:el.checked}));
  });

  $("limits").innerHTML = LIM_META.map(([k,t,lo,hi])=>`
    <div class="lim-row">
      <div class="sw-t">${t}</div>
      <input type="number" min="${lo}" max="${hi}" value="${d.limits[k]}" data-lim="${k}">
    </div>`).join("");
  document.querySelectorAll("[data-lim]").forEach(el=>{
    el.onchange = async () => render(await api("/api/set","POST",{key:el.dataset.lim,value:parseInt(el.value,10)}));
  });

  const fl = [["mail","پاک‌سازی نامه‌ها","btn-warn"],["chunks","پاک‌سازی تکه‌ها","btn-warn"],["chans","پاک‌سازی کانال‌ها","btn-warn"],["peers","پاک‌سازی لیست رله","btn-warn"],["all","پاک‌سازی کامل رم","btn-danger"]];
  $("flushes").innerHTML = fl.map(([w,lbl,cls])=>`<button class="btn ${cls}" data-fl="${w}" type="button">${lbl}</button>`).join("");
  document.querySelectorAll("[data-fl]").forEach(el=>{
    el.onclick = async () => {
      if(el.dataset.fl === "all" && !confirm("همه داده‌های داخل رم ترکر پاک شود؟")) return;
      render(await api("/api/flush","POST",{what:el.dataset.fl}));
    };
  });
}

async function loadState(){
  try{
    render(await api("/api/state"));
  }catch(e){
    if(TIMER) clearInterval(TIMER);
    boot();
  }
}

$("login-btn").onclick = doLogin;
$("pw").onkeydown = e => { if(e.key === "Enter") doLogin(); };
$("refresh-btn").onclick = loadState;
$("copy-btn").onclick = () => {
  navigator.clipboard.writeText($("t-code").textContent);
  $("copy-btn").textContent = "✓ کپی شد";
  setTimeout(()=>$("copy-btn").textContent = "📋 کپی کد ترکر", 1500);
};
$("logout-btn").onclick = async () => {
  await api("/api/auth/logout","POST",{});
  TOKEN = "";
  if(TIMER) clearInterval(TIMER);
  boot();
};

boot();
</script></body></html>"""
