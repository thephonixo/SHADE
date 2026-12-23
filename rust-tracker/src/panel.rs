//! Opt-in local HTTP/1.1 Admin Web Panel for shade-tracker.
//! Pure tokio::net::TcpListener + embedded dark Obsidian HTML/CSS/JS (zero extra crates).
//! Matches shade/panel.py security headers, auth model, live toggles, and RAM controls.

use crate::server::TrackerServer;
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const SESSION_TTL: f64 = 12.0 * 3600.0;
const MAX_REQ_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 8192;

#[derive(Clone, Debug)]
pub struct PanelConfig {
    pub host: String,
    pub port: u16,
    pub token: String,
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn generate_token() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn ct_eq_hash(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff: u8 = 0;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    }
}

struct PanelState {
    token_hash_src: String,
    bound_host: String,
    bound_port: u16,
    sessions: HashMap<String, f64>,
}

impl PanelState {
    fn new_session(&mut self) -> String {
        let mut raw = [0u8; 24];
        OsRng.fill_bytes(&mut raw);
        let tok = hex::encode(raw);
        let now = now_secs();
        self.sessions.retain(|_, ts| now - *ts < SESSION_TTL);
        self.sessions.insert(tok.clone(), now);
        tok
    }

    fn extract_token(headers: &HashMap<String, String>) -> Option<String> {
        if let Some(t) = headers.get("x-session").filter(|s| !s.is_empty()) {
            return Some(t.clone());
        }
        if let Some(auth) = headers.get("authorization") {
            if let Some(rest) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        if let Some(cookie) = headers.get("cookie") {
            for part in cookie.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == "shade_adm" && !v.trim().is_empty() {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
        None
    }

    fn check_session(&mut self, headers: &HashMap<String, String>) -> bool {
        let Some(tok) = Self::extract_token(headers) else {
            return false;
        };
        let now = now_secs();
        match self.sessions.get(&tok).copied() {
            Some(ts) if now - ts < SESSION_TTL => true,
            Some(_) => {
                self.sessions.remove(&tok);
                false
            }
            None => false,
        }
    }

    fn ok_host(&self, host_hdr: &str) -> bool {
        if self.bound_host == "0.0.0.0" || self.bound_host == "::" {
            return !host_hdr.is_empty();
        }
        let (h, p) = match host_hdr.rsplit_once(':') {
            Some((h, p)) => (h.trim_start_matches('[').trim_end_matches(']'), p),
            None => (host_hdr.trim_start_matches('[').trim_end_matches(']'), ""),
        };
        let port_ok = p.is_empty() || p == self.bound_port.to_string();
        let host_ok = h == "127.0.0.1" || h == "localhost" || h == self.bound_host;
        host_ok && port_ok
    }

    fn ok_origin(&self, origin: &str) -> bool {
        if self.bound_host == "0.0.0.0" || self.bound_host == "::" {
            return true;
        }
        origin == format!("http://127.0.0.1:{}", self.bound_port)
            || origin == format!("http://localhost:{}", self.bound_port)
            || origin == format!("http://{}:{}", self.bound_host, self.bound_port)
    }
}

/// Bind the panel listener (trying up to 20 consecutive ports like shade/panel.py).
pub async fn bind_listener(host: &str, start_port: u16) -> Result<(TcpListener, u16), String> {
    let mut last_err = String::new();
    for offset in 0..20u16 {
        let port = start_port.saturating_add(offset);
        let addr = format!("{host}:{port}");
        match TcpListener::bind(&addr).await {
            Ok(l) => {
                let actual = l.local_addr().map(|a| a.port()).unwrap_or(port);
                return Ok((l, actual));
            }
            Err(e) => last_err = format!("{addr}: {e}"),
        }
    }
    Err(format!("no free port for admin panel ({last_err})"))
}

pub async fn serve(
    listener: TcpListener,
    server: Arc<TrackerServer>,
    cfg: PanelConfig,
) {
    let pstate = Arc::new(Mutex::new(PanelState {
        token_hash_src: cfg.token,
        bound_host: cfg.host,
        bound_port: cfg.port,
        sessions: HashMap::new(),
    }));

    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let srv = Arc::clone(&server);
                let ps = Arc::clone(&pstate);
                tokio::spawn(async move {
                    let _ = handle_http_conn(stream, srv, ps).await;
                });
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn write_response(
    stream: &mut TcpStream,
    code: u16,
    ctype: &str,
    body: &[u8],
    extra_headers: &[String],
) -> Result<(), std::io::Error> {
    let mut hdr = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: {}\r\n\
         Connection: close\r\n",
        code,
        status_reason(code),
        ctype,
        body.len(),
        CSP
    );
    for h in extra_headers {
        hdr.push_str(h);
        hdr.push_str("\r\n");
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn write_json(
    stream: &mut TcpStream,
    code: u16,
    val: &Value,
    extra_headers: &[String],
) -> Result<(), std::io::Error> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, code, "application/json; charset=utf-8", &body, extra_headers).await
}

async fn handle_http_conn(
    mut stream: TcpStream,
    server: Arc<TrackerServer>,
    pstate: Arc<Mutex<PanelState>>,
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if buf.len() >= MAX_REQ_BYTES {
            let _ = write_response(&mut stream, 413, "text/plain", b"request too large", &[]).await;
            return Ok(());
        }
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
            .await
            .map_err(|_| "read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        let _ = write_response(&mut stream, 413, "text/plain", b"too large", &[]).await;
        return Ok(());
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
            .await
            .map_err(|_| "body timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    // Host & Origin checks
    {
        let ps = pstate.lock().await;
        let host_hdr = headers.get("host").map(|s| s.as_str()).unwrap_or("");
        if !ps.ok_host(host_hdr) {
            drop(ps);
            let _ = write_response(&mut stream, 403, "text/plain", b"forbidden host", &[]).await;
            return Ok(());
        }
        if method == "POST" {
            if let Some(origin) = headers.get("origin") {
                if !ps.ok_origin(origin) {
                    drop(ps);
                    let _ = write_response(&mut stream, 403, "text/plain", b"forbidden origin", &[]).await;
                    return Ok(());
                }
            }
        }
    }

    // Public routes
    if method == "GET" && path == "/" {
        let _ = write_response(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            PAGE_HTML.as_bytes(),
            &[],
        )
        .await;
        return Ok(());
    }

    if method == "GET" && path == "/api/auth/status" {
        let auth = {
            let mut ps = pstate.lock().await;
            ps.check_session(&headers)
        };
        let _ = write_json(
            &mut stream,
            200,
            &json!({"need_setup": false, "authenticated": auth, "auth_mode": "token"}),
            &[],
        )
        .await;
        return Ok(());
    }

    if method == "POST" && path == "/api/auth/login" {
        let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let pw = parsed
            .get("password")
            .or_else(|| parsed.get("token"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let tok_opt = {
            let mut ps = pstate.lock().await;
            if ct_eq_hash(pw, &ps.token_hash_src) {
                Some(ps.new_session())
            } else {
                None
            }
        };
        match tok_opt {
            Some(tok) => {
                let cookie = format!("Set-Cookie: shade_adm={tok}; HttpOnly; SameSite=Strict; Path=/");
                let _ = write_json(
                    &mut stream,
                    200,
                    &json!({"ok": true, "token": tok}),
                    &[cookie],
                )
                .await;
            }
            None => {
                let _ = write_json(
                    &mut stream,
                    401,
                    &json!({"error": "توکن یا رمز عبور ادمین اشتباه است"}),
                    &[],
                )
                .await;
            }
        }
        return Ok(());
    }

    if method == "POST" && path == "/api/auth/logout" {
        {
            let mut ps = pstate.lock().await;
            if let Some(tok) = PanelState::extract_token(&headers) {
                ps.sessions.remove(&tok);
            }
        }
        let cookie = "Set-Cookie: shade_adm=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string();
        let _ = write_json(&mut stream, 200, &json!({"ok": true}), &[cookie]).await;
        return Ok(());
    }

    // Authenticated routes
    let authed = {
        let mut ps = pstate.lock().await;
        ps.check_session(&headers)
    };
    if !authed {
        let _ = write_json(&mut stream, 401, &json!({"error": "Unauthorized"}), &[]).await;
        return Ok(());
    }

    match (method, path) {
        ("GET", "/api/state") => {
            let st = server.panel_state().await;
            let _ = write_json(&mut stream, 200, &st, &[]).await;
        }
        ("POST", "/api/prune") => {
            let st = server.panel_prune().await;
            let _ = write_json(&mut stream, 200, &st, &[]).await;
        }
        ("POST", "/api/invite/rotate") => match server.panel_rotate_invite().await {
            Ok(st) => {
                let _ = write_json(&mut stream, 200, &st, &[]).await;
            }
            Err(e) => {
                let _ = write_json(&mut stream, 400, &json!({"error": e}), &[]).await;
            }
        },
        ("POST", "/api/set") => {
            let d: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            let key = d.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let val = d.get("value").unwrap_or(&Value::Null);
            match server.panel_set(key, val).await {
                Ok(st) => {
                    let _ = write_json(&mut stream, 200, &st, &[]).await;
                }
                Err(e) => {
                    let _ = write_json(&mut stream, 400, &json!({"error": e}), &[]).await;
                }
            }
        }
        ("POST", "/api/flush") => {
            let d: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            let what = d.get("what").and_then(|v| v.as_str()).unwrap_or("");
            match server.panel_flush(what).await {
                Ok(st) => {
                    let _ = write_json(&mut stream, 200, &st, &[]).await;
                }
                Err(e) => {
                    let _ = write_json(&mut stream, 400, &json!({"error": e}), &[]).await;
                }
            }
        }
        _ => {
            let _ = write_response(&mut stream, 404, "text/plain", b"not found", &[]).await;
        }
    }

    Ok(())
}

const PAGE_HTML: &str = r##"<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>S.H.A.D.E — Rust Tracker Admin Panel</title>
<style>
:root{
  --bg:#07090e; --panel:#101521; --glass:rgba(16,21,33,0.9); --line:rgba(255,255,255,0.08);
  --text:#ecf0fa; --muted:#8996b2; --accent:#3b82f6; --accent2:#6366f1; --teal:#2ed4bc;
  --ok:#38cc84; --warn:#f0b244; --danger:#ec5e68;
}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;background:var(--bg);color:var(--text)}
body{background-image:radial-gradient(circle at 12% 10%,rgba(59,130,246,.12),transparent 40%),radial-gradient(circle at 88% 90%,rgba(46,212,188,.08),transparent 40%);padding:24px 16px}
.hidden{display:none!important}
.wrap{max-width:1080px;margin:0 auto;display:grid;gap:16px}
.card{background:var(--glass);border:1px solid var(--line);border-top:1px solid rgba(255,255,255,0.12);border-radius:16px;padding:18px 20px;box-shadow:0 16px 40px rgba(0,0,0,.35)}
.login-box{max-width:420px;margin:10vh auto;text-align:center;display:grid;gap:14px}
.badge-row{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.badge{font-size:11.5px;padding:3px 9px;border-radius:99px;border:1px solid var(--line);background:#0b101b;color:var(--muted)}
.badge.ok{color:var(--ok);border-color:rgba(56,204,132,.35);background:rgba(56,204,132,.1)}
.badge.info{color:var(--teal);border-color:rgba(46,212,188,.35);background:rgba(46,212,188,.09)}
.badge.warn{color:var(--warn);border-color:rgba(240,178,68,.35);background:rgba(240,178,68,.1)}
h1{margin:0;font-size:19px;font-weight:700}
h2{margin:0 0 12px;font-size:13px;color:var(--muted);font-weight:600}
.sub{color:var(--muted);font-size:12.5px;line-height:1.5}
input[type=password],input[type=number]{width:100%;background:#0a0e17;color:var(--text);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font:inherit;outline:none;transition:.15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(59,130,246,.2)}
.btn{cursor:pointer;border:1px solid var(--line);background:#151c2c;color:var(--text);border-radius:10px;padding:8px 14px;font:inherit;font-size:13px;font-weight:600;transition:.15s}
.btn:hover{background:#1d263b}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent2));border-color:transparent;color:#fff}
.btn-danger{background:rgba(236,94,104,.13);border-color:rgba(236,94,104,.38);color:var(--danger)}
.btn-warn{background:rgba(240,178,68,.11);border-color:rgba(240,178,68,.35);color:var(--warn)}
.btn-ok{background:rgba(56,204,132,.11);border-color:rgba(56,204,132,.35);color:var(--ok)}
.err{color:var(--danger);font-size:12.5px;min-height:18px}
.toast{color:var(--ok);font-size:12.5px;min-height:18px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px}
.dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok);flex:none}
.code-bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px}
.code-bar code{flex:1;min-width:220px;background:#090c14;border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:12px;color:var(--teal);word-break:break-all;direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(148px,1fr));gap:10px}
.kpi{background:#0b0f19;border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.kpi .v{font-size:19px;font-weight:700;color:var(--text)}
.kpi .k{font-size:11.5px;color:var(--muted);margin-top:3px}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:16px}
.sw-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)}
.sw-row:last-child{border-bottom:0;padding-bottom:0}
.sw-t{font-weight:600;font-size:13.5px}
.sw-d{font-size:11.5px;color:var(--muted);margin-top:2px}
.switch{position:relative;width:44px;height:24px;flex:none}
.switch input{opacity:0;width:100%;height:100%;margin:0;cursor:pointer;position:absolute;z-index:2}
.slider{position:absolute;inset:0;border-radius:99px;background:#1c2333;border:1px solid var(--line);transition:.2s}
.slider::after{content:"";position:absolute;top:2px;right:2px;width:18px;height:18px;border-radius:50%;background:var(--muted);transition:.2s}
.switch input:checked + .slider{background:var(--ok);border-color:var(--ok)}
.switch input:checked + .slider::after{right:22px;background:#fff}
.lim-row{display:grid;grid-template-columns:1fr 116px;gap:10px;align-items:center;padding:8px 0;border-bottom:1px solid var(--line)}
.lim-row:last-child{border-bottom:0}
.ram-bar{height:8px;border-radius:99px;background:#090c14;border:1px solid var(--line);overflow:hidden;margin-top:10px}
.ram-fill{height:100%;background:linear-gradient(90deg,var(--teal),var(--accent));transition:width .3s}
.btns{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{padding:8px 10px;text-align:right;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:11.5px}
td.mono{direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace;color:var(--teal)}
.empty{color:var(--muted);font-size:12.5px;padding:10px 0}
.chk{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--muted);cursor:pointer}
</style></head><body>

<div id="login-view" class="card login-box hidden">
  <h1>پنل ادمین ترکر Rust (S.H.A.D.E)</h1>
  <div class="sub">برای دسترسی به آمار زنده و کنترل‌های ترکر، توکن یا رمز عبور چاپ‌شده در ترمینال را وارد کنید.</div>
  <input id="pw" type="password" placeholder="توکن / رمز عبور ادمین…" autocomplete="off">
  <button id="login-btn" class="btn btn-primary" type="button">ورود به پنل</button>
  <div id="login-err" class="err"></div>
</div>

<div id="dash-view" class="wrap hidden">
  <div class="card">
    <div class="topbar">
      <div class="brand">
        <span class="dot"></span>
        <div>
          <h1>پنل مدیریت ترکر S.H.A.D.E (Pure Rust)</h1>
          <div class="sub">کنترل زنده، مانیتورینگ رم، جدول همتاها و کانال‌ها</div>
        </div>
      </div>
      <div class="btns">
        <label class="chk"><input id="auto-chk" type="checkbox" checked> بروزرسانی خودکار</label>
        <button id="refresh-btn" class="btn" type="button">بروزرسانی</button>
        <button id="logout-btn" class="btn btn-danger" type="button">خروج</button>
      </div>
    </div>
    <div class="badge-row" id="mode-badges"></div>
    <div class="code-bar">
      <code id="t-code">...</code>
      <button id="copy-btn" class="btn" type="button">کپی کد ترکر</button>
      <button id="toggle-code-btn" class="btn" type="button">مخفی/نمایش</button>
    </div>
    <div class="ram-bar"><div id="ram-fill" class="ram-fill" style="width:0%"></div></div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px;flex-wrap:wrap;gap:8px">
      <div class="sub" id="ram-txt"></div>
      <div class="toast" id="action-msg"></div>
    </div>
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
    <h2>ابزارهای مدیریت ایمن</h2>
    <div class="btns">
      <button id="prune-btn" class="btn btn-ok" type="button">پاک‌سازی موارد منقضی (Prune Now)</button>
      <button id="rotate-inv-btn" class="btn btn-primary hidden" type="button">تولید کد دعوت جدید</button>
      <span id="inv-box" class="sub" style="direction:ltr"></span>
    </div>
    <div class="btns" id="flushes" style="margin-top:10px"></div>
  </div>

  <div class="cols">
    <div class="card">
      <h2>همتاها و پل‌های شناخته‌شده</h2>
      <div id="peers-table"></div>
    </div>
    <div class="card">
      <h2>خلاصه کانال‌ها (فقط متادیتا، بدون محتوا)</h2>
      <div id="chans-table"></div>
    </div>
  </div>
</div>

<script>
"use strict";
let TOKEN = "";
let TIMER = null;
let CODE_HIDDEN = false;
let FULL_CODE = "";
const $ = id => document.getElementById(id);
const fmtB = b => b < 1024 ? b + " B" : b < 1048576 ? (b/1024).toFixed(1) + " KB" : (b/1048576).toFixed(2) + " MB";
const fmtUp = s => { s = Math.floor(s); const h = Math.floor(s/3600), m = Math.floor((s%3600)/60), sc = s%60; return h+"س "+m+"د "+sc+"ث"; };
const esc = s => String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));

function flash(msg){
  $("action-msg").textContent = msg;
  setTimeout(() => { if($("action-msg").textContent === msg) $("action-msg").textContent = ""; }, 3000);
}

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

function resetTimer(){
  if(TIMER) { clearInterval(TIMER); TIMER = null; }
  if($("auto-chk").checked){
    TIMER = setInterval(loadState, 3000);
  }
}

function showDash(){
  $("login-view").classList.add("hidden");
  $("dash-view").classList.remove("hidden");
  loadState();
  resetTimer();
}

const SW_META = [
  ["pex", "لیست رله‌ها (PEX)", "معرفی همتاهای دسترس‌پذیر به کاربران"],
  ["mail", "صندوق نامه رمزنگاری‌شده", "نگه‌داری موقت نامه‌های مهروموم در رم"],
  ["chunks", "تکه‌های فایل", "نگه‌داری تکه‌های فایل رمزنگاری‌شده در رم"],
  ["allow_direct", "ارسال مستقیم کلاینت (Direct Sends)", "اگر خاموش شود، ترکر فقط ترافیک رله‌شده (Relays-Only) را می‌پذیرد"],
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
  FULL_CODE = d.code || "";
  $("t-code").textContent = CODE_HIDDEN ? "••••••••••••••••••••••••••••••••" : FULL_CODE;

  const m = d.mode || {};
  const badges = [
    [m.storing ? "storing (mail + chunks)" : "directory-only", m.storing ? "ok" : "warn"],
    [m.chan_store ? "chan_store: ON" : "chan_store: OFF", m.chan_store ? "info" : ""],
    [m.obfs ? "obfs: ON" : "obfs: OFF", m.obfs ? "info" : ""],
    [`pow: ${m.pow_bits || 0} bits`, m.pow_bits > 0 ? "info" : ""],
    [m.invite_only ? (m.invite_strict ? "invite-only: STRICT" : "invite-only: ON") : "invite-only: OFF", m.invite_only ? "warn" : ""]
  ];
  $("mode-badges").innerHTML = badges.map(([t,c])=>`<span class="badge ${c}">${esc(t)}</span>`).join("");

  if(m.invite_only){
    $("rotate-inv-btn").classList.remove("hidden");
    $("inv-box").textContent = m.invite_code ? `Invite: ${m.invite_code}` : "";
  } else {
    $("rotate-inv-btn").classList.add("hidden");
    $("inv-box").textContent = "";
  }

  const st = d.stats;
  const pct = st.max_ram_b ? Math.min(100, (st.total_ram_b / st.max_ram_b) * 100) : 0;
  $("ram-fill").style.width = pct.toFixed(1) + "%";
  $("ram-txt").textContent = `مصرف رم: ${fmtB(st.total_ram_b)} از ${fmtB(st.max_ram_b)} (${pct.toFixed(1)}%)`;

  const kpis = [
    ["همتاهای فعال", st.peers],
    ["پل‌ها (Bridges)", st.bridges],
    ["رله‌های NAT", st.nat_relays],
    ["صندوق‌ها / پیام‌ها", `${st.boxes} / ${st.mail_blobs}`],
    ["حجم نامه", fmtB(st.mail_b)],
    ["تکه‌های فایل", st.chunks_n],
    ["کانال‌ها / پست‌ها", `${st.chans_n} / ${st.chan_posts}`],
    ["درخواست‌های پراکسی", st.proxy_reqs],
    ["اتصال‌ها", st.conns],
    ["درخواست‌ها", st.reqs],
    ["محدودشده (Rate Limit)", st.rate_limited],
    ["کارکرد", fmtUp(st.uptime)]
  ];
  $("stats").innerHTML = kpis.map(([k,v])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="k">${esc(k)}</div></div>`).join("");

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
      flash("پاک‌سازی انجام شد");
    };
  });

  const peers = d.peers_list || [];
  $("peers-table").innerHTML = peers.length ? `
    <table><thead><tr><th>آدرس</th><th>نوع</th><th>کلید</th><th>آخرین حضور</th></tr></thead>
    <tbody>${peers.map(p=>`<tr><td class="mono">${esc(p.host)}:${esc(p.port)}</td><td>${p.kind==="bridge"?"پل":"همتا"}</td><td class="mono">${esc(p.pub_short)}</td><td>${esc(p.last_seen_secs_ago)}ث پیش</td></tr>`).join("")}</tbody></table>`
    : `<div class="empty">هنوز همتایی ثبت نشده است.</div>`;

  const chans = d.channels_list || [];
  $("chans-table").innerHTML = chans.length ? `
    <table><thead><tr><th>شناسه کانال</th><th>پست</th><th>متا</th><th>چرخش</th><th>حجم</th></tr></thead>
    <tbody>${chans.map(c=>`<tr><td class="mono">${esc(c.id_short)}</td><td>${esc(c.posts)}</td><td>${c.has_meta?"بله":"خیر"}</td><td>${esc(c.rotations)}</td><td>${fmtB(c.bytes)}</td></tr>`).join("")}</tbody></table>`
    : `<div class="empty">هنوز کانالی ذخیره نشده است.</div>`;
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
$("refresh-btn").onclick = () => { loadState(); flash("بروزرسانی شد"); };
$("auto-chk").onchange = resetTimer;
$("copy-btn").onclick = () => {
  navigator.clipboard.writeText(FULL_CODE);
  flash("کد ترکر کپی شد");
};
$("toggle-code-btn").onclick = () => {
  CODE_HIDDEN = !CODE_HIDDEN;
  $("t-code").textContent = CODE_HIDDEN ? "••••••••••••••••••••••••••••••••" : FULL_CODE;
};
$("prune-btn").onclick = async () => {
  const res = await api("/api/prune", "POST", {});
  render(res);
  flash(`پاک‌سازی انجام شد (آزادسازی: ${fmtB(res.freed_bytes || 0)})`);
};
$("rotate-inv-btn").onclick = async () => {
  try{
    const res = await api("/api/invite/rotate", "POST", {});
    render(res);
    flash(`کد دعوت جدید: ${res.new_invite_code}`);
  }catch(e){ flash(e.message); }
};
$("logout-btn").onclick = async () => {
  await api("/api/auth/logout","POST",{});
  TOKEN = "";
  if(TIMER) clearInterval(TIMER);
  boot();
};

boot();
</script></body></html>"##;
