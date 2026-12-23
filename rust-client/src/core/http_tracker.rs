//! Lightweight HTTPS JSON-RPC client for Cloudflare Worker trackers.
//! Reuses existing `tokio-rustls` + `rustls` + `webpki-roots` (no extra native C dependencies).

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MAX_HTTP_RESP: usize = 2 * 1024 * 1024; // 2 MiB safety cap
const HTTPS_POOL_MAX_IDLE: Duration = Duration::from_secs(20);
const HTTPS_POOL_MAX_CONNS: usize = 8;

type HttpsPoolKey = (String, u16);

static HTTPS_POOL: OnceLock<Mutex<HashMap<HttpsPoolKey, (TlsStream<TcpStream>, Instant)>>> =
    OnceLock::new();

fn https_pool() -> &'static Mutex<HashMap<HttpsPoolKey, (TlsStream<TcpStream>, Instant)>> {
    HTTPS_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn tls_connector() -> &'static Arc<TlsConnector> {
    static WORKER_TLS_CONNECTOR: OnceLock<Arc<TlsConnector>> = OnceLock::new();
    WORKER_TLS_CONNECTOR.get_or_init(|| {
        let root_store = RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        Arc::new(TlsConnector::from(Arc::new(cfg)))
    })
}

// Verified TLS root certificates via pure-Rust `webpki-roots` (no CMake/NASM).

pub fn is_https_tracker(host: &str) -> bool {
    host.trim_start().to_ascii_lowercase().starts_with("https://")
}

/// Split `https://host[:port][/path]` into `(host, port, path)`.
fn split_https_url(url: &str) -> Option<(String, u16, String)> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://") {
        return None;
    }
    let rest = &trimmed[8..];
    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/api/rpc"),
    };
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }

    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let h = &authority[1..end];
        let after = &authority[end + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().ok()?
        } else {
            443
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 443)
    };

    if host.is_empty() || port == 0 {
        return None;
    }

    let path = if path_raw.is_empty() || path_raw == "/" {
        "/api/rpc".to_string()
    } else {
        path_raw.to_string()
    };

    Some((host, port, path))
}

/// Parse either:
/// - Cloudflare Worker HTTPS tracker: `https://your-worker.workers.dev[:port][/path]#<64hexkey>`
/// - Traditional TCP Noise tracker:   `host:port#<64hexkey>`
pub fn parse_tracker_addr(s: &str) -> Option<(String, u16, Option<String>)> {
    let trimmed = s.trim();
    if is_https_tracker(trimmed) {
        let (addr_part, key) = match trimmed.split_once('#') {
            Some((a, k)) => (a.trim(), Some(k.trim().to_lowercase())),
            None => (trimmed, None),
        };
        let (_, port, _) = split_https_url(addr_part)?;
        let clean_url = addr_part.trim_end_matches('/').to_string();
        return Some((clean_url, port, key));
    }
    crate::core::wire::parse_addr(trimmed)
}

fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("invalid chunked encoding".into());
        };
        let size_line = std::str::from_utf8(&data[pos..pos + rel_end])
            .map_err(|_| "invalid chunk size utf8".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "invalid chunk size hex".to_string())?;
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > data.len() {
            return Err("truncated chunk body".into());
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size;
        if pos + 2 <= data.len() && &data[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

fn chunked_complete(body: &[u8]) -> bool {
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let Ok(size_line) = std::str::from_utf8(&body[pos..pos + rel_end]) else {
            return false;
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(hex_part, 16) else {
            return false;
        };
        pos += rel_end + 2;
        if size == 0 {
            return body[pos..].ends_with(b"\r\n");
        }
        if pos + size + 2 > body.len() {
            return false;
        }
        pos += size + 2;
    }
}

async fn send_once_keepalive(
    tls: &mut TlsStream<TcpStream>,
    http_req: &[u8],
    body_bytes: &[u8],
) -> Result<(Vec<u8>, bool), String> {
    tls.write_all(http_req)
        .await
        .map_err(|e| format!("https write headers: {e}"))?;
    tls.write_all(body_bytes)
        .await
        .map_err(|e| format!("https write body: {e}"))?;
    tls.flush().await.map_err(|e| format!("https flush: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut hdr_end_opt: Option<usize> = None;
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = false;

    loop {
        if let Some(hdr_end) = hdr_end_opt {
            let body_len = buf.len() - (hdr_end + 4);
            if let Some(cl) = content_len {
                if body_len >= cl {
                    break;
                }
            } else if is_chunked && chunked_complete(&buf[hdr_end + 4..]) {
                break;
            }
        }
        let n = tls
            .read(&mut tmp)
            .await
            .map_err(|e| format!("https read: {e}"))?;
        if n == 0 {
            if hdr_end_opt.is_none() {
                return Err("https eof before headers".into());
            }
            conn_close = true;
            break;
        }
        if buf.len() + n > MAX_HTTP_RESP {
            return Err("https response too large".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if hdr_end_opt.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdrs = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                for line in hdrs.lines() {
                    let lower = line.to_ascii_lowercase();
                    if let Some(val) = lower.strip_prefix("content-length:") {
                        content_len = val.trim().parse::<usize>().ok();
                    } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                        is_chunked = true;
                    } else if lower.starts_with("connection:") && lower.contains("close") {
                        conn_close = true;
                    }
                }
                hdr_end_opt = Some(pos);
            }
        }
    }
    let can_reuse = !conn_close && (content_len.is_some() || is_chunked);
    Ok((buf, can_reuse))
}

async fn connect_tls(host: &str, port: u16, connect_dur: Duration) -> Result<TlsStream<TcpStream>, String> {
    let tcp = timeout(connect_dur, TcpStream::connect((host, port)))
        .await
        .map_err(|_| "https connect timeout".to_string())?
        .map_err(|e| format!("https connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| "invalid tls server name".to_string())?;
    tls_connector()
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("tls handshake: {e}"))
}

pub async fn https_rpc(
    base_url: &str,
    port_hint: u16,
    req: &Value,
    timeout_secs: u64,
) -> Result<Value, String> {
    let (host, parsed_port, path) = split_https_url(base_url)
        .ok_or_else(|| "invalid https tracker url".to_string())?;
    let port = if parsed_port != 0 { parsed_port } else { port_hint };
    let body_bytes = serde_json::to_vec(req).map_err(|e| format!("json encode: {e}"))?;
    let host_hdr = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let http_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: SHADE-Desktop/0.4\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body_bytes.len()
    );

    let dur = Duration::from_secs(timeout_secs.max(3));
    let connect_dur = Duration::from_secs(timeout_secs.min(3).max(1));
    let pkey: HttpsPoolKey = (host.to_ascii_lowercase(), port);

    let parse_resp = |raw_resp: &[u8]| -> Result<Value, String> {
        let Some(hdr_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("malformed http response".into());
        };
        let headers_raw = std::str::from_utf8(&raw_resp[..hdr_end])
            .map_err(|_| "invalid http headers utf8".to_string())?;
        let status_line = headers_raw.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(format!("http status {status_code}"));
        }
        let is_chunked = headers_raw.lines().any(|l| {
            let lower = l.to_ascii_lowercase();
            lower.starts_with("transfer-encoding:") && lower.contains("chunked")
        });
        let raw_body = &raw_resp[hdr_end + 4..];
        let body = if is_chunked {
            decode_chunked(raw_body)?
        } else {
            raw_body.to_vec()
        };
        serde_json::from_slice(&body).map_err(|e| format!("json decode: {e}"))
    };

    timeout(dur, async {
        // 1. Try reusing an idle TLS-verified keep-alive connection.
        let pooled = {
            let mut map = https_pool().lock().await;
            map.retain(|_, (_, ts)| ts.elapsed() < HTTPS_POOL_MAX_IDLE);
            map.remove(&pkey).map(|(s, _)| s)
        };
        if let Some(mut tls) = pooled {
            if let Ok((resp, can_reuse)) = send_once_keepalive(&mut tls, http_req.as_bytes(), &body_bytes).await {
                if let Ok(val) = parse_resp(&resp) {
                    if can_reuse {
                        let mut map = https_pool().lock().await;
                        if map.len() < HTTPS_POOL_MAX_CONNS {
                            map.insert(pkey.clone(), (tls, Instant::now()));
                        }
                    }
                    return Ok::<Value, String>(val);
                }
            }
            // Stale/EOF/corrupt pooled stream: drop cleanly and fall through to 1 fresh retry.
        }

        // 2. Open fresh TLS-verified stream (webpki-roots).
        let mut tls = connect_tls(&host, port, connect_dur).await?;
        let (resp, can_reuse) = send_once_keepalive(&mut tls, http_req.as_bytes(), &body_bytes).await?;
        let val = parse_resp(&resp)?;
        if can_reuse {
            let mut map = https_pool().lock().await;
            if map.len() >= HTTPS_POOL_MAX_CONNS {
                map.retain(|_, (_, ts)| ts.elapsed() < HTTPS_POOL_MAX_IDLE);
            }
            if map.len() < HTTPS_POOL_MAX_CONNS {
                map.insert(pkey, (tls, Instant::now()));
            }
        }
        Ok::<Value, String>(val)
    })
    .await
    .map_err(|_| "https rpc timeout".to_string())?
}
