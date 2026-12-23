//! Pure-Rust S.H.A.D.E tracker/relay server — wire-compatible with shade/server.py.

use crate::{noise, onion, wire};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::{seq::SliceRandom, RngCore, rngs::OsRng};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify};
use x25519_dalek::{PublicKey, StaticSecret};

pub const MAX_BLOB: usize = 256 * 1024;
pub const MAX_CHUNK_BLOB: usize = 640 * 1024;
pub const MAX_BOX: usize = 500;
pub const TTL: f64 = 7.0 * 86400.0;
pub const CHUNK_TTL: f64 = 7.0 * 86400.0;
pub const GC_EVERY_SECS: u64 = 600;
pub const DEFAULT_PEER_TTL: f64 = 86400.0;
pub const DEFAULT_MAX_STORE: usize = 64 << 20;
pub const MAX_CHAN_META: usize = 40 * 1024;
pub const MAX_CHAN_POST: usize = 64 * 1024;
pub const MAX_CHAN_POSTS: usize = 200;
pub const MAX_CHAN_BYTES: usize = 2 << 20;
pub const MAX_CHAN_ROT: usize = 2 * 1024;
pub const MAX_CHAN_ROTS: usize = 16;
pub const MAX_CHAN_AVATAR_B64: usize = 34_000;

const NAT_TTL: f64 = 300.0;
const MAX_NAT_RELAYS: usize = 200;
const RELAY_QUEUE: usize = 4;
const MAX_RELAY_REQ: usize = 768 * 1024;
const MAX_RELAY_RESP: usize = 768 * 1024;
const RELAY_RESULT_TTL: f64 = 60.0;
const RELAY_BYTES: usize = 24 << 20;
const BRIDGES_PER_ASKER: usize = 5;
const PROXY_MAX_DEPTH: i64 = 2;
const HOT_CHUNK_CACHE_MAX_BYTES: usize = 32 << 20; // 32 MiB ciphertext-only RAM cache

const RELAY_OPS: &[&str] = &["put", "fetch", "put_chunk", "get_chunk", "peers"];
const PROXY_OPS: &[&str] = &[
    "chan_get",
    "chan_meta",
    "chan_put",
    "put",
    "fetch",
    "put_chunk",
    "get_chunk",
    "proxy",
    "onion",
];
const WRITE_OPS: &[&str] = &["put", "put_chunk", "chan_put", "relay_req", "relay_resp", "gxput"];

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex_lower(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ip_eq(h: &str, host: &str) -> bool {
    match (h.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => h == host,
    }
}

fn is_private_or_special_ip(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 // CGNAT 100.64.0.0/10
        }
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
        Err(_) => true,
    }
}

fn ip_bucket(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
        Err(_) => ip.to_string(),
    }
}

fn valid_handle(h: &str) -> bool {
    (3..=32).contains(&h.len())
        && h.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn canonical_json(v: &Value) -> Vec<u8> {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                let child = String::from_utf8(canonical_json(&map[*k])).unwrap_or_default();
                out.push_str(&child);
            }
            out.push('}');
            out.into_bytes()
        }
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let child = String::from_utf8(canonical_json(item)).unwrap_or_default();
                out.push_str(&child);
            }
            out.push(']');
            out.into_bytes()
        }
        _ => serde_json::to_vec(v).unwrap_or_default(),
    }
}

fn verify_ed25519(pub_bytes: &[u8], sig_bytes: &[u8], msg: &[u8]) -> bool {
    if pub_bytes.len() != 32 || sig_bytes.len() != 64 {
        return false;
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(pub_bytes);
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(sig_bytes);
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(msg, &sig).is_ok()
}

fn verify_channel_meta(m: &Value) -> bool {
    let Some(obj) = m.as_object() else {
        return false;
    };
    let Some(h) = obj.get("h").and_then(|v| v.as_str()) else {
        return false;
    };
    if !valid_handle(h) {
        return false;
    }
    let Some(n) = obj.get("n").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(d) = obj.get("d").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(ts) = obj.get("ts").and_then(|v| v.as_i64()) else {
        return false;
    };
    let now_i = now_secs() as i64;
    if n.chars().count() > 60 || d.chars().count() > 280 || ts <= 0 || ts >= now_i + 60 {
        return false;
    }
    let Some(p_b64) = obj.get("p").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(pub_bytes) = B64.decode(p_b64) else {
        return false;
    };
    if pub_bytes.len() != 32 {
        return false;
    }
    let k = obj.get("k").and_then(|v| v.as_str()).unwrap_or("");
    if !k.is_empty() && B64.decode(k).map(|b| b.len()).unwrap_or(0) != 32 {
        return false;
    }
    let a = obj.get("a").and_then(|v| v.as_str()).unwrap_or("");
    if !a.is_empty() && (!a.starts_with("data:image/") || a.len() > MAX_CHAN_AVATAR_B64) {
        return false;
    }
    let Some(sig_b64) = obj.get("sig").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(sig_b64) else {
        return false;
    };
    let mut body_map = Map::new();
    body_map.insert("h".into(), Value::String(h.into()));
    body_map.insert("n".into(), Value::String(n.into()));
    body_map.insert("d".into(), Value::String(d.into()));
    body_map.insert("p".into(), Value::String(p_b64.into()));
    body_map.insert("k".into(), Value::String(k.into()));
    body_map.insert("ts".into(), Value::from(ts));
    if !a.is_empty() {
        body_map.insert("a".into(), Value::String(a.into()));
    }
    let mut msg = b"nexus-channel".to_vec();
    msg.extend_from_slice(&canonical_json(&Value::Object(body_map)));
    verify_ed25519(&pub_bytes, &sig_bytes, &msg)
}

fn verify_channel_rotation(rec: &Value, chan_hash: &str, expect_old: Option<&str>) -> bool {
    let Some(obj) = rec.as_object() else {
        return false;
    };
    let Some(o) = obj.get("o").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(n) = obj.get("n").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(ts) = obj.get("ts").and_then(|v| v.as_i64()) else {
        return false;
    };
    if o == n {
        return false;
    }
    let now_i = now_secs() as i64;
    if ts <= 0 || ts >= now_i + 600 {
        return false;
    }
    if let Some(exp) = expect_old {
        if o != exp {
            return false;
        }
    }
    let (Ok(ob), Ok(nb)) = (B64.decode(o), B64.decode(n)) else {
        return false;
    };
    if ob.len() != 32 || nb.len() != 32 {
        return false;
    }
    let (Some(sig_s), Some(nsig_s)) = (
        obj.get("sig").and_then(|v| v.as_str()),
        obj.get("nsig").and_then(|v| v.as_str()),
    ) else {
        return false;
    };
    let (Ok(sig), Ok(nsig)) = (B64.decode(sig_s), B64.decode(nsig_s)) else {
        return false;
    };
    let body = format!("nexus-chan-rotate|{chan_hash}|{o}|{n}|{ts}");
    verify_ed25519(&ob, &sig, body.as_bytes()) && verify_ed25519(&nb, &nsig, body.as_bytes())
}

fn pow_check(salt: &str, nonce: &str, bits: u32) -> bool {
    if bits == 0 {
        return true;
    }
    if salt.is_empty() || !(1..=32).contains(&nonce.len()) || !is_hex_lower(nonce) {
        return false;
    }
    let Ok(salt_bytes) = hex::decode(salt) else {
        return false;
    };
    let mut h = Sha256::new();
    h.update(&salt_bytes);
    h.update(nonce.as_bytes());
    let d = h.finalize();
    let mut zeros = 0u32;
    for byte in d {
        if byte == 0 {
            zeros += 8;
        } else {
            zeros += byte.leading_zeros();
            break;
        }
    }
    zeros >= bits
}

fn format_ts_for_sig(v: &Value) -> Option<String> {
    if let Some(i) = v.as_i64() {
        Some(i.to_string())
    } else if let Some(u) = v.as_u64() {
        Some(u.to_string())
    } else if let Some(f) = v.as_f64() {
        if f.is_finite() {
            Some(format!("{f}"))
        } else {
            None
        }
    } else {
        None
    }
}

fn load_or_create_identity(data_dir: &Path) -> Result<StaticSecret, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let state_path: PathBuf = data_dir.join("tracker_state.json");
    if state_path.exists() {
        if let Ok(raw) = fs::read_to_string(&state_path) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(hex_key) = val.get("static_priv_hex").and_then(|v| v.as_str()) {
                    if let Ok(bytes) = hex::decode(hex_key) {
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            return Ok(StaticSecret::from(arr));
                        }
                    }
                }
            }
        }
    }
    let sk = StaticSecret::random_from_rng(OsRng);
    let spub = hex::encode(noise::pub_of(&sk));
    let obj = json!({
        "v": 1,
        "static_priv_hex": hex::encode(sk.to_bytes()),
        "static_pub_hex": spub,
    });
    let tmp = data_dir.join("tracker_state.json.tmp");
    let data = serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())?;
    fs::write(&tmp, data).map_err(|e| format!("write tracker state: {e}"))?;
    fs::rename(&tmp, &state_path).map_err(|e| format!("rename tracker state: {e}"))?;
    Ok(sk)
}

#[derive(Clone, Debug)]
pub struct TrackerConfig {
    pub host: String,
    pub port: u16,
    pub public_host: String,
    pub directory_only: bool,
    pub relays_only: bool,
    pub chan_store: bool,
    pub data_dir: PathBuf,
    pub seeds: Vec<String>,
    pub peer_ttl: f64,
    pub max_store: usize,
    pub rate: usize,
    pub write_rate: usize,
    pub invite_code: Option<String>,
    pub invite_strict: bool,
    pub invite_relays: bool,
    pub pow_bits: u32,
    pub obfs: bool,
    pub allow_private_proxy: bool,
}

struct ChanEntry {
    meta: Option<Vec<u8>>,
    posts: Vec<(i64, f64, Vec<u8>)>,
    bytes: usize,
    rot: Vec<Value>,
}

struct NatEntry {
    ip: String,
    seen: f64,
    auth: bool,
    chal: Option<StaticSecret>,
    q: VecDeque<(String, Value, usize)>,
    intros: VecDeque<(String, u16, String, f64)>,
}

struct RelayResult {
    resp: Option<Value>,
    ts: f64,
    bytes: usize,
    notify: Arc<Notify>,
}

struct TrackerState {
    mail: HashMap<String, Vec<(f64, Vec<u8>)>>,
    mail_bytes: usize,
    chunks: HashMap<String, Vec<u8>>,
    chunk_ts: HashMap<String, f64>,
    chunk_bytes: usize,
    hot_chunks: HashMap<String, Vec<u8>>,
    hot_chunk_order: VecDeque<String>,
    hot_chunk_bytes: usize,
    nonces: HashMap<(String, String), f64>,
    peers: HashMap<(String, u16), (String, f64)>,
    bridges: HashMap<(String, u16), (String, f64)>,
    chans: HashMap<String, ChanEntry>,
    chan_bytes: usize,
    nat: HashMap<String, NatEntry>,
    results: HashMap<String, RelayResult>,
    relay_bytes: usize,
    sample_key: [u8; 16],
    proxy_reqs: u64,
    punch_reqs: u64,
    seen_conns: u64,
    seen_reqs: u64,
    rate_limited: u64,
    started_at: f64,
    // Live panel-tunable runtime switches & limits
    pex: bool,
    directory_only: bool,
    relays_only: bool,
    store_chunks: bool,
    chan_store: bool,
    nat_relay: bool,
    punch: bool,
    invite_code: Option<String>,
    peer_ttl: f64,
    max_store: usize,
    rate: usize,
    write_rate: usize,
}

impl TrackerState {
    fn new(cfg: &TrackerConfig) -> Self {
        let mut sample_key = [0u8; 16];
        OsRng.fill_bytes(&mut sample_key);
        Self {
            mail: HashMap::new(),
            mail_bytes: 0,
            chunks: HashMap::new(),
            chunk_ts: HashMap::new(),
            chunk_bytes: 0,
            hot_chunks: HashMap::new(),
            hot_chunk_order: VecDeque::new(),
            hot_chunk_bytes: 0,
            nonces: HashMap::new(),
            peers: HashMap::new(),
            bridges: HashMap::new(),
            chans: HashMap::new(),
            chan_bytes: 0,
            nat: HashMap::new(),
            results: HashMap::new(),
            relay_bytes: 0,
            sample_key,
            proxy_reqs: 0,
            punch_reqs: 0,
            seen_conns: 0,
            seen_reqs: 0,
            rate_limited: 0,
            started_at: now_secs(),
            pex: true,
            directory_only: cfg.directory_only,
            relays_only: cfg.relays_only,
            store_chunks: !cfg.directory_only,
            chan_store: !cfg.directory_only || cfg.chan_store,
            nat_relay: !cfg.directory_only,
            punch: true,
            invite_code: cfg.invite_code.clone(),
            peer_ttl: cfg.peer_ttl,
            max_store: cfg.max_store,
            rate: cfg.rate,
            write_rate: cfg.write_rate,
        }
    }

    fn mail_gc(&mut self) -> usize {
        let now = now_secs();
        let mut freed = 0usize;
        let keys: Vec<String> = self.mail.keys().cloned().collect();
        for box_key in keys {
            if let Some(lst) = self.mail.get_mut(&box_key) {
                let before_bytes: usize = lst.iter().map(|(_, b)| b.len()).sum();
                lst.retain(|(t, _)| now - *t < TTL);
                let after_bytes: usize = lst.iter().map(|(_, b)| b.len()).sum();
                freed += before_bytes - after_bytes;
                if lst.is_empty() {
                    self.mail.remove(&box_key);
                }
            }
        }
        self.mail_bytes = self.mail_bytes.saturating_sub(freed);
        freed
    }

    fn chunk_gc(&mut self) -> usize {
        let now = now_secs();
        let mut freed = 0usize;
        let expired: Vec<String> = self
            .chunk_ts
            .iter()
            .filter(|(_, t)| now - **t > CHUNK_TTL)
            .map(|(h, _)| h.clone())
            .collect();
        for h in expired {
            self.chunk_ts.remove(&h);
            if let Some(b) = self.chunks.remove(&h) {
                freed += b.len();
                self.chunk_bytes = self.chunk_bytes.saturating_sub(b.len());
            }
            if let Some(hb) = self.hot_chunks.remove(&h) {
                self.hot_chunk_bytes = self.hot_chunk_bytes.saturating_sub(hb.len());
            }
        }
        freed
    }

    fn nat_prune(&mut self) {
        let now = now_secs();
        let expired_nat: Vec<String> = self
            .nat
            .iter()
            .filter(|(_, v)| now - v.seen > NAT_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_nat {
            if let Some(entry) = self.nat.remove(&k) {
                for (_, _, n) in entry.q {
                    self.relay_bytes = self.relay_bytes.saturating_sub(n);
                }
            }
        }
        let expired_res: Vec<String> = self
            .results
            .iter()
            .filter(|(_, v)| now - v.ts > RELAY_RESULT_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for r in expired_res {
            if let Some(res) = self.results.remove(&r) {
                self.relay_bytes = self.relay_bytes.saturating_sub(res.bytes);
            }
        }
    }

    fn peer_prune(&mut self, peer_ttl: f64) {
        let now = now_secs();
        self.peers.retain(|_, (_, t)| now - *t < peer_ttl);
        self.bridges.retain(|_, (_, t)| now - *t < peer_ttl);
    }

    fn take_mail(&mut self, box_key: &str) -> Vec<Vec<u8>> {
        let now = now_secs();
        let items = self.mail.remove(box_key).unwrap_or_default();
        let removed_bytes: usize = items.iter().map(|(_, b)| b.len()).sum();
        self.mail_bytes = self.mail_bytes.saturating_sub(removed_bytes);
        items
            .into_iter()
            .filter_map(|(t, b)| if now - t < TTL { Some(b) } else { None })
            .collect()
    }

    fn auth_fetch(&mut self, box_b64: &str, ts_val: &Value, nonce: &str, sig_b64: &str) -> bool {
        let ts_f = match ts_val.as_f64() {
            Some(f) if f.is_finite() => f,
            _ => return false,
        };
        let now = now_secs();
        if (now - ts_f).abs() > 60.0 || nonce.len() > 64 {
            return false;
        }
        self.nonces.retain(|_, t| now - *t < 120.0);
        let key = (box_b64.to_string(), nonce.to_string());
        if self.nonces.contains_key(&key) {
            return false;
        }
        let Ok(pk) = B64.decode(box_b64) else {
            return false;
        };
        if pk.len() != 32 {
            return false;
        }
        let Ok(sig) = B64.decode(sig_b64) else {
            return false;
        };
        let Some(ts_str) = format_ts_for_sig(ts_val) else {
            return false;
        };
        let msg = format!("fetch|{box_b64}|{ts_str}|{nonce}");
        if !verify_ed25519(&pk, &sig, msg.as_bytes()) {
            return false;
        }
        self.nonces.insert(key, now);
        true
    }

    fn sample_entries(&self, mut lst: Vec<Value>, ip: &str, limit: usize) -> Vec<Value> {
        if limit == 0 || lst.len() <= limit {
            return lst;
        }
        let day = (now_secs() / 86400.0) as u64;
        let bucket = ip_bucket(ip);
        lst.sort_by_cached_key(|e| {
            let k = e
                .as_array()
                .and_then(|a| a.get(2))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let mut h = Sha256::new();
            h.update(self.sample_key);
            h.update(format!("{bucket}|{day}|{k}").as_bytes());
            h.finalize().to_vec()
        });
        lst.truncate(limit);
        lst
    }

    fn add_peer(&mut self, host: String, port: u16, spub: String, peer_ttl: f64) {
        self.peer_prune(peer_ttl);
        if self.peers.len() < 500 || self.peers.contains_key(&(host.clone(), port)) {
            self.peers.insert((host, port), (spub, now_secs()));
        }
    }

    fn add_bridge(&mut self, host: String, port: u16, spub: String, peer_ttl: f64) {
        self.peer_prune(peer_ttl);
        if self.bridges.len() < 300 || self.bridges.contains_key(&(host.clone(), port)) {
            self.bridges.insert((host, port), (spub, now_secs()));
        }
    }

    fn nat_register(&mut self, srvkey: &str, ip: &str, enabled: bool) -> Option<String> {
        if !enabled {
            return None;
        }
        self.nat_prune();
        if !is_hex64(srvkey) {
            return None;
        }
        if !self.nat.contains_key(srvkey) {
            if self.nat.len() >= MAX_NAT_RELAYS {
                return None;
            }
            self.nat.insert(
                srvkey.to_string(),
                NatEntry {
                    ip: ip.to_string(),
                    seen: now_secs(),
                    auth: false,
                    chal: None,
                    q: VecDeque::new(),
                    intros: VecDeque::new(),
                },
            );
        }
        let e = self.nat.get_mut(srvkey)?;
        e.ip = ip.to_string();
        e.seen = now_secs();
        if !e.auth {
            let chal = StaticSecret::random_from_rng(OsRng);
            let chal_pub = noise::pub_of(&chal);
            e.chal = Some(chal);
            return Some(B64.encode(chal_pub));
        }
        None
    }

    fn nat_auth(&mut self, srvkey: &str, proof: &str) -> bool {
        self.nat_prune();
        let Some(e) = self.nat.get_mut(srvkey) else {
            return false;
        };
        if e.auth {
            return true;
        }
        let Some(chal) = e.chal.as_ref() else {
            return false;
        };
        let Ok(srv_bytes) = hex::decode(srvkey) else {
            return false;
        };
        if srv_bytes.len() != 32 {
            return false;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&srv_bytes);
        let shared = chal.diffie_hellman(&PublicKey::from(arr)).to_bytes();
        let mut h = Sha256::new();
        h.update(shared);
        let expected = hex::encode(h.finalize());
        if expected == proof {
            e.auth = true;
            e.chal = None;
            true
        } else {
            false
        }
    }
}

pub struct TrackerServer {
    pub cfg: TrackerConfig,
    pub static_key: StaticSecret,
    pub spub: String,
    pub actual_port: u16,
    state: Mutex<TrackerState>,
}

impl TrackerServer {
    pub fn new(cfg: TrackerConfig) -> Result<Self, String> {
        let static_key = load_or_create_identity(&cfg.data_dir)?;
        let spub = hex::encode(noise::pub_of(&static_key));
        let mut state = TrackerState::new(&cfg);
        for seed in &cfg.seeds {
            if let Some((addr_part, key_part)) = seed.split_once('#') {
                if let Some((h, p_str)) = addr_part.rsplit_once(':') {
                    if let Ok(port) = p_str.trim().parse::<u16>() {
                        let key = key_part.trim().to_lowercase();
                        let host = h.trim().trim_start_matches('[').trim_end_matches(']');
                        if !host.is_empty() && port > 0 && is_hex64(&key) {
                            state.add_peer(host.to_string(), port, key, cfg.peer_ttl);
                        }
                    }
                }
            }
        }
        let actual_port = cfg.port;
        Ok(Self {
            cfg,
            static_key,
            spub,
            actual_port,
            state: Mutex::new(state),
        })
    }

    pub fn spawn_gc(self: &Arc<Self>) {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(GC_EVERY_SECS)).await;
                let mut st = me.state.lock().await;
                st.nat_prune();
                st.mail_gc();
                st.chunk_gc();
                let pttl = st.peer_ttl;
                st.peer_prune(pttl);
                let now = now_secs();
                st.nonces.retain(|_, t| now - *t < 120.0);
            }
        });
    }

    pub async fn handle_conn(self: Arc<Self>, tcp: TcpStream, peer_addr: SocketAddr) {
        {
            let mut st = self.state.lock().await;
            st.seen_conns += 1;
        }
        let peer_ip = peer_addr.ip().to_string();
        let peer_port = peer_addr.port();
        let static_clone = StaticSecret::from(self.static_key.to_bytes());
        let Ok(mut conn) = wire::accept(tcp, static_clone, self.cfg.obfs, 10).await else {
            return;
        };

        let mut win = now_secs();
        let mut cnt = 0usize;
        let mut wcnt = 0usize;
        loop {
            let req = match tokio::time::timeout(Duration::from_secs(30), conn.recv()).await {
                Ok(Ok(v)) => v,
                _ => break,
            };
            let now = now_secs();
            if now - win > 1.0 {
                win = now;
                cnt = 0;
                wcnt = 0;
            }
            cnt += 1;
            if let Some(op) = req.get("op").and_then(|v| v.as_str()) {
                if WRITE_OPS.contains(&op) {
                    wcnt += 1;
                }
            }
            let flood = {
                let mut st = self.state.lock().await;
                st.seen_reqs += 1;
                let f = cnt > st.rate || wcnt > st.write_rate;
                if f {
                    st.rate_limited += 1;
                }
                f
            };
            let resp = if flood {
                json!({"ok": false, "err": "rate limit"})
            } else {
                self.handle(&req, &peer_ip, peer_port).await
            };
            if conn.send(&resp).await.is_err() || flood {
                break;
            }
        }
    }

    fn handle<'a>(
        &'a self,
        req: &'a Value,
        peer_ip: &'a str,
        peer_port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Value> + Send + 'a>> {
        Box::pin(async move { self.handle_inner(req, peer_ip, peer_port, false).await })
    }

    fn handle_via_onion<'a>(
        &'a self,
        req: &'a Value,
        peer_ip: &'a str,
        peer_port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Value> + Send + 'a>> {
        Box::pin(async move { self.handle_inner(req, peer_ip, peer_port, true).await })
    }

    async fn handle_inner(&self, req: &Value, peer_ip: &str, peer_port: u16, via_onion: bool) -> Value {
        let Some(op) = req.get("op").and_then(|v| v.as_str()) else {
            return json!({"ok": false, "err": "bad request"});
        };
        let (pex, directory_only, relays_only, store_chunks, chan_store, nat_relay, punch, invite_code, peer_ttl, max_store) = {
            let st = self.state.lock().await;
            (
                st.pex,
                st.directory_only,
                st.relays_only,
                st.store_chunks,
                st.chan_store,
                st.nat_relay,
                st.punch,
                st.invite_code.clone(),
                st.peer_ttl,
                st.max_store,
            )
        };
        // Enforce owner policy: when relays-only is active, reject direct non-onion writes.
        if relays_only && !via_onion && matches!(op, "put" | "put_chunk" | "chan_put" | "gxput") {
            return json!({"ok": false, "err": "tracker requires relays-only mode"});
        }

        match op {
            "ping" => json!({"ok": true}),
            "whoami" => json!({"ok": true, "host": peer_ip, "port": peer_port}),
            "peers" => {
                let req_inv = req
                    .get("inv")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                let inv_ok = match &invite_code {
                    None => true,
                    Some(code) => req_inv == *code,
                };
                if self.cfg.invite_strict && invite_code.is_some() && !inv_ok {
                    return json!({"ok": false, "err": "invite required"});
                }
                let relays_ok = pex && (inv_ok || !self.cfg.invite_relays);
                let (mut lst, br) = {
                    let mut st = self.state.lock().await;
                    st.peer_prune(peer_ttl);
                    st.nat_prune();
                    let mut peers_out = Vec::new();
                    if relays_ok {
                        for ((h, p), (s, _)) in &st.peers {
                            peers_out.push(json!([h, p, s]));
                        }
                        if nat_relay || punch {
                            for (k, v) in &st.nat {
                                if v.auth {
                                    peers_out.push(json!(["", 0, k, 1]));
                                }
                            }
                        }
                    }
                    let mut bridges_out = Vec::new();
                    if pex && inv_ok {
                        for ((h, p), (s, _)) in &st.bridges {
                            bridges_out.push(json!([h, p, s]));
                        }
                        bridges_out = st.sample_entries(bridges_out, peer_ip, BRIDGES_PER_ASKER);
                    }
                    (peers_out, bridges_out)
                };
                {
                    let mut rng = rand::thread_rng();
                    lst.shuffle(&mut rng);
                }
                lst.truncate(30);
                json!({
                    "ok": true,
                    "peers": lst,
                    "bridges": if inv_ok { br } else { Vec::new() },
                    "store": !directory_only,
                    "chan": chan_store,
                    "nat_relay": nat_relay,
                    "punch": punch,
                    "pex": pex,
                    "invite_required": invite_code.is_some(),
                    "invite_ok": inv_ok,
                    "pow_bits": self.cfg.pow_bits,
                })
            }
            "probe" | "join" => {
                let Some(port_i) = req.get("port").and_then(|v| v.as_i64()) else {
                    return json!({"ok": false, "err": "bad"});
                };
                if !(1..65536).contains(&port_i) {
                    return json!({"ok": false, "err": "bad"});
                }
                let port = port_i as u16;
                let (ok, remote_spub) = match wire::connect(peer_ip, port, None, self.cfg.obfs, 3).await {
                    Ok(mut c) => {
                        let ping_ok = tokio::time::timeout(Duration::from_secs(3), async {
                            c.send(&json!({"op": "ping"})).await?;
                            c.recv().await
                        })
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .and_then(|v| v.get("ok").and_then(|x| x.as_bool()))
                        .unwrap_or(false);
                        (ping_ok, Some(hex::encode(c.remote_static)))
                    }
                    Err(_) => (false, None),
                };
                let pow_ok = if self.cfg.pow_bits == 0 {
                    true
                } else {
                    req.get("pow")
                        .and_then(|p| {
                            let salt = p.get("salt")?.as_str()?;
                            let n = match p.get("n")? {
                                Value::String(s) => s.clone(),
                                Value::Number(num) => num.to_string(),
                                _ => return None,
                            };
                            Some(pow_check(salt, &n, self.cfg.pow_bits))
                        })
                        .unwrap_or(false)
                };
                let listed = ok && pow_ok;
                let mut out = json!({
                    "ok": true,
                    "reachable": ok,
                    "host": peer_ip,
                    "store": !directory_only,
                    "chan": chan_store,
                    "nat_relay": nat_relay,
                    "punch": punch,
                    "pow_bits": self.cfg.pow_bits,
                });
                if op == "join" {
                    let mut st = self.state.lock().await;
                    if listed {
                        if let Some(sp) = remote_spub {
                            let unl = req.get("unl").and_then(|v| v.as_bool()).unwrap_or(false);
                            let br = req.get("br").and_then(|v| v.as_bool()).unwrap_or(false);
                            if pex && !unl {
                                st.add_peer(peer_ip.to_string(), port, sp.clone(), peer_ttl);
                            }
                            if pex && br {
                                st.add_bridge(peer_ip.to_string(), port, sp, peer_ttl);
                            }
                        }
                    } else if ok && self.cfg.pow_bits > 0 {
                        let mut salt = [0u8; 12];
                        OsRng.fill_bytes(&mut salt);
                        out["pow_challenge"] = json!({"salt": hex::encode(salt), "bits": self.cfg.pow_bits});
                    } else if !ok {
                        if let Some(srv) = req.get("srv").and_then(|v| v.as_str()) {
                            if let Some(chal) = st.nat_register(srv, peer_ip, nat_relay || punch) {
                                out["nat_chal"] = Value::String(chal);
                            }
                        }
                    }
                }
                out
            }
            "punch" => {
                if !punch {
                    return json!({"ok": false, "err": "punch off"});
                }
                let Some(srv) = req.get("srv").and_then(|v| v.as_str()) else {
                    return json!({"ok": false, "err": "unknown relay"});
                };
                let Some(port_i) = req.get("port").and_then(|v| v.as_i64()) else {
                    return json!({"ok": false, "err": "bad"});
                };
                if !(1..65536).contains(&port_i) {
                    return json!({"ok": false, "err": "bad"});
                }
                let lan = req
                    .get("lan")
                    .and_then(|v| v.as_str())
                    .filter(|s| s.len() <= 45)
                    .unwrap_or("")
                    .to_string();
                let mut st = self.state.lock().await;
                st.nat_prune();
                let Some(entry) = st.nat.get_mut(srv) else {
                    return json!({"ok": false, "err": "unknown relay"});
                };
                let same_ip = entry.ip == peer_ip;
                if entry.intros.len() >= 4 {
                    entry.intros.pop_front();
                }
                entry.intros.push_back((peer_ip.to_string(), port_i as u16, lan, now_secs()));
                st.punch_reqs += 1;
                json!({"ok": true, "same_ip": same_ip})
            }
            "relay_work" => {
                let srv = req.get("srv").and_then(|v| v.as_str()).unwrap_or("");
                let proof = req.get("proof").and_then(|v| v.as_str()).unwrap_or("");
                let mut guard = self.state.lock().await;
                let st = &mut *guard;
                if !st.nat_auth(srv, proof) {
                    return json!({"ok": true, "work": [], "intros": []});
                }
                let mut work = Vec::new();
                let mut intros = Vec::new();
                let mut freed = 0usize;
                if let Some(entry) = st.nat.get_mut(srv) {
                    entry.seen = now_secs();
                    while let Some((rid, inner, n)) = entry.q.pop_front() {
                        freed += n;
                        work.push(json!({"id": rid, "req": inner}));
                        if work.len() >= 8 {
                            break;
                        }
                    }
                    let now = now_secs();
                    while let Some((ip, port, lan, ts)) = entry.intros.pop_front() {
                        if now - ts < 30.0 {
                            intros.push(json!([ip, port, lan]));
                        }
                        if intros.len() >= 4 {
                            break;
                        }
                    }
                }
                st.relay_bytes = st.relay_bytes.saturating_sub(freed);
                json!({"ok": true, "work": work, "intros": intros})
            }
            "relay_req" => {
                if !nat_relay {
                    return json!({"ok": false, "err": "relay off"});
                }
                let srv = req.get("srv").and_then(|v| v.as_str()).unwrap_or("");
                let rid = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
                let Some(inner) = req.get("req").filter(|v| v.is_object()) else {
                    return json!({"ok": false, "err": "bad"});
                };
                if !(8..=32).contains(&rid.len()) {
                    return json!({"ok": false, "err": "bad"});
                }
                let inner_op = inner.get("op").and_then(|v| v.as_str()).unwrap_or("");
                if !RELAY_OPS.contains(&inner_op) {
                    return json!({"ok": false, "err": "op not relayed"});
                }
                let n = serde_json::to_vec(inner).map(|v| v.len()).unwrap_or(MAX_RELAY_REQ + 1);
                if n > MAX_RELAY_REQ {
                    return json!({"ok": false, "err": "too large"});
                }
                let mut guard = self.state.lock().await;
                let st = &mut *guard;
                st.nat_prune();
                if st.relay_bytes + n > RELAY_BYTES {
                    return json!({"ok": false, "err": "busy"});
                }
                let Some(entry) = st.nat.get_mut(srv) else {
                    return json!({"ok": false, "err": "unknown relay"});
                };
                if !entry.auth {
                    return json!({"ok": false, "err": "unknown relay"});
                }
                entry.seen = now_secs();
                if entry.q.len() >= RELAY_QUEUE {
                    if let Some((_, _, old_n)) = entry.q.pop_front() {
                        st.relay_bytes = st.relay_bytes.saturating_sub(old_n);
                    }
                }
                let entry = st.nat.get_mut(srv).unwrap();
                entry.q.push_back((rid.to_string(), inner.clone(), n));
                st.relay_bytes += n;
                json!({"ok": true})
            }
            "relay_resp" => {
                let srv = req.get("srv").and_then(|v| v.as_str()).unwrap_or("");
                let mut guard = self.state.lock().await;
                let st = &mut *guard;
                let Some(entry) = st.nat.get_mut(srv) else {
                    return json!({"ok": false, "err": "unknown relay"});
                };
                if !entry.auth {
                    return json!({"ok": false, "err": "unknown relay"});
                }
                entry.seen = now_secs();
                if let Some(items) = req.get("results").and_then(|v| v.as_array()) {
                    for it in items.iter().take(8) {
                        let Some(rid) = it.get("id").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let Some(mut resp) = it.get("resp").filter(|v| v.is_object()).cloned() else {
                            continue;
                        };
                        if !(8..=32).contains(&rid.len()) {
                            continue;
                        }
                        let mut n = serde_json::to_vec(&resp).map(|v| v.len()).unwrap_or(0);
                        if n > MAX_RELAY_RESP {
                            resp = json!({"ok": false, "err": "too large"});
                            n = serde_json::to_vec(&resp).map(|v| v.len()).unwrap_or(0);
                        }
                        let notify = if let Some(old) = st.results.get_mut(rid) {
                            st.relay_bytes = st.relay_bytes.saturating_sub(old.bytes);
                            old.resp = Some(resp);
                            old.ts = now_secs();
                            old.bytes = n;
                            Arc::clone(&old.notify)
                        } else {
                            let notify = Arc::new(Notify::new());
                            st.results.insert(
                                rid.to_string(),
                                RelayResult {
                                    resp: Some(resp),
                                    ts: now_secs(),
                                    bytes: n,
                                    notify: Arc::clone(&notify),
                                },
                            );
                            notify
                        };
                        st.relay_bytes += n;
                        notify.notify_waiters();
                    }
                }
                json!({"ok": true})
            }
            "relay_result" => {
                let Some(rid) = req.get("id").and_then(|v| v.as_str()) else {
                    return json!({"ok": false, "err": "bad"});
                };
                if !(8..=32).contains(&rid.len()) {
                    return json!({"ok": false, "err": "bad"});
                }
                let wait_secs = req
                    .get("wait")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    .clamp(0, 5) as u64;
                let waiter = {
                    let mut st = self.state.lock().await;
                    if let Some(res) = st.results.get(rid) {
                        if res.resp.is_some() {
                            let taken = st.results.remove(rid).unwrap();
                            st.relay_bytes = st.relay_bytes.saturating_sub(taken.bytes);
                            return json!({"ok": true, "done": true, "resp": taken.resp.unwrap()});
                        }
                        return json!({"ok": true, "done": false});
                    }
                    if wait_secs == 0 {
                        return json!({"ok": true, "done": false});
                    }
                    let notify = Arc::new(Notify::new());
                    st.results.insert(
                        rid.to_string(),
                        RelayResult {
                            resp: None,
                            ts: now_secs(),
                            bytes: 0,
                            notify: Arc::clone(&notify),
                        },
                    );
                    notify
                };
                let _ = tokio::time::timeout(Duration::from_secs(wait_secs), waiter.notified()).await;
                let mut st = self.state.lock().await;
                if let Some(res) = st.results.get(rid) {
                    if res.resp.is_some() {
                        let taken = st.results.remove(rid).unwrap();
                        st.relay_bytes = st.relay_bytes.saturating_sub(taken.bytes);
                        return json!({"ok": true, "done": true, "resp": taken.resp.unwrap()});
                    }
                    st.results.remove(rid);
                }
                json!({"ok": true, "done": false})
            }
            "put" | "fetch" if directory_only => {
                json!({"ok": false, "err": "directory only"})
            }
            "put_chunk" | "get_chunk" if directory_only && !store_chunks => {
                json!({"ok": false, "err": "directory only"})
            }
            "put_chunk" if !store_chunks => {
                json!({"ok": false, "err": "chunks disabled"})
            }
            "put" => {
                let Some(box_b64) = req.get("box").and_then(|v| v.as_str()) else {
                    return json!({"ok": false, "err": "bad request"});
                };
                let Ok(box_raw) = B64.decode(box_b64) else {
                    return json!({"ok": false, "err": "bad box"});
                };
                if box_raw.len() != 32 {
                    return json!({"ok": false, "err": "bad box"});
                }
                let Some(blob_b64) = req.get("blob").and_then(|v| v.as_str()) else {
                    return json!({"ok": false, "err": "bad request"});
                };
                let Ok(blob) = B64.decode(blob_b64) else {
                    return json!({"ok": false, "err": "bad request"});
                };
                if blob.len() > MAX_BLOB {
                    return json!({"ok": false, "err": "quota"});
                }
                let mut guard = self.state.lock().await;
                let st = &mut *guard;
                if st.mail_bytes + blob.len() > max_store {
                    st.mail_gc();
                    if st.mail_bytes + blob.len() > max_store {
                        return json!({"ok": false, "err": "quota"});
                    }
                }
                let lst = st.mail.entry(box_b64.to_string()).or_default();
                if lst.len() >= MAX_BOX {
                    return json!({"ok": false, "err": "mailbox full"});
                }
                let n = blob.len();
                lst.push((now_secs(), blob));
                st.mail_bytes += n;
                json!({"ok": true})
            }
            "fetch" => {
                let Some(qs) = req.get("reqs").and_then(|v| v.as_array()) else {
                    return json!({"ok": false, "err": "bad"});
                };
                if qs.len() > 64 {
                    return json!({"ok": false, "err": "bad"});
                }
                let mut out = Map::new();
                let mut st = self.state.lock().await;
                for q in qs {
                    let Some(box_b64) = q.get("box").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(ts_val) = q.get("ts") else {
                        continue;
                    };
                    let Some(nonce) = q.get("nonce").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(sig) = q.get("sig").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if st.auth_fetch(box_b64, ts_val, nonce, sig) {
                        let blobs: Vec<Value> = st
                            .take_mail(box_b64)
                            .into_iter()
                            .map(|b| Value::String(B64.encode(b)))
                            .collect();
                        out.insert(box_b64.to_string(), Value::Array(blobs));
                    }
                }
                json!({"ok": true, "blobs": Value::Object(out)})
            }
            "put_chunk" => {
                let Some(blob_b64) = req.get("blob").and_then(|v| v.as_str()) else {
                    return json!({"ok": false, "err": "bad request"});
                };
                let Ok(blob) = B64.decode(blob_b64) else {
                    return json!({"ok": false, "err": "bad request"});
                };
                if blob.len() > MAX_CHUNK_BLOB {
                    return json!({"ok": false, "err": "quota"});
                }
                let mut hasher = Sha256::new();
                hasher.update(&blob);
                let h = hex::encode(hasher.finalize());
                let mut st = self.state.lock().await;
                if !st.chunks.contains_key(&h) && st.chunk_bytes + blob.len() > max_store {
                    st.chunk_gc();
                    if st.chunk_bytes + blob.len() > max_store {
                        return json!({"ok": false, "err": "quota"});
                    }
                }
                if !st.chunks.contains_key(&h) {
                    st.chunk_bytes += blob.len();
                    st.chunks.insert(h.clone(), blob.clone());
                }
                // Bounded 32 MiB encrypted ciphertext hot cache (FIFO eviction; zero plaintext).
                if !st.hot_chunks.contains_key(&h) && blob.len() <= HOT_CHUNK_CACHE_MAX_BYTES {
                    while st.hot_chunk_bytes + blob.len() > HOT_CHUNK_CACHE_MAX_BYTES {
                        if let Some(old_h) = st.hot_chunk_order.pop_front() {
                            if let Some(old_b) = st.hot_chunks.remove(&old_h) {
                                st.hot_chunk_bytes = st.hot_chunk_bytes.saturating_sub(old_b.len());
                            }
                        } else {
                            break;
                        }
                    }
                    st.hot_chunk_bytes += blob.len();
                    st.hot_chunk_order.push_back(h.clone());
                    st.hot_chunks.insert(h.clone(), blob);
                }
                st.chunk_ts.insert(h.clone(), now_secs());
                json!({"ok": true, "h": h})
            }
            "get_chunk" => {
                let Some(h) = req.get("h").and_then(|v| v.as_str()) else {
                    return json!({"ok": false, "err": "bad request"});
                };
                let mut st = self.state.lock().await;
                if let Some(blob) = st.hot_chunks.get(h).cloned().or_else(|| st.chunks.get(h).cloned()) {
                    st.chunk_ts.insert(h.to_string(), now_secs());
                    json!({"ok": true, "blob": B64.encode(blob)})
                } else {
                    json!({"ok": false, "blob": Value::Null})
                }
            }
            "chan_put" | "chan_meta" | "chan_get" if !chan_store => {
                json!({"ok": false, "err": "directory only"})
            }
            "chan_put" => self.handle_chan_put(req).await,
            "chan_meta" => {
                let Some(cid) = req.get("id").and_then(|v| v.as_str()) else {
                    return json!({"ok": true, "meta": Value::Null, "rot": []});
                };
                let st = self.state.lock().await;
                if let Some(ch) = st.chans.get(cid) {
                    let meta = ch.meta.as_ref().map(|b| Value::String(B64.encode(b))).unwrap_or(Value::Null);
                    json!({"ok": true, "meta": meta, "rot": ch.rot})
                } else {
                    json!({"ok": true, "meta": Value::Null, "rot": []})
                }
            }
            "chan_get" => {
                let Some(cid) = req.get("id").and_then(|v| v.as_str()) else {
                    return json!({"ok": false, "err": "bad"});
                };
                if !is_hex64(cid) {
                    return json!({"ok": false, "err": "bad"});
                }
                let since = req.get("since").and_then(|v| v.as_i64()).unwrap_or(0);
                let limit = req.get("limit").and_then(|v| v.as_i64()).unwrap_or(100).clamp(0, 100) as usize;
                let st = self.state.lock().await;
                if let Some(ch) = st.chans.get(cid) {
                    let posts: Vec<Value> = ch
                        .posts
                        .iter()
                        .filter(|(s, _, _)| *s > since)
                        .take(limit)
                        .map(|(s, _, b)| json!([s, B64.encode(b)]))
                        .collect();
                    let meta = ch.meta.as_ref().map(|b| Value::String(B64.encode(b))).unwrap_or(Value::Null);
                    json!({"ok": true, "posts": posts, "meta": meta, "rot": ch.rot})
                } else {
                    json!({"ok": true, "posts": [], "meta": Value::Null, "rot": []})
                }
            }
            "proxy" => self.handle_proxy(req).await,
            "onion" => self.handle_onion(req, peer_ip, peer_port).await,
            _ => json!({"ok": false, "err": "unknown op"}),
        }
    }

    async fn handle_chan_put(&self, req: &Value) -> Value {
        let Some(cid) = req.get("id").and_then(|v| v.as_str()) else {
            return json!({"ok": false, "err": "bad"});
        };
        let Some(kind) = req.get("kind").and_then(|v| v.as_str()) else {
            return json!({"ok": false, "err": "bad"});
        };
        if !is_hex64(cid) || !matches!(kind, "meta" | "post" | "rotate") {
            return json!({"ok": false, "err": "bad"});
        }
        let Ok(blob) = B64.decode(req.get("blob").and_then(|v| v.as_str()).unwrap_or("")) else {
            return json!({"ok": false, "err": "bad blob"});
        };
        let cap = match kind {
            "meta" => MAX_CHAN_META,
            "rotate" => MAX_CHAN_ROT,
            _ => MAX_CHAN_POST,
        };
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        if blob.len() > cap || st.chan_bytes + blob.len() > st.max_store {
            return json!({"ok": false, "err": "quota"});
        }
        let ch = st.chans.entry(cid.to_string()).or_insert_with(|| ChanEntry {
            meta: None,
            posts: Vec::new(),
            bytes: 0,
            rot: Vec::new(),
        });
        match kind {
            "rotate" => {
                let Some(meta_bytes) = ch.meta.as_ref() else {
                    return json!({"ok": false, "err": "no meta"});
                };
                let Ok(rec) = serde_json::from_slice::<Value>(&blob) else {
                    return json!({"ok": false, "err": "bad json"});
                };
                if !rec.is_object() {
                    return json!({"ok": false, "err": "bad rotation"});
                }
                let rec_n = rec.get("n").and_then(|v| v.as_str());
                let rec_o = rec.get("o").and_then(|v| v.as_str());
                if ch.rot.iter().any(|r| {
                    r.get("n").and_then(|v| v.as_str()) == rec_n
                        && r.get("o").and_then(|v| v.as_str()) == rec_o
                }) {
                    return json!({"ok": true, "dup": true});
                }
                let last = ch
                    .rot
                    .last()
                    .and_then(|r| r.get("n").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .or_else(|| {
                        serde_json::from_slice::<Value>(meta_bytes)
                            .ok()
                            .and_then(|m| m.get("p").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    });
                if !verify_channel_rotation(&rec, cid, last.as_deref()) {
                    return json!({"ok": false, "err": "bad rotation"});
                }
                if ch.rot.len() >= MAX_CHAN_ROTS {
                    return json!({"ok": false, "err": "rot full"});
                }
                ch.rot.push(rec);
                json!({"ok": true})
            }
            "meta" => {
                if ch.meta.is_none() {
                    let n = blob.len();
                    ch.meta = Some(blob);
                    ch.bytes += n;
                    st.chan_bytes += n;
                    return json!({"ok": true, "first": true});
                }
                let old_bytes = ch.meta.as_ref().unwrap().clone();
                let (Ok(om), Ok(nm)) = (
                    serde_json::from_slice::<Value>(&old_bytes),
                    serde_json::from_slice::<Value>(&blob),
                ) else {
                    return json!({"ok": true, "first": false});
                };
                let cur = ch
                    .rot
                    .last()
                    .and_then(|r| r.get("n").and_then(|v| v.as_str()))
                    .or_else(|| om.get("p").and_then(|v| v.as_str()));
                let same_owner = cur.is_some() && cur == nm.get("p").and_then(|v| v.as_str());
                let same_body = canonical_json(&om) == canonical_json(&nm);
                if same_owner && same_body {
                    return json!({"ok": true, "first": false, "same": true});
                }
                let old_ts = om.get("ts").and_then(|v| v.as_i64()).unwrap_or(0);
                let new_ts = nm.get("ts").and_then(|v| v.as_i64()).unwrap_or(0);
                let newer = new_ts > old_ts;
                let equiv = new_ts == old_ts && !same_body;
                if !same_owner || !(newer || equiv) || !verify_channel_meta(&nm) {
                    return json!({"ok": true, "first": false});
                }
                let old_len = old_bytes.len();
                let new_len = blob.len();
                ch.bytes = ch.bytes.saturating_add(new_len).saturating_sub(old_len);
                ch.meta = Some(blob);
                st.chan_bytes = st.chan_bytes.saturating_add(new_len).saturating_sub(old_len);
                json!({"ok": true, "first": true, "upd": true})
            }
            _ => {
                let Some(seq) = req.get("seq").and_then(|v| v.as_i64()) else {
                    return json!({"ok": false, "err": "bad"});
                };
                if !(0..(1i64 << 31)).contains(&seq) || ch.posts.iter().any(|(s, _, _)| *s == seq) {
                    return json!({"ok": true, "dup": true});
                }
                let n = blob.len();
                ch.posts.push((seq, now_secs(), blob));
                ch.posts.sort_by_key(|(s, _, _)| *s);
                ch.bytes += n;
                st.chan_bytes += n;
                let mut dropped = 0usize;
                while ch.posts.len() > MAX_CHAN_POSTS || ch.bytes > MAX_CHAN_BYTES {
                    let (_, _, b) = ch.posts.remove(0);
                    ch.bytes = ch.bytes.saturating_sub(b.len());
                    dropped += b.len();
                }
                st.chan_bytes = st.chan_bytes.saturating_sub(dropped);
                json!({"ok": true})
            }
        }
    }

    async fn handle_onion(&self, req: &Value, peer_ip: &str, peer_port: u16) -> Value {
        let Ok((inner, sk)) = onion::unseal(&self.static_key, &self.spub, req) else {
            return json!({"ok": false, "err": "bad onion"});
        };
        let inner_op = inner.get("op").and_then(|v| v.as_str()).unwrap_or("");
        if !inner.is_object() || !PROXY_OPS.contains(&inner_op) || inner_op == "onion" {
            return json!({"ok": false, "err": "bad onion"});
        }
        let resp = self.handle_via_onion(&inner, peer_ip, peer_port).await;
        match onion::seal_response(&sk, &resp) {
            Ok(oc) => json!({"ok": true, "oc": oc}),
            Err(_) => json!({"ok": false, "err": "bad onion"}),
        }
    }

    async fn handle_proxy(&self, req: &Value) -> Value {
        let Some(target) = req.get("target").and_then(|v| v.as_array()) else {
            return json!({"ok": false, "err": "bad target"});
        };
        if target.len() != 2 && target.len() != 3 {
            return json!({"ok": false, "err": "bad target"});
        }
        let Some(host) = target[0].as_str() else {
            return json!({"ok": false, "err": "bad target"});
        };
        let Some(port_i) = target[1].as_i64() else {
            return json!({"ok": false, "err": "bad target"});
        };
        if host.len() > 255 || !(1..65536).contains(&port_i) {
            return json!({"ok": false, "err": "bad target"});
        }
        let port = port_i as u16;
        let pin = if target.len() == 3 {
            let Some(k) = target[2].as_str() else {
                return json!({"ok": false, "err": "bad key"});
            };
            if !is_hex64(k) {
                return json!({"ok": false, "err": "bad key"});
            }
            Some(k)
        } else {
            None
        };
        let Some(inner) = req.get("req").filter(|v| v.is_object()) else {
            return json!({"ok": false, "err": "not a channel op"});
        };
        let inner_op = inner.get("op").and_then(|v| v.as_str()).unwrap_or("");
        if !PROXY_OPS.contains(&inner_op) {
            return json!({"ok": false, "err": "not a channel op"});
        }
        let depth = req.get("depth").and_then(|v| v.as_i64()).unwrap_or(0).min(PROXY_MAX_DEPTH);
        if inner_op == "proxy" && depth <= 0 {
            return json!({"ok": false, "err": "depth exceeded"});
        }
        // Self-loop guard (matches shade/server.py line 952)
        if port == self.actual_port
            && (ip_eq(host, &self.cfg.host) || ip_eq(host, &self.cfg.public_host))
        {
            return json!({"ok": false, "err": "loop"});
        }
        if !self.cfg.allow_private_proxy && is_private_or_special_ip(host) {
            return json!({"ok": false, "err": "bad target"});
        }
        {
            let mut st = self.state.lock().await;
            st.proxy_reqs += 1;
        }
        match wire::request(host, port, pin, inner, self.cfg.obfs, 10).await {
            Ok(resp) => json!({"ok": true, "resp": resp}),
            Err(_) => json!({"ok": false, "err": "proxy failed"}),
        }
    }

    // ------------------------------------------------------------ admin panel API
    pub async fn panel_state(&self) -> Value {
        let st = self.state.lock().await;
        let now = now_secs();
        let code = format!("{}:{}#{}", self.cfg.public_host, self.actual_port, self.spub);
        let active_peers: Vec<Value> = {
            let mut v = Vec::new();
            for ((h, p), (sp, ts)) in &st.peers {
                if now - *ts < st.peer_ttl {
                    let pub_short = if sp.len() > 16 {
                        format!("{}…{}", &sp[..8], &sp[sp.len() - 6..])
                    } else {
                        sp.clone()
                    };
                    v.push(json!({
                        "host": h,
                        "port": p,
                        "pub_short": pub_short,
                        "last_seen_secs_ago": (now - *ts).max(0.0) as u64,
                        "kind": "peer",
                    }));
                }
            }
            for ((h, p), (sp, ts)) in &st.bridges {
                if now - *ts < st.peer_ttl {
                    let pub_short = if sp.len() > 16 {
                        format!("{}…{}", &sp[..8], &sp[sp.len() - 6..])
                    } else {
                        sp.clone()
                    };
                    v.push(json!({
                        "host": h,
                        "port": p,
                        "pub_short": pub_short,
                        "last_seen_secs_ago": (now - *ts).max(0.0) as u64,
                        "kind": "bridge",
                    }));
                }
            }
            v
        };
        let mut chan_posts_total: usize = 0;
        let channels_list: Vec<Value> = st
            .chans
            .iter()
            .map(|(cid, ch)| {
                chan_posts_total += ch.posts.len();
                let id_short = if cid.len() > 16 {
                    format!("{}…{}", &cid[..8], &cid[cid.len() - 6..])
                } else {
                    cid.clone()
                };
                json!({
                    "id": cid,
                    "id_short": id_short,
                    "posts": ch.posts.len(),
                    "has_meta": ch.meta.is_some(),
                    "bytes": ch.bytes,
                    "rotations": ch.rot.len(),
                })
            })
            .collect();
        let mail_blobs: usize = st.mail.values().map(|v| v.len()).sum();
        let active_peer_count = st.peers.iter().filter(|(_, (_, t))| now - *t < st.peer_ttl).count();
        let active_bridge_count = st.bridges.iter().filter(|(_, (_, t))| now - *t < st.peer_ttl).count();
        let active_nat_count = st.nat.values().filter(|v| v.auth).count();
        let total_ram_b = st.mail_bytes + st.chunk_bytes + st.chan_bytes + st.relay_bytes;
        json!({
            "code": code,
            "mode": {
                "storing": !st.directory_only,
                "directory_only": st.directory_only,
                "chan_store": st.chan_store,
                "obfs": self.cfg.obfs,
                "pow_bits": self.cfg.pow_bits,
                "invite_only": st.invite_code.is_some(),
                "invite_code": st.invite_code,
                "invite_strict": self.cfg.invite_strict,
                "invite_relays": self.cfg.invite_relays,
            },
            "toggles": {
                "pex": st.pex,
                "mail": !st.directory_only,
                "chunks": st.store_chunks,
                "allow_direct": !st.relays_only,
                "chans": st.chan_store,
                "nat_relay": st.nat_relay,
                "punch": st.punch,
            },
            "limits": {
                "peer_ttl": st.peer_ttl as u64,
                "max_store_mb": (st.max_store >> 20).max(1),
                "rate": st.rate,
                "write_rate": st.write_rate,
            },
            "stats": {
                "uptime": (now - st.started_at).max(0.0),
                "conns": st.seen_conns,
                "reqs": st.seen_reqs,
                "rate_limited": st.rate_limited,
                "peers": active_peer_count,
                "bridges": active_bridge_count,
                "nat_relays": active_nat_count,
                "punch_reqs": st.punch_reqs,
                "proxy_reqs": st.proxy_reqs,
                "boxes": st.mail.len(),
                "mail_blobs": mail_blobs,
                "mail_b": st.mail_bytes,
                "chunks_n": st.chunks.len(),
                "chunk_b": st.chunk_bytes,
                "chans_n": st.chans.len(),
                "chan_posts": chan_posts_total,
                "chan_b": st.chan_bytes,
                "relay_b": st.relay_bytes,
                "total_ram_b": total_ram_b,
                "max_ram_b": st.max_store,
            },
            "peers_list": active_peers,
            "channels_list": channels_list,
        })
    }

    pub async fn panel_set(&self, key: &str, value: &Value) -> Result<Value, String> {
        {
            let mut st = self.state.lock().await;
            match key {
                "pex" => st.pex = value.as_bool().ok_or("expected bool")?,
                "mail" => st.directory_only = !value.as_bool().ok_or("expected bool")?,
                "chunks" => st.store_chunks = value.as_bool().ok_or("expected bool")?,
                "allow_direct" => st.relays_only = !value.as_bool().ok_or("expected bool")?,
                "relays_only" => st.relays_only = value.as_bool().ok_or("expected bool")?,
                "chans" => st.chan_store = value.as_bool().ok_or("expected bool")?,
                "nat_relay" => st.nat_relay = value.as_bool().ok_or("expected bool")?,
                "punch" => st.punch = value.as_bool().ok_or("expected bool")?,
                "peer_ttl" => {
                    let v = value.as_u64().ok_or("expected integer")?;
                    st.peer_ttl = v.clamp(30, 7 * 86400) as f64;
                }
                "max_store_mb" => {
                    let v = value.as_u64().ok_or("expected integer")?;
                    st.max_store = (v.clamp(1, 4096) as usize) << 20;
                }
                "rate" => {
                    let v = value.as_u64().ok_or("expected integer")?;
                    st.rate = v.clamp(1, 100_000) as usize;
                }
                "write_rate" => {
                    let v = value.as_u64().ok_or("expected integer")?;
                    st.write_rate = v.clamp(1, 100_000) as usize;
                }
                _ => return Err("unknown setting".into()),
            }
        }
        Ok(self.panel_state().await)
    }

    pub async fn panel_prune(&self) -> Value {
        let freed = {
            let mut st = self.state.lock().await;
            let f_mail = st.mail_gc();
            let f_chunk = st.chunk_gc();
            st.nat_prune();
            let pttl = st.peer_ttl;
            st.peer_prune(pttl);
            let now = now_secs();
            st.nonces.retain(|_, t| now - *t < 120.0);
            f_mail + f_chunk
        };
        let mut state = self.panel_state().await;
        if let Some(obj) = state.as_object_mut() {
            obj.insert("freed_bytes".into(), Value::from(freed));
        }
        state
    }

    pub async fn panel_flush(&self, what: &str) -> Result<Value, String> {
        {
            let mut st = self.state.lock().await;
            match what {
                "mail" | "chunks" | "chans" | "peers" | "all" => {
                    if what == "mail" || what == "all" {
                        st.mail.clear();
                        st.mail_bytes = 0;
                    }
                    if what == "chunks" || what == "all" {
                        st.chunks.clear();
                        st.chunk_ts.clear();
                        st.chunk_bytes = 0;
                    }
                    if what == "chans" || what == "all" {
                        st.chans.clear();
                        st.chan_bytes = 0;
                    }
                    if what == "peers" || what == "all" {
                        st.peers.clear();
                        st.bridges.clear();
                        st.nat.clear();
                    }
                    if what == "all" {
                        for (_, res) in st.results.drain() {
                            res.notify.notify_waiters();
                        }
                        st.relay_bytes = 0;
                    }
                }
                _ => return Err("bad flush target".into()),
            }
        }
        Ok(self.panel_state().await)
    }

    pub async fn panel_rotate_invite(&self) -> Result<Value, String> {
        let new_code = {
            let mut st = self.state.lock().await;
            if st.invite_code.is_none() {
                return Err("invite-only mode is not enabled".into());
            }
            let mut raw = [0u8; 8];
            OsRng.fill_bytes(&mut raw);
            let code = hex::encode(raw);
            st.invite_code = Some(code.clone());
            code
        };
        let mut state = self.panel_state().await;
        if let Some(obj) = state.as_object_mut() {
            obj.insert("new_invite_code".into(), Value::String(new_code));
        }
        Ok(state)
    }
}
