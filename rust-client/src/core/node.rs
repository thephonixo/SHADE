//! Pure-Rust S.H.A.D.E Node — replaces shade/node.py + shade/web.py + start.py
//! Zero Python dependency on the client side.

use crate::core::crypto::{
    b64d, b64d32, b64e, chan_post_chain_hash, channel_post_ok, channel_post_sig,
    make_card, make_channel_code, make_channel_meta, make_channel_rotation, now_ts,
    parse_card, parse_channel_code, valid_handle, verify_channel_meta,
    verify_profile, Channel, Identity, MAX_CHAN_AVATAR_B64,
};
use crate::core::lsd::{start_lsd, LsdHandle, LsdPeer};
use crate::core::onion;
use crate::core::store::Store;
use crate::core::wire::{self, parse_addr, request as wire_request, WireConfig};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::OsRng, seq::SliceRandom, RngCore};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const MAX_TRACKERS: usize = 100;
const CHUNK: usize = 128 * 1024;
const MAX_FILE: usize = 200 * 1024 * 1024;
const MAX_CHAN_FILE: usize = 800 * CHUNK;
const OUTBOX_MAX: usize = 200;
const CACHE_MAX: usize = 300;
const BRIDGE_POOL_MAX: usize = 100;
const K: usize = 6;
const K_OFFLINE: usize = 12;

pub const EMBEDDED_DEFAULT_TRACKERS: &str = include_str!("../../../default_tracker.txt");
pub const EMBEDDED_DEFAULT_BRIDGES: &str = include_str!("../../../default_bridges.txt");

pub type AddrTuple = (String, u16, Option<String>);

pub fn data_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("shade_data");
            // Check if running inside target/release or target/debug
            let in_target = dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s == "release" || s == "debug")
                .unwrap_or(false);
            if !in_target {
                return candidate;
            }
            if let Some(root) = dir.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
                return root.join("shade_data");
            }
        }
    }
    PathBuf::from("shade_data")
}

pub fn read_bundled_or_here(name: &str, embedded: &str) -> String {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(name);
            if let Ok(s) = fs::read_to_string(&p) {
                return s;
            }
        }
    }
    if let Ok(s) = fs::read_to_string(name) {
        return s;
    }
    embedded.to_string()
}

pub fn default_settings() -> Value {
    json!({
        "lsd": true,
        "upnp": true,
        "bridge": true,
        "default_bridges": true,
        "unlisted": false,
        "help_hint": true,
        "animations": true,
        "use_tor": false,
        "tor_addr": "127.0.0.1:9050",
        "cover_traffic": false,
        "cover_kbps": 4,
        "obfs": false,
        "ram_only": false,
        "two_hop": false,
        "invite_code": false,
        "tls": false,
        "tls_sni": "",
        "journalist": false,
        "chan_jitter": 15,
        "ghost": true,
        "hive": true,
        "mesh": true,
        "routing_mode": "tracker_first",
        "chat_routing_modes": {},
        "direct_tracker_fallback": true,
        "random_relay_order": true,
        "allow_single_hop": true,
        "send_jitter": false,
        "multi_hop_target": 2,
        "custom_tracker_enabled": false,
        "custom_tracker_code": "",
        "stealth_mode": false,
        "auto_cleanup_days": 30,
        "hide_notif_previews": false,
        "lock_on_minimize": false,
        "lang": crate::i18n::load_lang_pref().as_str(),
        "theme": "obsidian_purple",
        "anti_screenshot": false,
        "stealth_notifications": false,
        "voice_scrambler": false,
        "image_quality": "original",
        "lan_only_mode": false,
    })
}

pub fn load_settings(data: &Path) -> Value {
    let mut base = default_settings();
    let p = data.join("settings.json");
    if let Ok(raw) = fs::read_to_string(&p) {
        if let Ok(Value::Object(saved)) = serde_json::from_str::<Value>(&raw) {
            if let Some(obj) = base.as_object_mut() {
                for (k, v) in saved {
                    obj.insert(k, v);
                }
            }
        }
    }
    if let Some(obj) = base.as_object_mut() {
        obj.insert("ghost".into(), json!(true));
        obj.insert("hive".into(), json!(true));
    }
    base
}

pub fn save_settings(data: &Path, settings: &Value) {
    let _ = fs::create_dir_all(data);
    let tmp = data.join("settings.json.tmp");
    let dst = data.join("settings.json");
    if let Ok(raw) = serde_json::to_vec(settings) {
        if fs::write(&tmp, raw).is_ok() {
            let _ = fs::rename(&tmp, &dst);
        }
    }
}

pub fn tracker_code(t: &AddrTuple) -> String {
    if crate::core::http_tracker::is_https_tracker(&t.0) {
        return match &t.2 {
            Some(k) if !k.is_empty() => format!("{}#{k}", t.0),
            _ => t.0.clone(),
        };
    }
    let h = if t.0.contains(':') {
        format!("[{}]", t.0)
    } else {
        t.0.clone()
    };
    match &t.2 {
        Some(k) if !k.is_empty() => format!("{h}:{}#{k}", t.1),
        _ => format!("{h}:{}", t.1),
    }
}

pub fn parse_trackers(text: &str) -> (Vec<AddrTuple>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    let mut seen: HashSet<(String, u16)> = HashSet::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for tok in line.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if let Some((host, port, Some(key))) = crate::core::http_tracker::parse_tracker_addr(tok) {
                if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let h = host.to_lowercase();
                    if seen.insert((h.clone(), port)) {
                        ok.push((h, port, Some(key.to_lowercase())));
                    }
                    continue;
                }
            }
            bad.push(tok.chars().take(80).collect());
        }
    }
    (ok, bad)
}

pub fn safe_name(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let mut cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned = cleaned.trim_start_matches('.').chars().take(100).collect();
    if cleaned.is_empty() {
        cleaned = "file".into();
    }
    let ext = cleaned.rsplit('.').next().unwrap_or("").to_lowercase();
    if matches!(
        ext.as_str(),
        "exe" | "bat" | "cmd" | "com" | "scr" | "ps1" | "vbs" | "js" | "msi" | "lnk" | "jar" | "sh"
    ) {
        cleaned.push_str(".blocked");
    }
    cleaned
}

fn chan_hash(handle: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"nexus-channel|");
    h.update(handle.trim().to_lowercase().as_bytes());
    hex::encode(h.finalize())
}

fn canonical_json_value(v: &Value) -> Value {
    match v {
        Value::Object(obj) => {
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            let mut map = Map::new();
            for k in keys {
                map.insert(k.clone(), canonical_json_value(&obj[k]));
            }
            Value::Object(map)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json_value).collect()),
        other => other.clone(),
    }
}

fn canonical_json_str(v: &Value) -> String {
    serde_json::to_string(&canonical_json_value(v)).unwrap_or_default()
}

fn mf_hash(mf: &Value) -> String {
    let raw = canonical_json_str(mf);
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn xor_dist(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

fn closest_relays(tgt: &[u8], relays: &[AddrTuple], k: usize) -> Vec<AddrTuple> {
    let mut scored: Vec<(Vec<u8>, AddrTuple)> = relays
        .iter()
        .filter_map(|r| {
            let spub = r.2.as_ref()?;
            let key_bytes = hex::decode(spub).ok()?;
            let id = Sha256::digest(&key_bytes);
            Some((xor_dist(tgt, &id), r.clone()))
        })
        .collect();
    scored.sort_by(|a, b| a.0.cmp(&b.0));
    scored.into_iter().take(k).map(|(_, r)| r).collect()
}

fn make_nonce(seq: i64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&(seq as u64).to_be_bytes());
    n
}

fn new_box_key() -> String {
    let k = SigningKey::generate(&mut OsRng);
    b64e(&k.to_bytes())
}

fn box_pub(priv_b64: &str) -> Result<String, String> {
    let b = b64d32(priv_b64)?;
    let k = SigningKey::from_bytes(&b);
    Ok(b64e(&k.verifying_key().to_bytes()))
}

pub struct Node {
    pub data_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub store: Store,
    pub ident: Identity,
    pub chan: Channel,
    pub settings: Value,
    pub wire_cfg: WireConfig,

    pub base_trackers: Vec<AddrTuple>,
    pub added_trackers: Vec<AddrTuple>,
    pub removed_trackers: HashSet<(String, u16)>,
    pub trackers: Vec<AddrTuple>,
    pub tracker_ok: bool,
    pub tracker_status: HashMap<(String, u16), (bool, String, i64, bool)>, // (ok, err, ts, storing)

    pub seeds: HashMap<(String, u16), String>,
    pub seed_default: HashSet<(String, u16)>,
    pub known: HashMap<(String, u16), (String, i64)>,
    pub bridge_pool: HashMap<(String, u16), (String, i64)>,

    pub contacts: HashMap<String, Value>,
    pub groups: HashMap<String, Value>,
    pub group_invites: HashMap<String, Value>,
    pub channels: HashMap<String, Value>,
    pub history: Vec<Value>,
    pub intro: Vec<String>,
    pub seen_blobs: VecDeque<String>,
    pub seen_mids: VecDeque<String>,
    pub profile: Option<Value>,
    pub read_in: HashMap<String, i64>,
    pub read_ts: HashMap<String, i64>,
    pub rd_sent: HashMap<String, i64>,
    pub typing_in: HashMap<String, i64>,
    pub outbox: Vec<Value>,

    pub lsd_peers: Arc<Mutex<HashMap<(String, u16), LsdPeer>>>,
    pub lsd_handle: Option<LsdHandle>,
    pub last_route_hops: Vec<(String, bool)>,

    pub done_files: HashMap<String, String>,
    pub busy_files: HashSet<String>,
    pub last_error: String,
    pub proxied_mail_reqs: i64,
    pub direct_mail_reqs: i64,
    pub last_chan_sync: i64,
    pub relay_health: HashMap<(String, u16), (u64, u64, u64, i64)>, // (ok, fail, avg_ms, cooldown_until)
    pub diag_warnings: Vec<String>,
}

impl Node {
    pub fn open(data_dir: PathBuf, password: &str, tracker_input: Option<&str>) -> Result<Self, String> {
        fs::create_dir_all(&data_dir).map_err(|e| format!("create data dir: {e}"))?;
        let downloads_dir = data_dir.join("downloads");
        fs::create_dir_all(&downloads_dir).ok();

        let settings = load_settings(&data_dir);
        let ram_only = settings["ram_only"].as_bool().unwrap_or(false);
        let state_path = data_dir.join("shade.state");
        let mut store = Store::open_or_new(&state_path, password, ram_only)?;

        let def_txt = read_bundled_or_here("default_tracker.txt", EMBEDDED_DEFAULT_TRACKERS);
        let (mut base_trackers, _) = parse_trackers(&def_txt);
        if let Some(ti) = tracker_input {
            let (extra, _) = parse_trackers(ti);
            for t in extra {
                if !base_trackers.iter().any(|x| x.0 == t.0 && x.1 == t.1) {
                    base_trackers.push(t);
                }
            }
        }

        let def_br_txt = read_bundled_or_here("default_bridges.txt", EMBEDDED_DEFAULT_BRIDGES);
        let (def_bridges, _) = parse_trackers(&def_br_txt);

        let use_tor = settings["use_tor"].as_bool().unwrap_or(false);
        let tor_addr = settings["tor_addr"].as_str().unwrap_or("127.0.0.1:9050");
        let proxy = if use_tor {
            parse_addr(tor_addr).map(|(h, p, _)| (h, p))
        } else {
            None
        };

        let wire_cfg = WireConfig {
            proxy,
            obfs: settings["obfs"].as_bool().unwrap_or(false),
            tls: settings["tls"].as_bool().unwrap_or(false),
            tls_sni: settings["tls_sni"].as_str().unwrap_or("").to_string(),
        };

        let mut node = if !store.exists() {
            // Allow entering the app immediately and setting a tracker later in Settings.
            let ident = Identity::generate();
            let chan = Channel::new(ident.clone());
            let intro = vec![new_box_key()];
            let mut n = Self {
                data_dir,
                downloads_dir,
                store,
                ident,
                chan,
                settings,
                wire_cfg,
                base_trackers: base_trackers.clone(),
                added_trackers: Vec::new(),
                removed_trackers: HashSet::new(),
                trackers: base_trackers,
                tracker_ok: false,
                tracker_status: HashMap::new(),
                seeds: HashMap::new(),
                seed_default: HashSet::new(),
                known: HashMap::new(),
                bridge_pool: HashMap::new(),
                contacts: HashMap::new(),
                groups: HashMap::new(),
                group_invites: HashMap::new(),
                channels: HashMap::new(),
                history: Vec::new(),
                intro,
                seen_blobs: VecDeque::new(),
                seen_mids: VecDeque::new(),
                profile: None,
                read_in: HashMap::new(),
                read_ts: HashMap::new(),
                rd_sent: HashMap::new(),
                typing_in: HashMap::new(),
                outbox: Vec::new(),
                lsd_peers: Arc::new(Mutex::new(HashMap::new())),
                lsd_handle: None,
                last_route_hops: Vec::new(),
                done_files: HashMap::new(),
                busy_files: HashSet::new(),
                last_error: String::new(),
                proxied_mail_reqs: 0,
                direct_mail_reqs: 0,
                last_chan_sync: 0,
                relay_health: HashMap::new(),
                diag_warnings: Vec::new(),
            };
            n.apply_default_bridges(&def_bridges);
            n.save()?;
            n
        } else {
            let d = store.load()?;
            let ident = Identity::from_dict(&d["ident"])?;
            let chan = Channel::from_dict(ident.clone(), &d["chan"])?;

            let mut added_trackers = Vec::new();
            if let Some(arr) = d.get("tk_added").and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        let (parsed, _) = parse_trackers(s);
                        added_trackers.extend(parsed);
                    }
                }
            }
            let mut removed_trackers = HashSet::new();
            if let Some(arr) = d.get("tk_removed").and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        if let Some((h, p, _)) = parse_addr(s) {
                            removed_trackers.insert((h, p));
                        }
                    }
                }
            }

            let contacts = d
                .get("contacts")
                .and_then(|v| v.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            let groups = d
                .get("groups")
                .and_then(|v| v.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            let group_invites = d
                .get("ginv")
                .and_then(|v| v.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            let channels = d
                .get("channels")
                .and_then(|v| v.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            let history = d
                .get("history")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let intro = d
                .get("intro")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| vec![new_box_key()]);

            let seen_blobs: VecDeque<String> = d
                .get("seen")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            let seen_mids: VecDeque<String> = d
                .get("mids")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            let profile = d.get("profile").cloned().filter(|v| !v.is_null());

            let read_in = d
                .get("reads")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_i64().map(|ts| (k.clone(), ts)))
                        .collect()
                })
                .unwrap_or_default();

            let mut outbox = Vec::new();
            if let Some(arr) = d.get("outbox").and_then(|v| v.as_array()) {
                for item in arr.iter().take(OUTBOX_MAX) {
                    if let Some(a) = item.as_array() {
                        if a.len() >= 6 {
                            outbox.push(json!({
                                "to": a[0],
                                "box": a[1],
                                "blob": a[2],
                                "ts": a[3],
                                "tries": a[4],
                                "conv": a[5],
                                "mid": a.get(6).cloned().unwrap_or(Value::Null),
                                "next": 0,
                            }));
                        }
                    }
                }
            }

            let mut n = Self {
                data_dir,
                downloads_dir,
                store,
                ident,
                chan,
                settings,
                wire_cfg,
                base_trackers,
                added_trackers,
                removed_trackers,
                trackers: Vec::new(),
                tracker_ok: false,
                tracker_status: HashMap::new(),
                seeds: HashMap::new(),
                seed_default: HashSet::new(),
                known: HashMap::new(),
                bridge_pool: HashMap::new(),
                contacts,
                groups,
                group_invites,
                channels,
                history,
                intro,
                seen_blobs,
                seen_mids,
                profile,
                read_in,
                read_ts: HashMap::new(),
                rd_sent: HashMap::new(),
                typing_in: HashMap::new(),
                outbox,
                lsd_peers: Arc::new(Mutex::new(HashMap::new())),
                lsd_handle: None,
                last_route_hops: Vec::new(),
                done_files: HashMap::new(),
                busy_files: HashSet::new(),
                last_error: String::new(),
                proxied_mail_reqs: 0,
                direct_mail_reqs: 0,
                last_chan_sync: 0,
                relay_health: HashMap::new(),
                diag_warnings: Vec::new(),
            };

            let now = now_ts();
            for e in &n.history {
                if let Some(conv) = e.get("conv").and_then(|v| v.as_str()) {
                    n.read_ts.insert(conv.to_string(), now);
                }
            }

            if let Some(arr) = d.get("seeds").and_then(|v| v.as_array()) {
                for e in arr {
                    if let Some(a) = e.as_array() {
                        if a.len() == 3 {
                            if let (Some(h), Some(p), Some(s)) =
                                (a[0].as_str(), a[1].as_u64(), a[2].as_str())
                            {
                                n.seeds.insert((h.to_string(), p as u16), s.to_lowercase());
                                n.known.insert((h.to_string(), p as u16), (s.to_lowercase(), now));
                            }
                        }
                    }
                }
            }
            if let Some(arr) = d.get("relays").and_then(|v| v.as_array()) {
                for e in arr.iter().take(CACHE_MAX) {
                    if let Some(a) = e.as_array() {
                        if a.len() >= 4 {
                            if let (Some(h), Some(p), Some(s), Some(ts)) =
                                (a[0].as_str(), a[1].as_u64(), a[2].as_str(), a[3].as_i64())
                            {
                                n.known.entry((h.to_string(), p as u16)).or_insert((s.to_lowercase(), ts));
                            }
                        }
                    }
                }
            }
            if let Some(arr) = d.get("bridges").and_then(|v| v.as_array()) {
                for e in arr.iter().take(BRIDGE_POOL_MAX) {
                    if let Some(a) = e.as_array() {
                        if a.len() >= 4 {
                            if let (Some(h), Some(p), Some(s), Some(ts)) =
                                (a[0].as_str(), a[1].as_u64(), a[2].as_str(), a[3].as_i64())
                            {
                                n.bridge_pool.insert((h.to_string(), p as u16), (s.to_lowercase(), ts));
                                n.known.entry((h.to_string(), p as u16)).or_insert((s.to_lowercase(), ts));
                            }
                        }
                    }
                }
            }

            n.rebuild_trackers();
            // Allow unlocking even if no tracker is configured yet.
            n.apply_default_bridges(&def_bridges);
            n
        };

        if node.intro.is_empty() {
            node.intro.push(new_box_key());
        }
        Ok(node)
    }

    fn apply_default_bridges(&mut self, def_bridges: &[AddrTuple]) {
        let on = self.settings["default_bridges"].as_bool().unwrap_or(true);
        for k in self.seed_default.drain() {
            self.seeds.remove(&k);
        }
        if on {
            let now = now_ts();
            for (h, p, sp) in def_bridges {
                if let Some(s) = sp {
                    let key = (h.clone(), *p);
                    if !self.seeds.contains_key(&key) {
                        self.seeds.insert(key.clone(), s.clone());
                        self.seed_default.insert(key.clone());
                        self.known.entry(key).or_insert((s.clone(), now));
                    }
                }
            }
        }
    }

    pub fn rebuild_trackers(&mut self) {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        if self.settings["custom_tracker_enabled"].as_bool().unwrap_or(false) {
            if let Some(code) = self.settings["custom_tracker_code"].as_str() {
                if let Some(ct) = crate::core::http_tracker::parse_tracker_addr(code.trim()) {
                    let valid_key = ct
                        .2
                        .as_deref()
                        .map(|k| k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit()))
                        .unwrap_or(false);
                    if valid_key && ct.1 > 0 {
                        seen.insert((ct.0.clone(), ct.1));
                        out.push(ct);
                    }
                }
            }
        }
        for t in self.base_trackers.iter().chain(self.added_trackers.iter()) {
            let k = (t.0.clone(), t.1);
            if !self.removed_trackers.contains(&k) && seen.insert(k) {
                out.push(t.clone());
                if out.len() >= MAX_TRACKERS {
                    break;
                }
            }
        }
        self.trackers = out;
    }

    pub fn id(&self) -> String {
        self.ident.id()
    }

    pub fn snapshot(&self) -> Value {
        let mut relays_v: Vec<(& (String, u16), & (String, i64))> = self.known.iter().collect();
        relays_v.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
        let relays: Vec<Value> = relays_v
            .into_iter()
            .take(CACHE_MAX)
            .map(|((h, p), (s, ts))| json!([h, p, s, ts]))
            .collect();

        let bridges: Vec<Value> = self
            .bridge_pool
            .iter()
            .take(BRIDGE_POOL_MAX)
            .map(|((h, p), (s, ts))| json!([h, p, s, ts]))
            .collect();

        let seeds: Vec<Value> = self
            .seeds
            .iter()
            .filter(|(k, _)| !self.seed_default.contains(*k))
            .map(|((h, p), s)| json!([h, p, s]))
            .collect();

        let outbox: Vec<Value> = self
            .outbox
            .iter()
            .take(OUTBOX_MAX)
            .map(|e| {
                json!([
                    e["to"],
                    e["box"],
                    e["blob"],
                    e["ts"],
                    e["tries"],
                    e["conv"],
                    e["mid"],
                ])
            })
            .collect();

        let hist_start = self.history.len().saturating_sub(5000);
        let hist_slice = self.history[hist_start..].to_vec();

        json!({
            "v": 1,
            "ident": self.ident.to_dict(),
            "chan": self.chan.to_dict(),
            "contacts": self.contacts,
            "groups": self.groups,
            "history": hist_slice,
            "intro": self.intro,
            "seen": self.seen_blobs.iter().cloned().collect::<Vec<_>>(),
            "mids": self.seen_mids.iter().cloned().collect::<Vec<_>>(),
            "profile": self.profile,
            "channels": self.channels,
            "ginv": self.group_invites,
            "nsk": Value::Null,
            "relays": relays,
            "bridges": bridges,
            "seeds": seeds,
            "reads": self.read_in,
            "outbox": outbox,
            "tk_added": self.added_trackers.iter().map(tracker_code).collect::<Vec<_>>(),
            "tk_removed": self.removed_trackers.iter().map(|(h, p)| format!("{h}:{p}")).collect::<Vec<_>>(),
        })
    }

    pub fn save(&mut self) -> Result<(), String> {
        let snap = self.snapshot();
        self.store.save(&snap)
    }

    // ---------------------------------------------------------- Network helpers

    fn live_relays(&self) -> Vec<AddrTuple> {
        let mut out: Vec<AddrTuple> = self
            .known
            .iter()
            .map(|((h, p), (s, _))| (h.clone(), *p, Some(s.clone())))
            .collect();
        if let Ok(lsd) = self.lsd_peers.lock() {
            for ((h, p), lp) in lsd.iter() {
                if !self.known.contains_key(&(h.clone(), *p)) {
                    out.push((h.clone(), *p, Some(lp.spub.clone())));
                }
            }
        }
        out
    }

    async fn try_server(&self, srv: &AddrTuple, req: &Value, timeout_secs: u64) -> Option<Value> {
        if crate::core::http_tracker::is_https_tracker(&srv.0) {
            return crate::core::http_tracker::https_rpc(&srv.0, srv.1, req, timeout_secs)
                .await
                .ok();
        }
        wire_request(&srv.0, srv.1, srv.2.as_deref(), req, &self.wire_cfg, timeout_secs)
            .await
            .ok()
    }

    async fn sealed_via(
        &mut self,
        relay: &AddrTuple,
        target: &AddrTuple,
        req: &Value,
        timeout_secs: u64,
    ) -> Option<Value> {
        let key = target.2.as_deref()?;
        let (sealed, sk) = onion::seal(key, req).ok()?;
        let proxy_req = json!({
            "op": "proxy",
            "target": [target.0, target.1, key],
            "req": sealed,
        });
        let r = self.try_server(relay, &proxy_req, timeout_secs).await?;
        if !r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return None;
        }
        let rr = r.get("resp")?;
        if let Some(oc) = rr.get("oc").and_then(|v| v.as_str()) {
            return onion::open_response(&sk, oc).ok();
        }
        None
    }

    fn subnet_v4(host: &str) -> String {
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
            format!("{}.{}.{}", parts[0], parts[1], parts[2])
        } else {
            host.to_string()
        }
    }

    fn record_relay_result(&mut self, relay: &AddrTuple, ok: bool, elapsed_ms: u64) {
        let now = now_ts();
        let entry = self
            .relay_health
            .entry((relay.0.clone(), relay.1))
            .or_insert((0, 0, elapsed_ms, 0));
        if ok {
            entry.0 = entry.0.saturating_add(1);
            entry.2 = if entry.2 == 0 {
                elapsed_ms
            } else {
                (entry.2 * 3 + elapsed_ms) / 4
            };
            entry.3 = 0;
        } else {
            entry.1 = entry.1.saturating_add(1);
            // Immediate 60s cooldown so dead relays don't stall every subsequent send.
            entry.3 = now + 60;
        }
    }

    fn select_diverse_relays(&self, target: &AddrTuple) -> Vec<AddrTuple> {
        let now = now_ts();
        let mut pool: Vec<AddrTuple> = self
            .live_relays()
            .into_iter()
            .filter(|r| {
                if r.0 == target.0 && r.1 == target.1 {
                    return false;
                }
                let cooled = self
                    .relay_health
                    .get(&(r.0.clone(), r.1))
                    .map(|e| e.3 > now)
                    .unwrap_or(false);
                !cooled
            })
            .collect();
        pool.shuffle(&mut OsRng);
        pool.sort_by_key(|r| {
            let (ok, fail, ms, _) = self
                .relay_health
                .get(&(r.0.clone(), r.1))
                .copied()
                .unwrap_or((0, 0, 120, 0));
            let penalty = fail.saturating_mul(250).saturating_sub(ok.saturating_mul(20));
            ms.saturating_add(penalty)
        });
        let mut diverse = Vec::new();
        let mut seen_subnets: HashSet<String> = HashSet::new();
        let mut overflow = Vec::new();
        for r in pool {
            let sn = Self::subnet_v4(&r.0);
            if seen_subnets.insert(sn) {
                diverse.push(r);
            } else {
                overflow.push(r);
            }
        }
        diverse.extend(overflow);
        diverse
    }

    async fn sealed_chain_via(
        &mut self,
        chain: &[AddrTuple],
        target: &AddrTuple,
        req: &Value,
        timeout_secs: u64,
    ) -> Option<Value> {
        let t_key = target.2.as_deref()?;
        let (mut inner_req, t_sk) = onion::seal(t_key, req).ok()?;
        let mut sks: Vec<[u8; 32]> = vec![t_sk];
        let mut cur_target = target;

        for hop in chain.iter().skip(1).rev() {
            let h_key = hop.2.as_deref()?;
            let wrapped = json!({
                "op": "proxy",
                "target": [cur_target.0, cur_target.1, cur_target.2.as_deref().unwrap_or("")],
                "req": inner_req,
            });
            let (sealed_h, h_sk) = onion::seal(h_key, &wrapped).ok()?;
            inner_req = sealed_h;
            sks.push(h_sk);
            cur_target = hop;
        }

        let entry = &chain[0];
        let outer_req = json!({
            "op": "proxy",
            "target": [cur_target.0, cur_target.1, cur_target.2.as_deref().unwrap_or("")],
            "req": inner_req,
        });
        let started = std::time::Instant::now();
        let r = self.try_server(entry, &outer_req, timeout_secs).await;
        let ms = started.elapsed().as_millis() as u64;
        let Some(resp) = r else {
            self.record_relay_result(entry, false, ms);
            return None;
        };
        if !resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            self.record_relay_result(entry, false, ms);
            return None;
        }
        let mut cur_val = resp.get("resp")?.clone();
        for sk in sks.iter().rev() {
            let oc = cur_val.get("oc").and_then(|v| v.as_str())?;
            let peeled = onion::open_response(sk, oc).ok()?;
            if let Some(next_resp) = peeled.get("resp") {
                cur_val = next_resp.clone();
            } else {
                cur_val = peeled;
            }
        }
        self.record_relay_result(entry, true, ms);
        Some(cur_val)
    }

    pub fn relay_hub_view(&self) -> Vec<Value> {
        let now = now_ts();
        let mut out = Vec::new();
        for (idx, r) in self.live_relays().into_iter().enumerate() {
            let (ok, fail, ms, cd) = self
                .relay_health
                .get(&(r.0.clone(), r.1))
                .copied()
                .unwrap_or((0, 0, 0, 0));
            let subnet = Self::subnet_v4(&r.0);
            out.push(json!({
                "label": format!("رله #{}", idx + 1),
                "addr": format!("{}:{}", r.0, r.1),
                "subnet": subnet,
                "ok": ok,
                "fail": fail,
                "ms": ms,
                "cooldown": cd > now,
                "has_key": r.2.as_ref().map(|k| !k.is_empty()).unwrap_or(false),
            }));
        }
        out
    }

    pub fn import_bridges(&mut self, text: &str) -> usize {
        let mut added = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(addr) = parse_addr(trimmed) {
                if let Some(key) = addr.2.clone() {
                    if key.len() == 64 && key.chars().all(|c| c.is_ascii_hexdigit()) {
                        self.bridge_pool.insert((addr.0.clone(), addr.1), (key, now_ts()));
                        added += 1;
                    }
                }
            }
        }
        if added > 0 {
            let _ = self.save();
        }
        added
    }

    fn effective_routing_mode(&self, chat_id: Option<&str>) -> String {
        if let Some(cid) = chat_id {
            if let Some(ov) = self.settings["chat_routing_modes"][cid].as_str() {
                if matches!(ov, "tracker_first" | "relays_only") {
                    return ov.to_string();
                }
            }
        }
        match self.settings["routing_mode"].as_str() {
            Some("relays_only") => "relays_only".to_string(),
            _ => "tracker_first".to_string(),
        }
    }

    async fn proxy_call(&mut self, target: &AddrTuple, req: &Value, timeout_secs: u64) -> Option<Value> {
        self.proxy_call_for(None, target, req, timeout_secs).await
    }

    /// Returns the primary TCP tracker + WireConfig for conditional Noise XX pre-warming.
    /// STRICTLY returns `None` when `routing_mode == "relays_only"` so we never leak direct contact.
    pub fn prewarm_target(&self) -> Option<(AddrTuple, wire::WireConfig)> {
        if self.effective_routing_mode(None) != "tracker_first" {
            return None;
        }
        let srv = self.trackers.iter().find(|t| !crate::core::http_tracker::is_https_tracker(&t.0))?;
        Some((srv.clone(), self.wire_cfg.clone()))
    }

    async fn proxy_call_for(&mut self, chat_id: Option<&str>, target: &AddrTuple, req: &Value, timeout_secs: u64) -> Option<Value> {
        if self.settings["send_jitter"].as_bool().unwrap_or(false) {
            let jitter_ms = (OsRng.next_u32() % 1500) as u64;
            tokio::time::sleep(std::time::Duration::from_millis(jitter_ms)).await;
        }

        let mut relays = self.select_diverse_relays(target);
        let random_order = self.settings["random_relay_order"].as_bool().unwrap_or(true);
        if random_order && relays.len() > 1 {
            // Shuffle only the top 4 lowest-RTT healthy relays so diversity is preserved
            // without promoting slow/penalized relays ahead of fast healthy ones.
            let top_k = relays.len().min(4);
            for i in (1..top_k).rev() {
                let j = (OsRng.next_u32() as usize) % (i + 1);
                relays.swap(i, j);
            }
        }
        let routing_mode = self.effective_routing_mode(chat_id);
        let relays_only = routing_mode == "relays_only";
        let hop_target = self.settings["multi_hop_target"].as_u64().unwrap_or(2).clamp(1, 3) as usize;
        let allow_single_hop = self.settings["allow_single_hop"].as_bool().unwrap_or(true);
        // Strictly override direct_tracker_fallback to false while `relays_only` is active.
        let direct_fallback = if relays_only {
            false
        } else {
            self.settings["direct_tracker_fallback"].as_bool().unwrap_or(true)
        };
        // Fast per-relay timeout so slow/dead relays never stall delivery for 15-30s.
        let relay_timeout = timeout_secs.min(2).max(1);

        if !relays_only && self.wire_cfg.proxy.is_some() {
            let r = self.try_server(target, req, timeout_secs).await;
            if r.is_some() {
                self.direct_mail_reqs += 1;
            }
            return r;
        }

        // `tracker_first` (default): try target tracker & fallback trackers directly first
        // for lowest latency on messages, images, voice notes, files, and chunks.
        // Fall through to relays only if direct tracker attempts fail.
        let lan_only = self.settings["lan_only_mode"].as_bool().unwrap_or(false);
        let is_lan_host = |h: &str| -> bool {
            h == "localhost"
                || h.starts_with("127.")
                || h.starts_with("10.")
                || h.starts_with("192.168.")
                || h.starts_with("172.16.")
                || h.starts_with("172.17.")
                || h.starts_with("172.18.")
                || h.starts_with("172.19.")
                || h.starts_with("172.2")
                || h.starts_with("172.30.")
                || h.starts_with("172.31.")
        };
        if lan_only && !is_lan_host(&target.0) {
            self.last_route_hops = vec![("You".into(), true), ("Tracker".into(), false)];
            return None;
        }
        if !relays_only {
            if let Some(r) = self.try_server(target, req, timeout_secs).await {
                self.direct_mail_reqs += 1;
                self.last_route_hops = vec![("You".into(), true), ("Tracker".into(), true)];
                return Some(r);
            }
            let alt_trackers: Vec<AddrTuple> = self
                .trackers
                .iter()
                .filter(|t| t.0 != target.0 || t.1 != target.1)
                .cloned()
                .collect();
            for tr in alt_trackers {
                if let Some(r) = self.try_server(&tr, req, timeout_secs).await {
                    self.direct_mail_reqs += 1;
                    return Some(r);
                }
            }
        }

        let keyed_relays: Vec<AddrTuple> = relays
            .iter()
            .filter(|r| r.2.as_ref().map(|k| !k.is_empty()).unwrap_or(false))
            .cloned()
            .collect();
        if hop_target >= 2 && keyed_relays.len() >= 2 {
            let hops = hop_target.min(keyed_relays.len());
            let chain: Vec<AddrTuple> = keyed_relays.iter().take(hops).cloned().collect();
            if let Some(resp) = self.sealed_chain_via(&chain, target, req, relay_timeout).await {
                self.proxied_mail_reqs += 1;
                let mut hops = vec![("You".to_string(), true)];
                for i in 0..chain.len() {
                    hops.push((format!("Relay {}", i + 1), true));
                }
                hops.push(("Tracker".to_string(), true));
                self.last_route_hops = hops;
                return Some(resp);
            }
            if hops > 2 {
                let chain2: Vec<AddrTuple> = keyed_relays.iter().take(2).cloned().collect();
                if let Some(resp) = self.sealed_chain_via(&chain2, target, req, relay_timeout).await {
                    self.proxied_mail_reqs += 1;
                    return Some(resp);
                }
            }
        }

        if relays.len() == 1 && !allow_single_hop {
            self.diag_warnings.push("مسیر تک‌پله‌ای مسدود شد: کمتر از ۲ رله در دسترس است".to_string());
            if self.diag_warnings.len() > 20 {
                self.diag_warnings.remove(0);
            }
            if !direct_fallback {
                return None;
            }
        } else {
            for relay in relays.iter().take(3) {
                if let Some(resp) = self.sealed_via(relay, target, req, relay_timeout).await {
                    self.proxied_mail_reqs += 1;
                    self.last_route_hops = vec![
                        ("You".into(), true),
                        ("Relay 1".into(), true),
                        ("Tracker".into(), true),
                    ];
                    return Some(resp);
                }
            }
        }

        // If onion sealing failed and ghost mode is disabled, try plain proxy (matching shade/node.py)
        let ghost = self.settings["ghost"].as_bool().unwrap_or(true);
        if !ghost {
            let tgt_arr = match target.2.as_deref() {
                Some(k) if !k.is_empty() => json!([target.0, target.1, k]),
                _ => json!([target.0, target.1]),
            };
            let proxy_req = json!({
                "op": "proxy",
                "target": tgt_arr,
                "req": req,
            });
            for relay in relays.iter().take(2) {
                if let Some(r) = self.try_server(relay, &proxy_req, relay_timeout).await {
                    if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                        if let Some(rr) = r.get("resp").cloned() {
                            if rr.is_object() {
                                self.proxied_mail_reqs += 1;
                                return Some(rr);
                            }
                        }
                    }
                }
            }
        }

        if !direct_fallback {
            self.diag_warnings.push("رله پاسخ نداد؛ ارسال مستقیم از طریق ترکر غیرفعال است".to_string());
            if self.diag_warnings.len() > 20 {
                self.diag_warnings.remove(0);
            }
            return None;
        }

        if !relays.is_empty() {
            self.diag_warnings.push("رله پاسخ نداد؛ ارسال مستقیم از طریق ترکر".to_string());
            if self.diag_warnings.len() > 20 {
                self.diag_warnings.remove(0);
            }
        }

        // Fast direct fallback to target tracker first, then any remaining configured trackers.
        if let Some(r) = self.try_server(target, req, timeout_secs).await {
            self.direct_mail_reqs += 1;
            return Some(r);
        }
        let fallback_trackers: Vec<AddrTuple> = self
            .trackers
            .iter()
            .filter(|t| t.0 != target.0 || t.1 != target.1)
            .cloned()
            .collect();
        for tr in fallback_trackers {
            if let Some(r) = self.try_server(&tr, req, timeout_secs).await {
                self.direct_mail_reqs += 1;
                return Some(r);
            }
        }
        None
    }

    pub async fn refresh_peers(&mut self) {
        let mut sources = self.trackers.clone();
        for ((h, p), s) in &self.seeds {
            sources.push((h.clone(), *p, Some(s.clone())));
        }
        let req = json!({ "op": "peers" });
        let mut any_ok = false;
        let now = now_ts();

        for srv in sources {
            match self.try_server(&srv, &req, 5).await {
                Some(resp) if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) => {
                    any_ok = true;
                    let storing = resp.get("store").and_then(|v| v.as_bool()).unwrap_or(true);
                    self.tracker_status
                        .insert((srv.0.clone(), srv.1), (true, String::new(), now, storing));
                    if let Some(peers) = resp.get("peers").and_then(|v| v.as_array()) {
                        for p in peers {
                            if let Some(arr) = p.as_array() {
                                if arr.len() >= 3 {
                                    if let (Some(h), Some(port), Some(spub)) =
                                        (arr[0].as_str(), arr[1].as_u64(), arr[2].as_str())
                                    {
                                        if port > 0 && spub.len() == 64 {
                                            self.known.insert(
                                                (h.to_string(), port as u16),
                                                (spub.to_lowercase(), now),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {
                    self.tracker_status.insert(
                        (srv.0.clone(), srv.1),
                        (false, "unreachable".into(), now, false),
                    );
                }
            }
        }
        self.tracker_ok = any_ok;
    }

    pub async fn start(&mut self) {
        if self.settings["lsd"].as_bool().unwrap_or(true) {
            let spub = hex::encode(self.ident.ed_pub());
            self.lsd_handle = start_lsd(spub, 0, self.lsd_peers.clone()).await;
        }
        self.refresh_peers().await;
    }

    pub fn trackers_up(&self) -> (usize, usize) {
        let mut up = 0;
        let mut storing = 0;
        for t in &self.trackers {
            if let Some((ok, _, _, st)) = self.tracker_status.get(&(t.0.clone(), t.1)) {
                if *ok {
                    up += 1;
                    if *st {
                        storing += 1;
                    }
                }
            }
        }
        (up, storing)
    }

    pub fn tracker_info(&self) -> Vec<Value> {
        self.trackers
            .iter()
            .map(|t| {
                let st = self.tracker_status.get(&(t.0.clone(), t.1));
                json!({
                    "code": tracker_code(t),
                    "host": t.0,
                    "port": t.1,
                    "ok": st.map(|s| s.0).unwrap_or(false),
                    "err": st.map(|s| s.1.as_str()).unwrap_or(""),
                    "storing": st.map(|s| s.3).unwrap_or(false),
                })
            })
            .collect()
    }

    pub fn add_tracker(&mut self, t: AddrTuple) -> Result<&'static str, String> {
        let k = (t.0.clone(), t.1);
        if self.trackers.iter().any(|x| x.0 == k.0 && x.1 == k.1) {
            return Ok("duplicate");
        }
        if self.trackers.len() >= MAX_TRACKERS {
            return Err("tracker limit reached".into());
        }
        self.removed_trackers.remove(&k);
        if !self.base_trackers.iter().any(|x| x.0 == k.0 && x.1 == k.1) {
            self.added_trackers.push(t);
        }
        self.rebuild_trackers();
        self.save()?;
        Ok("added")
    }

    pub fn remove_tracker(&mut self, t: &AddrTuple) -> bool {
        let k = (t.0.clone(), t.1);
        let before = self.trackers.len();
        self.added_trackers.retain(|x| !(x.0 == k.0 && x.1 == k.1));
        if self.base_trackers.iter().any(|x| x.0 == k.0 && x.1 == k.1) {
            self.removed_trackers.insert(k);
        }
        self.rebuild_trackers();
        let _ = self.save();
        self.trackers.len() < before
    }

    pub fn add_seed(&mut self, line: &str) -> Result<(), String> {
        let (parsed, _) = parse_trackers(line.trim());
        let (h, p, sp_opt) = parsed
            .into_iter()
            .next()
            .ok_or_else(|| "Invalid bridge line (expected host:port#64hexkey).".to_string())?;
        let sp = sp_opt.ok_or_else(|| "Bridge line must include #serverkey.".to_string())?;
        let key = (h.clone(), p);
        if self.seeds.len() >= 50 && !self.seeds.contains_key(&key) {
            return Err("Too many bridges (max 50).".into());
        }
        let now = now_ts();
        self.seeds.insert(key.clone(), sp.clone());
        self.seed_default.remove(&key);
        self.known.insert(key, (sp, now));
        self.save()?;
        Ok(())
    }

    pub fn remove_seed(&mut self, line: &str) -> bool {
        let Some((h, p, _)) = crate::core::http_tracker::parse_tracker_addr(line.trim()) else {
            return false;
        };
        let key = (h.to_lowercase(), p);
        if self.seeds.remove(&key).is_none() {
            return false;
        }
        self.seed_default.remove(&key);
        self.known.remove(&key);
        let _ = self.save();
        true
    }

    // ---------------------------------------------------------- Contacts & Cards

    pub fn card(&self) -> String {
        let bx = self
            .intro
            .first()
            .and_then(|k| box_pub(k).ok())
            .unwrap_or_default();
        make_card(&self.ident, &bx, &[])
    }

    pub fn rotate_intro(&mut self) -> String {
        self.intro.insert(0, new_box_key());
        if self.intro.len() > 5 {
            self.intro.truncate(5);
        }
        let _ = self.save();
        self.card()
    }

    pub fn display_name(&self, id: &str) -> String {
        if id == self.id() {
            return self
                .profile
                .as_ref()
                .and_then(|p| p["n"].as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("me")
                .to_string();
        }
        if let Some(c) = self.contacts.get(id) {
            if let Some(n) = c.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                return n.to_string();
            }
            if let Some(n) = c
                .get("pfp")
                .and_then(|p| p.get("n"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                return n.to_string();
            }
        }
        id.chars().take(10).collect()
    }

    pub fn add_contact(&mut self, card_str: &str, name: Option<&str>) -> Result<String, String> {
        let info = parse_card(card_str.trim())?;
        let pid = info["id"].as_str().ok_or("bad card")?.to_string();
        if pid == self.id() {
            return Err("cannot add yourself".into());
        }
        let existing = self.contacts.get(&pid).cloned().unwrap_or(json!({}));
        let my_box = existing
            .get("my_box")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(new_box_key);
        let chosen_name = name
            .map(|s| s.trim().chars().take(40).collect::<String>())
            .filter(|s| !s.is_empty())
            .or_else(|| existing.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()));

        self.contacts.insert(
            pid.clone(),
            json!({
                "id": pid,
                "name": chosen_name,
                "bundle": info["bundle"],
                "box": info["box"],
                "my_box": my_box,
                "ads": info["ads"],
                "card": card_str.trim(),
                "verified": existing.get("verified").and_then(|v| v.as_bool()).unwrap_or(false),
                "blocked": existing.get("blocked").and_then(|v| v.as_bool()).unwrap_or(false),
                "pfp": existing.get("pfp").cloned().unwrap_or(Value::Null),
            }),
        );
        self.save()?;
        Ok(pid)
    }

    pub fn safety_number(&self, pid: &str) -> Result<String, String> {
        let c = self.contacts.get(pid).ok_or("unknown contact")?;
        let ed_b64 = c
            .get("bundle")
            .and_then(|b| b.get("ik_ed"))
            .and_then(|v| v.as_str())
            .ok_or("no key for contact")?;
        let ed = b64d32(ed_b64)?;
        let mine = self.ident.ed_pub();
        let mut both = [mine, ed];
        both.sort();
        let mut h = Sha256::new();
        h.update(b"nexus-safety");
        h.update(&both[0]);
        h.update(&both[1]);
        let hex_s = hex::encode_upper(h.finalize());
        Ok(hex_s[..40]
            .as_bytes()
            .chunks(5)
            .map(|ch| std::str::from_utf8(ch).unwrap())
            .collect::<Vec<_>>()
            .join(" "))
    }

    // ---------------------------------------------------------- Messaging

    fn log_msg(&mut self, conv: &str, from: &str, kind: &str, text: &str, dir: &str, extra: Value) -> Value {
        let mut e = json!({
            "conv": conv,
            "from": from,
            "kind": kind,
            "text": text,
            "dir": dir,
            "ts": extra.get("ts").and_then(|v| v.as_i64()).unwrap_or_else(now_ts),
        });
        if let Some(obj) = extra.as_object() {
            if let Some(dst) = e.as_object_mut() {
                for (k, v) in obj {
                    if !v.is_null() {
                        dst.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        self.history.push(e.clone());
        if self.history.len() > 6000 {
            let drop_n = self.history.len() - 5000;
            self.history.drain(0..drop_n);
        }
        let _ = self.save();
        e
    }

    pub fn purge_ttl(&mut self) {
        let now = now_ts();
        let before = self.history.len();
        self.history.retain(|e| {
            let ttl = e.get("ttl").and_then(|v| v.as_i64()).unwrap_or(0);
            let ts = e.get("ts").and_then(|v| v.as_i64()).unwrap_or(0);
            ttl <= 0 || ts + ttl > now
        });
        if self.history.len() != before {
            let active_shas: HashSet<String> = self
                .history
                .iter()
                .filter_map(|e| {
                    e.get("manifest")
                        .and_then(|m| m.get("sha256"))
                        .and_then(|s| s.as_str())
                        .map(|s| s.to_ascii_lowercase())
                })
                .collect();
            let _ = crate::core::media_vault::shred_unused_shdm(&self.downloads_dir, &active_shas);
            let _ = self.save();
        }
    }

    async fn deliver_blob(&mut self, box_b64: &str, wire_blob: &[u8]) -> Result<String, String> {
        self.deliver_blob_for(None, box_b64, wire_blob).await
    }

    async fn deliver_blob_for(&mut self, chat_id: Option<&str>, box_b64: &str, wire_blob: &[u8]) -> Result<String, String> {
        let req = json!({
            "op": "put",
            "box": box_b64,
            "blob": b64e(wire_blob),
        });
        let box_bytes = b64d(box_b64)?;
        let tgt = Sha256::digest(&box_bytes);
        let relays = closest_relays(&tgt, &self.live_relays(), K);
        let mut targets: Vec<AddrTuple> = self.trackers.clone();
        targets.extend(relays);

        let mut oks = 0usize;
        for srv in targets.iter().take(10) {
            if let Some(r) = self.proxy_call_for(chat_id, srv, &req, 6).await {
                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    oks += 1;
                    if oks >= 2 {
                        break;
                    }
                }
            }
        }
        if oks == 0 {
            return Err("no server accepted message".into());
        }
        Ok("relayed".into())
    }

    async fn send_env(&mut self, to_id: &str, mut env: Value) -> Result<String, String> {
        let c = self
            .contacts
            .get(to_id)
            .cloned()
            .ok_or_else(|| "unknown contact".to_string())?;
        if c.get("blocked").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err("contact is blocked".into());
        }
        let my_box = c
            .get("my_box")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(new_box_key);
        if let Some(cm) = self.contacts.get_mut(to_id) {
            cm["my_box"] = json!(my_box);
        }

        let rb = box_pub(&my_box)?;
        env["card"] = json!(self.card());
        if env.get("ts").is_none() {
            env["ts"] = json!(now_ts());
        }
        env["rb"] = json!(rb);
        env["ad"] = json!([]);
        if let Some(pf) = &self.profile {
            env["pf"] = pf.clone();
        }

        let bundle = c.get("bundle").filter(|v| !v.is_null());
        let raw = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
        let wire_blob = self.chan.encrypt(to_id, &raw, bundle)?;
        self.save()?;

        let dest_box = c
            .get("box")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "no mailbox known for this contact".to_string())?;

        match self.deliver_blob_for(Some(to_id), dest_box, &wire_blob).await {
            Ok(how) => Ok(how),
            Err(_) => {
                self.outbox.push(json!({
                    "to": to_id,
                    "box": dest_box,
                    "blob": b64e(&wire_blob),
                    "ts": now_ts(),
                    "tries": 0,
                    "conv": env.get("g").and_then(|v| v.as_str()).unwrap_or(to_id),
                    "mid": env.get("i"),
                    "next": 0,
                }));
                if self.outbox.len() > OUTBOX_MAX {
                    let drop_n = self.outbox.len() - OUTBOX_MAX;
                    self.outbox.drain(0..drop_n);
                }
                let _ = self.save();
                Ok("queued".into())
            }
        }
    }

    pub async fn send_msg(
        &mut self,
        to_id: &str,
        text: &str,
        ttl: i64,
        reply: Option<Value>,
    ) -> Result<String, String> {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let mid = hex::encode(rnd);
        let ts = now_ts();
        let mut env = json!({ "t": "m", "x": text, "i": mid, "ts": ts });
        if ttl > 0 {
            env["ttl"] = json!(ttl);
        }
        if let Some(q) = &reply {
            env["q"] = q.clone();
        }
        let how = self.send_env(to_id, env).await?;
        let mut extra = json!({ "id": mid, "ts": ts });
        if ttl > 0 {
            extra["ttl"] = json!(ttl);
        }
        if let Some(q) = reply {
            extra["q"] = q;
        }
        if how == "queued" {
            extra["pend"] = json!(1);
        }
        self.log_msg(to_id, &self.id(), "msg", text, "out", extra);
        Ok(how)
    }

    pub async fn edit_msg(&mut self, cid: &str, mid: &str, text: &str) -> Result<(), String> {
        if self.contacts.contains_key(cid) {
            let env = json!({ "t": "m", "i": mid, "x": text, "ed": 1 });
            let _ = self.send_env(cid, env).await;
            for e in &mut self.history {
                if e["conv"].as_str() == Some(cid)
                    && e["id"].as_str() == Some(mid)
                    && e["dir"].as_str() == Some("out")
                {
                    e["text"] = json!(text);
                    e["ed"] = json!(1);
                }
            }
            self.save()?;
        } else if let Some(g) = self.groups.get(cid).cloned() {
            if let Some(members) = g["members"].as_array() {
                let me = self.id();
                for m in members {
                    if let Some(pid) = m.as_str() {
                        if pid != me {
                            let env = json!({ "t": "gm", "g": cid, "i": mid, "x": text, "ed": 1 });
                            let _ = self.send_env(pid, env).await;
                        }
                    }
                }
            }
            for e in &mut self.history {
                if e["conv"].as_str() == Some(cid)
                    && e["id"].as_str() == Some(mid)
                    && e["dir"].as_str() == Some("out")
                {
                    e["text"] = json!(text);
                    e["ed"] = json!(1);
                }
            }
            self.save()?;
        }
        Ok(())
    }

    pub async fn delete_msg(&mut self, cid: &str, mid: &str) -> Result<(), String> {
        if self.contacts.contains_key(cid) {
            let _ = self.send_env(cid, json!({ "t": "del", "i": mid })).await;
        } else if let Some(g) = self.groups.get(cid).cloned() {
            if let Some(members) = g["members"].as_array() {
                let me = self.id();
                for m in members {
                    if let Some(pid) = m.as_str() {
                        if pid != me {
                            let _ = self
                                .send_env(pid, json!({ "t": "del", "g": cid, "i": mid }))
                                .await;
                        }
                    }
                }
            }
        }
        for e in &mut self.history {
            if e["conv"].as_str() == Some(cid) && e["id"].as_str() == Some(mid) {
                e["kind"] = json!("deleted");
                e["text"] = json!("");
            }
        }
        self.save()?;
        Ok(())
    }

    pub async fn react(&mut self, cid: &str, mid: &str, emoji: &str, on: bool) -> Result<(), String> {
        let me = self.id();
        if self.contacts.contains_key(cid) {
            let _ = self
                .send_env(cid, json!({ "t": "rm", "i": mid, "em": emoji, "on": on }))
                .await;
        } else if let Some(g) = self.groups.get(cid).cloned() {
            if let Some(members) = g["members"].as_array() {
                for m in members {
                    if let Some(pid) = m.as_str() {
                        if pid != me {
                            let _ = self
                                .send_env(pid, json!({ "t": "rm", "g": cid, "i": mid, "em": emoji, "on": on }))
                                .await;
                        }
                    }
                }
            }
        }
        for e in &mut self.history {
            if e["conv"].as_str() == Some(cid) && e["id"].as_str() == Some(mid) {
                if e.get("rx").and_then(|v| v.as_object()).is_none() {
                    e["rx"] = json!({});
                }
                if let Some(rx) = e["rx"].as_object_mut() {
                    let entry = rx.entry(emoji.to_string()).or_insert_with(|| json!([]));
                    if let Some(arr) = entry.as_array_mut() {
                        if on {
                            if !arr.iter().any(|x| x.as_str() == Some(&me)) {
                                arr.push(json!(me));
                            }
                        } else {
                            arr.retain(|x| x.as_str() != Some(&me));
                        }
                    }
                }
            }
        }
        self.save()?;
        Ok(())
    }

    pub async fn send_typing(&mut self, cid: &str) {
        if self.contacts.contains_key(cid) {
            let _ = self.send_env(cid, json!({ "t": "ty" })).await;
        } else if let Some(g) = self.groups.get(cid).cloned() {
            let me = self.id();
            if let Some(members) = g["members"].as_array() {
                for m in members {
                    if let Some(pid) = m.as_str() {
                        if pid != me {
                            let _ = self.send_env(pid, json!({ "t": "ty", "g": cid })).await;
                        }
                    }
                }
            }
        }
    }

    pub async fn send_read(&mut self, cid: &str, upto: i64) {
        let ts = if upto > 0 { upto } else { now_ts() };
        if self.contacts.contains_key(cid) {
            let _ = self.send_env(cid, json!({ "t": "rd", "ts": ts })).await;
        } else if let Some(g) = self.groups.get(cid).cloned() {
            let me = self.id();
            if let Some(members) = g["members"].as_array() {
                for m in members {
                    if let Some(pid) = m.as_str() {
                        if pid != me {
                            let _ = self
                                .send_env(pid, json!({ "t": "rd", "g": cid, "ts": ts }))
                                .await;
                        }
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------- Groups

    pub async fn create_group(
        &mut self,
        name: &str,
        members: Vec<String>,
        desc: &str,
        avatar: &str,
    ) -> Result<String, String> {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let gid = hex::encode(rnd);
        let me = self.id();
        let all_members = vec![me.clone()];
        let mut pending = Map::new();
        for m in &members {
            if m != &me && !all_members.contains(m) {
                pending.insert(m.clone(), json!(now_ts()));
            }
        }
        let g = json!({
            "id": gid,
            "name": name.trim().chars().take(40).collect::<String>(),
            "d": desc.trim().chars().take(200).collect::<String>(),
            "a": avatar,
            "admin": me,
            "members": all_members,
            "pending": pending,
            "state": "active",
        });
        self.groups.insert(gid.clone(), g.clone());
        self.save()?;

        let cards: Vec<Value> = self
            .contacts
            .values()
            .filter_map(|c| c.get("card").cloned())
            .collect();
        for pid in members {
            let env = json!({
                "t": "gq",
                "g": gid,
                "n": g["name"],
                "d": g["d"],
                "a": g["a"],
                "admin": me,
                "m": g["members"],
                "cards": cards,
            });
            let _ = self.send_env(&pid, env).await;
        }
        Ok(gid)
    }

    pub async fn accept_invite(&mut self, gid: &str) -> Result<(), String> {
        let inv = self
            .group_invites
            .remove(gid)
            .ok_or_else(|| "invite not found".to_string())?;
        let admin = inv["admin"].as_str().unwrap_or("").to_string();
        self.groups.insert(
            gid.to_string(),
            json!({
                "id": gid,
                "name": inv["name"],
                "d": inv.get("d").cloned().unwrap_or(json!("")),
                "a": inv.get("a").cloned().unwrap_or(json!("")),
                "admin": admin,
                "members": inv.get("members").cloned().unwrap_or(json!([admin, self.id()])),
                "pending": {},
                "state": "active",
            }),
        );
        self.save()?;
        if !admin.is_empty() {
            let _ = self.send_env(&admin, json!({ "t": "gok", "g": gid })).await;
        }
        Ok(())
    }

    pub async fn decline_invite(&mut self, gid: &str) -> Result<(), String> {
        let inv = self
            .group_invites
            .remove(gid)
            .ok_or_else(|| "invite not found".to_string())?;
        self.save()?;
        if let Some(admin) = inv["admin"].as_str() {
            let _ = self.send_env(admin, json!({ "t": "gno", "g": gid })).await;
        }
        Ok(())
    }

    pub async fn add_member(&mut self, gid: &str, pid: &str) -> Result<(), String> {
        let g = self
            .groups
            .get(gid)
            .cloned()
            .ok_or_else(|| "unknown group".to_string())?;
        let me = self.id();
        if g["admin"].as_str() != Some(me.as_str()) {
            return Err("only the admin can change members".into());
        }
        let target = pid.trim();
        if target.is_empty() {
            return Err("missing member id".into());
        }
        if !self
            .contacts
            .get(target)
            .and_then(|c| c.get("card"))
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
        {
            return Err("member must be a contact added from a card".into());
        }
        if target == me {
            return Ok(());
        }
        if g["members"]
            .as_array()
            .map(|a| a.iter().any(|x| x.as_str() == Some(target)))
            .unwrap_or(false)
        {
            return Ok(());
        }
        if let Some(grp) = self.groups.get_mut(gid) {
            if grp.get("pending").and_then(|v| v.as_object()).is_none() {
                grp["pending"] = json!({});
            }
            if let Some(pend) = grp["pending"].as_object_mut() {
                pend.insert(target.to_string(), json!(now_ts()));
            }
        }
        let cards: Vec<Value> = self
            .contacts
            .values()
            .filter_map(|c| c.get("card").cloned())
            .collect();
        let env = json!({
            "t": "gq",
            "g": gid,
            "n": g["name"],
            "d": g.get("d").cloned().unwrap_or(json!("")),
            "a": g.get("a").cloned().unwrap_or(json!("")),
            "admin": me,
            "m": g["members"],
            "cards": cards,
        });
        let _ = self.send_env(target, env).await;
        self.save()?;
        Ok(())
    }

    pub async fn remove_member(&mut self, gid: &str, pid: &str) -> Result<(), String> {
        let g = self
            .groups
            .get(gid)
            .cloned()
            .ok_or_else(|| "unknown group".to_string())?;
        let me = self.id();
        if g["admin"].as_str() != Some(me.as_str()) {
            return Err("only the admin can change members".into());
        }
        let target = pid.trim();
        if target == me {
            return Err("use leave group instead".into());
        }
        if let Some(grp) = self.groups.get_mut(gid) {
            if let Some(pend) = grp.get_mut("pending").and_then(|v| v.as_object_mut()) {
                if pend.remove(target).is_some() {
                    self.save()?;
                    return Ok(());
                }
            }
            if let Some(mems) = grp.get_mut("members").and_then(|v| v.as_array_mut()) {
                let before = mems.len();
                mems.retain(|x| x.as_str() != Some(target));
                if mems.len() != before {
                    let _ = self.save();
                }
            }
        }
        let _ = self
            .send_env(target, json!({ "t": "gl", "g": gid }))
            .await;
        self.save()?;
        Ok(())
    }

    pub async fn group_send(
        &mut self,
        gid: &str,
        text: &str,
        ttl: i64,
        reply: Option<Value>,
    ) -> Result<String, String> {
        let g = self
            .groups
            .get(gid)
            .cloned()
            .ok_or_else(|| "unknown group".to_string())?;
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let mid = hex::encode(rnd);
        let ts = now_ts();
        let me = self.id();
        let mut sent = 0usize;
        if let Some(members) = g["members"].as_array() {
            for m in members {
                if let Some(pid) = m.as_str() {
                    if pid != me {
                        let mut env = json!({ "t": "gm", "g": gid, "x": text, "i": mid, "ts": ts });
                        if ttl > 0 {
                            env["ttl"] = json!(ttl);
                        }
                        if let Some(q) = &reply {
                            env["q"] = q.clone();
                        }
                        if self.send_env(pid, env).await.is_ok() {
                            sent += 1;
                        }
                    }
                }
            }
        }
        let mut extra = json!({ "id": mid, "ts": ts });
        if ttl > 0 {
            extra["ttl"] = json!(ttl);
        }
        if let Some(q) = reply {
            extra["q"] = q;
        }
        self.log_msg(gid, &me, "group_msg", text, "out", extra);
        Ok(if sent > 0 { "sent" } else { "queued" }.into())
    }

    // ---------------------------------------------------------- Channels

    pub async fn create_channel(
        &mut self,
        handle_in: &str,
        name: &str,
        desc: &str,
        public: bool,
        avatar: &str,
    ) -> Result<String, String> {
        let mut handle = handle_in.trim().to_lowercase();
        if handle.is_empty() && public {
            return Err("a public channel needs an id".into());
        }
        if handle.is_empty() {
            let mut r = [0u8; 6];
            OsRng.fill_bytes(&mut r);
            handle = format!("c{}", hex::encode(r));
        }
        if !valid_handle(&handle) {
            return Err("channel id must be 3-32 chars: a-z, 0-9, _".into());
        }
        if self.channels.contains_key(&handle) {
            return Err("you already have this channel".into());
        }
        if !avatar.is_empty() && (avatar.len() > MAX_CHAN_AVATAR_B64 || !avatar.starts_with("data:image/")) {
            return Err("bad channel photo".into());
        }
        let key = SigningKey::generate(&mut OsRng);
        let mut enc = [0u8; 32];
        OsRng.fill_bytes(&mut enc);
        let hsh = chan_hash(&handle);
        let meta = make_channel_meta(
            &handle,
            name,
            desc,
            &key,
            if public { Some(&enc) } else { None },
            avatar,
        );
        let blob = b64e(&serde_json::to_vec(&meta).unwrap());
        let req = json!({ "op": "chan_put", "id": hsh, "kind": "meta", "blob": blob });
        let mut oks = 0;
        for t in self.trackers.clone().iter().take(6) {
            if let Some(r) = self.proxy_call(t, &req, 10).await {
                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    oks += 1;
                }
            }
        }
        if oks == 0 {
            return Err("no tracker accepted the channel".into());
        }
        let code = make_channel_code(&handle, name, desc, &key, &enc);
        self.channels.insert(
            handle.clone(),
            json!({
                "h": handle,
                "n": name.trim().chars().take(60).collect::<String>(),
                "d": desc.trim().chars().take(280).collect::<String>(),
                "a": avatar,
                "p": b64e(&key.verifying_key().to_bytes()),
                "k": b64e(&enc),
                "secret": b64e(&key.to_bytes()),
                "mine": true,
                "pub": public,
                "code": code,
                "last_seq": 0,
                "pend_seq": 0,
                "chain": "",
                "seen": [],
                "rot": 0,
                "pchain": [b64e(&key.verifying_key().to_bytes())],
            }),
        );
        self.save()?;
        Ok(code)
    }

    pub async fn update_channel(
        &mut self,
        handle: &str,
        name: Option<&str>,
        desc: Option<&str>,
        public: Option<bool>,
        avatar: Option<&str>,
    ) -> Result<(), String> {
        let ch = self
            .channels
            .get(handle)
            .cloned()
            .ok_or_else(|| "not subscribed to this channel".to_string())?;
        if !ch["mine"].as_bool().unwrap_or(false) {
            return Err("only the channel owner can edit".into());
        }
        let sec_b = b64d32(ch["secret"].as_str().ok_or("missing channel secret")?)?;
        let key = SigningKey::from_bytes(&sec_b);
        let enc = b64d32(ch["k"].as_str().ok_or("missing channel key")?)?;
        let nm: String = name
            .unwrap_or_else(|| ch["n"].as_str().unwrap_or(""))
            .trim()
            .chars()
            .take(60)
            .collect();
        let dd: String = desc
            .unwrap_or_else(|| ch["d"].as_str().unwrap_or(""))
            .trim()
            .chars()
            .take(280)
            .collect();
        let pb = public.unwrap_or_else(|| ch["pub"].as_bool().unwrap_or(false));
        let av = avatar.unwrap_or_else(|| ch["a"].as_str().unwrap_or(""));
        if nm.is_empty() {
            return Err("the channel needs a name".into());
        }
        if !av.is_empty() && (av.len() > MAX_CHAN_AVATAR_B64 || !av.starts_with("data:image/")) {
            return Err("bad channel photo".into());
        }
        let hsh = chan_hash(handle);
        let meta = make_channel_meta(
            handle,
            &nm,
            &dd,
            &key,
            if pb { Some(&enc) } else { None },
            av,
        );
        let blob = b64e(&serde_json::to_vec(&meta).unwrap());
        let req = json!({ "op": "chan_put", "id": hsh, "kind": "meta", "blob": blob });
        let mut oks = 0;
        for t in self.trackers.clone().iter().take(6) {
            if let Some(r) = self.proxy_call(t, &req, 10).await {
                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    oks += 1;
                }
            }
        }
        if oks == 0 {
            return Err("no tracker accepted the channel update".into());
        }
        let code = make_channel_code(handle, &nm, &dd, &key, &enc);
        if let Some(ch_m) = self.channels.get_mut(handle) {
            ch_m["n"] = json!(nm);
            ch_m["d"] = json!(dd);
            ch_m["a"] = json!(av);
            ch_m["pub"] = json!(pb);
            ch_m["code"] = json!(code);
        }
        self.save()?;
        Ok(())
    }

    pub async fn rotate_channel_key(&mut self, handle: &str) -> Result<Value, String> {
        let ch = self
            .channels
            .get(handle)
            .cloned()
            .ok_or_else(|| "not subscribed to this channel".to_string())?;
        if !ch["mine"].as_bool().unwrap_or(false) {
            return Err("only the channel owner can rotate".into());
        }
        let old_b = b64d32(ch["secret"].as_str().ok_or("missing channel secret")?)?;
        let old_key = SigningKey::from_bytes(&old_b);
        let new_key = SigningKey::generate(&mut OsRng);
        let enc = b64d32(ch["k"].as_str().ok_or("missing channel key")?)?;
        let hsh = chan_hash(handle);
        let rec = make_channel_rotation(&hsh, &old_key, &new_key)?;
        let rot_blob = b64e(&serde_json::to_vec(&rec).unwrap());
        let rot_req = json!({ "op": "chan_put", "id": hsh, "kind": "rotate", "blob": rot_blob });
        let mut oks = 0;
        for t in self.trackers.clone().iter().take(6) {
            if let Some(r) = self.proxy_call(t, &rot_req, 10).await {
                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    oks += 1;
                }
            }
        }
        if oks == 0 {
            return Err("no tracker accepted the key rotation".into());
        }
        let nm = ch["n"].as_str().unwrap_or("");
        let dd = ch["d"].as_str().unwrap_or("");
        let av = ch["a"].as_str().unwrap_or("");
        let pb = ch["pub"].as_bool().unwrap_or(false);
        let meta = make_channel_meta(
            handle,
            nm,
            dd,
            &new_key,
            if pb { Some(&enc) } else { None },
            av,
        );
        let meta_blob = b64e(&serde_json::to_vec(&meta).unwrap());
        let meta_req = json!({ "op": "chan_put", "id": hsh, "kind": "meta", "blob": meta_blob });
        for t in self.trackers.clone().iter().take(6) {
            let _ = self.proxy_call(t, &meta_req, 10).await;
        }
        let new_pub = b64e(&new_key.verifying_key().to_bytes());
        let code = make_channel_code(handle, nm, dd, &new_key, &enc);
        if let Some(ch_m) = self.channels.get_mut(handle) {
            ch_m["p"] = json!(new_pub);
            ch_m["secret"] = json!(b64e(&new_key.to_bytes()));
            ch_m["code"] = json!(code);
            let rot = ch_m["rot"].as_i64().unwrap_or(0) + 1;
            ch_m["rot"] = json!(rot);
            if ch_m.get("pchain").and_then(|v| v.as_array()).is_none() {
                ch_m["pchain"] = json!([]);
            }
            if let Some(pc) = ch_m["pchain"].as_array_mut() {
                pc.push(json!(new_pub));
            }
        }
        self.save()?;
        Ok(json!({ "ok": true, "code": code }))
    }

    pub async fn find_channel(&mut self, handle: &str) -> Option<Value> {
        let h = handle.trim().to_lowercase();
        if !valid_handle(&h) {
            return None;
        }
        let hsh = chan_hash(&h);
        let req = json!({ "op": "chan_meta", "id": hsh });
        for t in self.trackers.clone().iter().take(6) {
            if let Some(r) = self.proxy_call(t, &req, 8).await {
                if let Some(meta_b64) = r.get("meta").and_then(|v| v.as_str()) {
                    if let Ok(raw) = b64d(meta_b64) {
                        if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                            if let Some(m) = verify_channel_meta(&v) {
                                return Some(m);
                            }
                        }
                    }
                }
            }
        }
        None
    }

    pub async fn join_channel(&mut self, input: &str) -> Result<Value, String> {
        let s = input.trim();
        let meta = if s.starts_with("shade1c:") || s.starts_with("nexus1c:") {
            parse_channel_code(s)?
        } else {
            let m = self
                .find_channel(s)
                .await
                .ok_or_else(|| "channel not found".to_string())?;
            if m.get("k").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                return Err("private channel: paste its shade1c: code".into());
            }
            m
        };
        let h = meta["h"].as_str().unwrap().to_string();
        if !self.channels.contains_key(&h) {
            self.channels.insert(
                h.clone(),
                json!({
                    "h": h,
                    "n": meta["n"],
                    "d": meta["d"],
                    "a": meta.get("a").cloned().unwrap_or(json!("")),
                    "p": meta["p"],
                    "k": meta["k"],
                    "mine": false,
                    "pub": meta.get("k").is_some(),
                    "last_seq": 0,
                    "pend_seq": 0,
                    "chain": "",
                    "seen": [],
                    "rot": 0,
                    "pchain": [meta["p"]],
                }),
            );
            self.save()?;
        }
        let _ = self.sync_channels(true).await;
        Ok(json!({ "ok": true, "id": h }))
    }

    pub async fn post_channel(
        &mut self,
        handle: &str,
        text: &str,
        reply: Option<Value>,
        manifest: Option<Value>,
    ) -> Result<Value, String> {
        let ch = self
            .channels
            .get(handle)
            .cloned()
            .ok_or_else(|| "not subscribed to this channel".to_string())?;
        if !ch["mine"].as_bool().unwrap_or(false) {
            return Err("only the channel owner can post".into());
        }
        let sec_b = b64d32(ch["secret"].as_str().ok_or("missing channel secret")?)?;
        let key = SigningKey::from_bytes(&sec_b);
        let enc_k = b64d32(ch["k"].as_str().ok_or("missing channel key")?)?;
        let hsh = chan_hash(handle);
        let seq = ch["last_seq"]
            .as_i64()
            .unwrap_or(0)
            .max(ch["pend_seq"].as_i64().unwrap_or(0))
            + 1;
        let ts = now_ts();
        let prev = ch.get("chain").and_then(|v| v.as_str()).unwrap_or("");
        let fh = manifest.as_ref().map(mf_hash).unwrap_or_default();
        let qj = reply
            .as_ref()
            .map(canonical_json_str)
            .unwrap_or_default();
        let sig = channel_post_sig(&key, &hsh, seq, ts, text, &fh, &qj, prev);
        let mut post = json!({ "seq": seq, "ts": ts, "x": text, "sig": sig });
        if !prev.is_empty() {
            post["p"] = json!(prev);
        }
        if let Some(m) = &manifest {
            post["m"] = m.clone();
        }
        if let Some(q) = &reply {
            post["q"] = q.clone();
        }
        let pt = serde_json::to_vec(&post).map_err(|e| e.to_string())?;
        let ct = ChaCha20Poly1305::new(Key::from_slice(&enc_k))
            .encrypt(
                Nonce::from_slice(&make_nonce(seq)),
                Payload {
                    msg: &pt,
                    aad: b"nexus-chan",
                },
            )
            .map_err(|_| "channel encrypt failed".to_string())?;

        let req = json!({
            "op": "chan_put",
            "id": hsh,
            "kind": "post",
            "seq": seq,
            "blob": b64e(&ct),
        });
        let mut oks = 0;
        for t in self.trackers.clone().iter().take(6) {
            if let Some(r) = self.proxy_call(t, &req, 10).await {
                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    oks += 1;
                }
            }
        }
        let chain_hash = chan_post_chain_hash(seq, ts, text, &fh, &qj);
        if let Some(ch_m) = self.channels.get_mut(handle) {
            ch_m["last_seq"] = json!(seq);
            ch_m["pend_seq"] = json!(seq);
            ch_m["chain"] = json!(chain_hash);
        }
        let kind = if manifest.is_some() {
            "chan_file"
        } else {
            "chan_msg"
        };
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let mut extra = json!({ "id": hex::encode(rnd), "seq": seq, "ts": ts });
        if let Some(m) = manifest {
            extra["manifest"] = m;
        }
        if let Some(q) = reply {
            extra["q"] = q;
        }
        if oks == 0 {
            extra["pend"] = json!(1);
        }
        self.log_msg(&format!("ch:{handle}"), handle, kind, text, "out", extra);
        Ok(json!({ "ok": oks > 0, "seq": seq }))
    }

    pub async fn sync_channels(&mut self, force: bool) -> usize {
        let now = now_ts();
        if !force && now - self.last_chan_sync < 25 {
            return 0;
        }
        self.last_chan_sync = now;
        let handles: Vec<String> = self.channels.keys().cloned().collect();
        let mut total = 0;

        for handle in handles {
            let ch = self.channels[&handle].clone();
            let hsh = chan_hash(&handle);
            let Ok(enc_k) = b64d32(ch["k"].as_str().unwrap_or("")) else {
                continue;
            };
            let since = ch["last_seq"].as_i64().unwrap_or(0);
            let req = json!({ "op": "chan_get", "id": hsh, "since": since, "limit": 100 });
            let mut seen: HashSet<i64> = ch
                .get("seen")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
                .unwrap_or_default();

            let mut chan_any_ok = false;
            let mut chan_last_err: Option<String> = None;
            for t in self.trackers.clone().iter().take(6) {
                let Some(resp) = self.proxy_call(t, &req, 10).await else {
                    chan_last_err = Some("channel sync: server unreachable".into());
                    continue;
                };
                if !resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    let e = resp.get("err").and_then(|v| v.as_str()).unwrap_or("request rejected");
                    chan_last_err = Some(format!("channel sync: {e}"));
                    continue;
                }
                chan_any_ok = true;
                if let Some(posts) = resp.get("posts").and_then(|v| v.as_array()) {
                    for p in posts {
                        // Match shade/server.py:898 tuple format [seq, blob_b64]
                        // (while also tolerating legacy object format {"seq", "blob"}).
                        let (seq, blob_s_opt) = if let Some(arr) = p.as_array() {
                            (
                                arr.first().and_then(|v| v.as_i64()).unwrap_or(0),
                                arr.get(1).and_then(|v| v.as_str()),
                            )
                        } else {
                            (
                                p.get("seq").and_then(|v| v.as_i64()).unwrap_or(0),
                                p.get("blob").and_then(|v| v.as_str()),
                            )
                        };
                        if seq <= 0 || seen.contains(&seq) {
                            continue;
                        }
                        let Some(blob_s) = blob_s_opt else {
                            continue;
                        };
                        let Ok(blob) = b64d(blob_s) else { continue };
                        let Ok(pt) = ChaCha20Poly1305::new(Key::from_slice(&enc_k)).decrypt(
                            Nonce::from_slice(&make_nonce(seq)),
                            Payload {
                                msg: &blob,
                                aad: b"nexus-chan",
                            },
                        ) else {
                            continue;
                        };
                        let Ok(post) = serde_json::from_slice::<Value>(&pt) else {
                            continue;
                        };
                        let text = post["x"].as_str().unwrap_or("");
                        let ts = post["ts"].as_i64().unwrap_or(now);
                        let sig = post["sig"].as_str().unwrap_or("");
                        let prev = post.get("p").and_then(|v| v.as_str()).unwrap_or("");
                        let fh = post.get("m").map(mf_hash).unwrap_or_default();
                        let qj = post
                            .get("q")
                            .map(canonical_json_str)
                            .unwrap_or_default();
                        let pub_b64 = ch["p"].as_str().unwrap_or("");
                        if !channel_post_ok(pub_b64, &hsh, seq, ts, text, sig, &fh, &qj, prev) {
                            continue;
                        }
                        seen.insert(seq);
                        total += 1;
                        let kind = if post.get("m").is_some() {
                            "chan_file"
                        } else {
                            "chan_msg"
                        };
                        let mut rnd = [0u8; 8];
                        OsRng.fill_bytes(&mut rnd);
                        let mut extra = json!({ "id": hex::encode(rnd), "seq": seq, "ts": ts });
                        if let Some(m) = post.get("m") {
                            extra["manifest"] = m.clone();
                        }
                        if let Some(q) = post.get("q") {
                            extra["q"] = q.clone();
                        }
                        self.log_msg(&format!("ch:{handle}"), &handle, kind, text, "in", extra);
                        if let Some(ch_m) = self.channels.get_mut(&handle) {
                            let cur = ch_m["last_seq"].as_i64().unwrap_or(0);
                            if seq > cur {
                                ch_m["last_seq"] = json!(seq);
                            }
                            ch_m["seen"] = json!(seen.iter().cloned().collect::<Vec<_>>());
                        }
                    }
                }
            }
            if chan_any_ok {
                if self.last_error.starts_with("channel sync:") {
                    self.last_error.clear();
                }
            } else if let Some(e) = chan_last_err {
                self.last_error = e;
            }
        }
        if total > 0 {
            let _ = self.save();
        }
        total
    }

    // ---------------------------------------------------------- Polling & Incoming

    fn all_boxes(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for k in &self.intro {
            if let Ok(p) = box_pub(k) {
                out.push((p, k.clone()));
            }
        }
        for c in self.contacts.values() {
            if let Some(k) = c.get("my_box").and_then(|v| v.as_str()) {
                if let Ok(p) = box_pub(k) {
                    out.push((p, k.to_string()));
                }
            }
        }
        out
    }

    pub async fn poll(&mut self) {
        self.purge_ttl();
        let boxes = self.all_boxes();
        if boxes.is_empty() || self.trackers.is_empty() {
            return;
        }
        let ts = now_ts();
        let mut box_reqs = Vec::new();
        for (bp, sk_b64) in &boxes {
            if let Ok(kb) = b64d32(sk_b64) {
                let sk = SigningKey::from_bytes(&kb);
                let mut rnd = [0u8; 8];
                OsRng.fill_bytes(&mut rnd);
                let nonce = hex::encode(rnd);
                let msg = format!("fetch|{bp}|{ts}|{nonce}");
                let sig = b64e(&sk.sign(msg.as_bytes()).to_bytes());
                box_reqs.push(json!({ "box": bp, "ts": ts, "nonce": nonce, "sig": sig }));
            }
        }
        if box_reqs.is_empty() {
            return;
        }
        // Match shade/server.py:699-706 exactly: request uses "reqs", response "blobs" is {box_b64: [blob_b64, ...]}.
        let req = json!({ "op": "fetch", "reqs": box_reqs });
        // Query trackers plus closest known storing relays (deduplicated, capped at 12)
        // so DMs delivered to a relay are also fetched (matching shade/node.py).
        let mut poll_targets: Vec<AddrTuple> = Vec::new();
        let mut seen_srv: HashSet<(String, u16)> = HashSet::new();
        for t in self.trackers.iter().take(6) {
            if seen_srv.insert((t.0.clone(), t.1)) {
                poll_targets.push(t.clone());
            }
        }
        let live = self.live_relays();
        for (bp, _) in &boxes {
            if let Ok(box_bytes) = b64d(bp) {
                let tgt = Sha256::digest(&box_bytes);
                for r in closest_relays(&tgt, &live, K) {
                    if poll_targets.len() >= 12 {
                        break;
                    }
                    if seen_srv.insert((r.0.clone(), r.1)) {
                        poll_targets.push(r);
                    }
                }
            }
            if poll_targets.len() >= 12 {
                break;
            }
        }

        let mut all_blobs = Vec::new();
        let mut poll_any_ok = false;
        let mut poll_last_err: Option<String> = None;
        for t in &poll_targets {
            match self.proxy_call(t, &req, 8).await {
                Some(resp) => {
                    if !resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                        let e = resp.get("err").and_then(|v| v.as_str()).unwrap_or("request rejected");
                        poll_last_err = Some(format!("poll: {e}"));
                        continue;
                    }
                    poll_any_ok = true;
                    if let Some(blobs_map) = resp.get("blobs").and_then(|v| v.as_object()) {
                        for list in blobs_map.values() {
                            if let Some(arr) = list.as_array() {
                                for b in arr {
                                    if let Some(s) = b.as_str() {
                                        all_blobs.push(s.to_string());
                                    }
                                }
                            }
                        }
                    } else if let Some(blobs) = resp.get("blobs").and_then(|v| v.as_array()) {
                        for b in blobs {
                            if let Some(s) = b.as_str() {
                                all_blobs.push(s.to_string());
                            }
                        }
                    }
                }
                None => {
                    poll_last_err = Some("poll: server unreachable".into());
                }
            }
        }
        if poll_any_ok {
            if self.last_error.starts_with("poll:") {
                self.last_error.clear();
            }
        } else if let Some(e) = poll_last_err {
            self.last_error = e;
        }
        let mut got_new = false;
        for b_s in all_blobs {
            let h = hex::encode(Sha256::digest(b_s.as_bytes()));
            if self.seen_blobs.contains(&h) {
                continue;
            }
            if let Ok(raw) = b64d(&b_s) {
                if let Ok((sender, pt)) = self.chan.decrypt(&raw) {
                    got_new = true;
                    self.seen_blobs.push_back(h);
                    if self.seen_blobs.len() > 5000 {
                        self.seen_blobs.pop_front();
                    }
                    if let Ok(env) = serde_json::from_slice::<Value>(&pt) {
                        self.dispatch_env(&sender, &env);
                    }
                }
            }
        }
        if got_new {
            let _ = self.save();
        }
        let _ = self.flush_outbox().await;
    }

    async fn flush_outbox(&mut self) {
        if self.outbox.is_empty() {
            return;
        }
        let todo = std::mem::take(&mut self.outbox);
        let mut kept = Vec::new();
        for mut e in todo {
            let box_s = e["box"].as_str().unwrap_or("").to_string();
            let blob_s = e["blob"].as_str().unwrap_or("").to_string();
            if let Ok(blob) = b64d(&blob_s) {
                if self.deliver_blob(&box_s, &blob).await.is_ok() {
                    if let Some(mid) = e.get("mid").and_then(|v| v.as_str()) {
                        for h in &mut self.history {
                            if h.get("id").and_then(|v| v.as_str()) == Some(mid) {
                                if let Some(obj) = h.as_object_mut() {
                                    obj.remove("pend");
                                }
                            }
                        }
                    }
                    continue;
                }
            }
            let tries = e["tries"].as_i64().unwrap_or(0) + 1;
            e["tries"] = json!(tries);
            kept.push(e);
        }
        self.outbox = kept;
        let _ = self.save();
    }

    fn dispatch_env(&mut self, sender: &str, env: &Value) {
        if !self.contacts.contains_key(sender) {
            self.contacts.insert(
                sender.to_string(),
                json!({
                    "id": sender,
                    "name": Value::Null,
                    "box": Value::Null,
                    "my_box": new_box_key(),
                    "ads": [],
                    "stub": true,
                }),
            );
        }
        if self.contacts[sender]["blocked"].as_bool().unwrap_or(false) {
            return;
        }
        if let Some(rb) = env.get("rb").and_then(|v| v.as_str()) {
            if b64d32(rb).is_ok() {
                if let Some(c) = self.contacts.get_mut(sender) {
                    c["box"] = json!(rb);
                }
            }
        }
        if let Some(card_s) = env.get("card").and_then(|v| v.as_str()) {
            if let Ok(info) = parse_card(card_s) {
                if info["id"].as_str() == Some(sender) {
                    if let Some(c) = self.contacts.get_mut(sender) {
                        c["bundle"] = info["bundle"].clone();
                        c["card"] = json!(card_s);
                        if let Some(obj) = c.as_object_mut() {
                            obj.remove("stub");
                        }
                    }
                }
            }
        }
        if let Some(pf) = env.get("pf").filter(|v| v.is_object()) {
            if let Some(ed_b64) = self
                .contacts
                .get(sender)
                .and_then(|c| c.get("bundle"))
                .and_then(|b| b.get("ik_ed"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
            {
                if let Some(verified) = verify_profile(&ed_b64, pf) {
                    if let Some(c) = self.contacts.get_mut(sender) {
                        c["pfp"] = verified;
                    }
                }
            }
        }

        let t = env.get("t").and_then(|v| v.as_str()).unwrap_or("");
        let gid = env.get("g").and_then(|v| v.as_str());
        let ts = env.get("ts").and_then(|v| v.as_i64()).unwrap_or_else(now_ts);

        match t {
            "ty" => {
                let conv = gid.filter(|g| self.groups.contains_key(*g)).unwrap_or(sender);
                self.typing_in.insert(conv.to_string(), now_ts());
            }
            "rd" => {
                let conv = gid.filter(|g| self.groups.contains_key(*g)).unwrap_or(sender);
                let cur = self.read_in.get(conv).copied().unwrap_or(0);
                self.read_in.insert(conv.to_string(), cur.max(ts));
                let _ = self.save();
            }
            "del" => {
                let conv = gid.filter(|g| self.groups.contains_key(*g)).unwrap_or(sender);
                if let Some(mid) = env.get("i").and_then(|v| v.as_str()) {
                    for e in &mut self.history {
                        if e["conv"].as_str() == Some(conv) && e["id"].as_str() == Some(mid) {
                            e["kind"] = json!("deleted");
                            e["text"] = json!("");
                        }
                    }
                    let _ = self.save();
                }
            }
            "rm" => {
                let conv = gid.filter(|g| self.groups.contains_key(*g)).unwrap_or(sender);
                let mid = env.get("i").and_then(|v| v.as_str()).unwrap_or("");
                let emoji = env.get("em").and_then(|v| v.as_str()).unwrap_or("");
                let on = env.get("on").and_then(|v| v.as_bool()).unwrap_or(true);
                for e in &mut self.history {
                    if e["conv"].as_str() == Some(conv) && e["id"].as_str() == Some(mid) {
                        if e.get("rx").and_then(|v| v.as_object()).is_none() {
                            e["rx"] = json!({});
                        }
                        if let Some(rx) = e["rx"].as_object_mut() {
                            let entry = rx.entry(emoji.to_string()).or_insert_with(|| json!([]));
                            if let Some(arr) = entry.as_array_mut() {
                                if on {
                                    if !arr.iter().any(|x| x.as_str() == Some(sender)) {
                                        arr.push(json!(sender));
                                    }
                                } else {
                                    arr.retain(|x| x.as_str() != Some(sender));
                                }
                            }
                        }
                    }
                }
                let _ = self.save();
            }
            "m" => {
                if let (Some(x), Some(mid)) = (
                    env.get("x").and_then(|v| v.as_str()),
                    env.get("i").and_then(|v| v.as_str()),
                ) {
                    if env.get("ed").is_some() {
                        for e in &mut self.history {
                            if e["conv"].as_str() == Some(sender) && e["id"].as_str() == Some(mid) {
                                e["text"] = json!(x);
                                e["ed"] = json!(1);
                            }
                        }
                        let _ = self.save();
                    } else {
                        let extra = json!({
                            "id": mid,
                            "ts": ts,
                            "ttl": env.get("ttl"),
                            "q": env.get("q"),
                        });
                        self.log_msg(sender, sender, "msg", x, "in", extra);
                    }
                }
            }
            "f" => {
                if let Some(m) = env.get("m").filter(|v| v.is_object()) {
                    let name = m["name"].as_str().unwrap_or("file");
                    let extra = json!({
                        "id": env.get("i"),
                        "ts": ts,
                        "manifest": m,
                        "ttl": env.get("ttl"),
                        "q": env.get("q"),
                    });
                    self.log_msg(sender, sender, "file", name, "in", extra);
                }
            }
            "gm" => {
                if let (Some(g), Some(x), Some(mid)) = (
                    gid,
                    env.get("x").and_then(|v| v.as_str()),
                    env.get("i").and_then(|v| v.as_str()),
                ) {
                    if self.groups.contains_key(g) {
                        if env.get("ed").is_some() {
                            for e in &mut self.history {
                                if e["conv"].as_str() == Some(g) && e["id"].as_str() == Some(mid) {
                                    e["text"] = json!(x);
                                    e["ed"] = json!(1);
                                }
                            }
                            let _ = self.save();
                        } else {
                            let extra = json!({
                                "id": mid,
                                "ts": ts,
                                "ttl": env.get("ttl"),
                                "q": env.get("q"),
                            });
                            self.log_msg(g, sender, "group_msg", x, "in", extra);
                        }
                    }
                }
            }
            "gq" => {
                if let Some(g) = gid {
                    if let Some(cards) = env.get("cards").and_then(|v| v.as_array()) {
                        for cs in cards {
                            if let Some(s) = cs.as_str() {
                                let _ = self.add_contact(s, None);
                            }
                        }
                    }
                    self.group_invites.insert(
                        g.to_string(),
                        json!({
                            "id": g,
                            "name": env.get("n").cloned().unwrap_or(json!("Group")),
                            "d": env.get("d").cloned().unwrap_or(json!("")),
                            "a": env.get("a").cloned().unwrap_or(json!("")),
                            "admin": sender,
                            "members": env.get("m").cloned().unwrap_or(json!([])),
                            "ts": ts,
                        }),
                    );
                    let _ = self.save();
                }
            }
            "gf" => {
                if let Some(m) = env.get("m").filter(|v| v.is_object()) {
                    let conv = gid.filter(|g| self.groups.contains_key(*g)).unwrap_or(sender);
                    let name = m["name"].as_str().unwrap_or("file");
                    let extra = json!({
                        "id": env.get("i"),
                        "ts": ts,
                        "manifest": m,
                        "ttl": env.get("ttl"),
                        "q": env.get("q"),
                    });
                    self.log_msg(conv, sender, "group_file", name, "in", extra);
                }
            }
            "gok" => {
                if let Some(g) = gid {
                    if let Some(grp) = self.groups.get_mut(g) {
                        if let Some(pend) = grp.get_mut("pending").and_then(|v| v.as_object_mut()) {
                            pend.remove(sender);
                        }
                        if let Some(mems) = grp.get_mut("members").and_then(|v| v.as_array_mut()) {
                            if !mems.iter().any(|x| x.as_str() == Some(sender)) {
                                mems.push(json!(sender));
                            }
                        }
                        let _ = self.save();
                    }
                }
            }
            "gno" => {
                if let Some(g) = gid {
                    if let Some(grp) = self.groups.get_mut(g) {
                        if let Some(pend) = grp.get_mut("pending").and_then(|v| v.as_object_mut()) {
                            pend.remove(sender);
                        }
                        let _ = self.save();
                    }
                }
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------- UI View Models (matching web.py)

    pub fn chats_view(&self) -> Vec<Value> {
        let mut last: HashMap<&str, &Value> = HashMap::new();
        for e in &self.history {
            if let Some(conv) = e.get("conv").and_then(|v| v.as_str()) {
                last.insert(conv, e);
            }
        }
        let now = now_ts();
        let last_text = |e: Option<&&Value>| -> String {
            let Some(e) = e else { return String::new() };
            let kind = e["kind"].as_str().unwrap_or("");
            if kind == "deleted" {
                return "🚫".into();
            }
            if matches!(kind, "file" | "group_file" | "chan_file") {
                let fn_s = e["manifest"]["name"]
                    .as_str()
                    .or_else(|| e["text"].as_str())
                    .unwrap_or("file");
                return format!("📎 {fn_s}");
            }
            e["text"].as_str().unwrap_or("").to_string()
        };
        let unread = |cid: &str| -> usize {
            let t = self.read_ts.get(cid).copied().unwrap_or(0);
            self.history
                .iter()
                .filter(|e| {
                    e["conv"].as_str() == Some(cid)
                        && e["dir"].as_str() == Some("in")
                        && e["ts"].as_i64().unwrap_or(0) > t
                })
                .count()
        };

        let mut out = Vec::new();
        for (i, c) in &self.contacts {
            let e = last.get(i.as_str());
            out.push(json!({
                "id": i,
                "kind": "c",
                "name": self.display_name(i),
                "verified": c["verified"].as_bool().unwrap_or(false),
                "blocked": c["blocked"].as_bool().unwrap_or(false),
                "request": c["stub"].as_bool().unwrap_or(false),
                "named": c.get("name").and_then(|v| v.as_str()).is_some(),
                "avatar": c["pfp"]["a"].as_str().unwrap_or(""),
                "last": last_text(e),
                "typing": now - self.typing_in.get(i).copied().unwrap_or(0) < 6,
                "ts": e.and_then(|x| x["ts"].as_i64()).unwrap_or(0),
                "unread": unread(i),
            }));
        }
        for (g, v) in &self.groups {
            let e = last.get(g.as_str());
            let member_ids: Vec<String> = v["members"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            let members: Vec<String> = member_ids.iter().map(|m| self.display_name(m)).collect();
            let pending_ids: Vec<String> = v
                .get("pending")
                .and_then(|p| p.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            let pending: Vec<String> = pending_ids.iter().map(|m| self.display_name(m)).collect();
            out.push(json!({
                "id": g,
                "kind": "g",
                "name": v["name"],
                "members": members,
                "member_ids": member_ids,
                "desc": v.get("d").and_then(|x| x.as_str()).unwrap_or(""),
                "avatar": v.get("a").and_then(|x| x.as_str()).unwrap_or(""),
                "admin_id": v["admin"],
                "pending": pending,
                "pending_ids": pending_ids,
                "joining": v.get("state").and_then(|x| x.as_str()) == Some("joining"),
                "admin": v["admin"].as_str() == Some(&self.id()),
                "last": last_text(e),
                "typing": now - self.typing_in.get(g).copied().unwrap_or(0) < 6,
                "ts": e.and_then(|x| x["ts"].as_i64()).unwrap_or(0),
                "unread": unread(g),
            }));
        }
        for (h, ch) in &self.channels {
            let cid = format!("ch:{h}");
            let e = last.get(cid.as_str());
            out.push(json!({
                "id": cid,
                "kind": "ch",
                "name": ch["n"].as_str().filter(|s| !s.is_empty()).unwrap_or(h),
                "handle": h,
                "mine": ch["mine"].as_bool().unwrap_or(false),
                "desc": ch.get("d").and_then(|x| x.as_str()).unwrap_or(""),
                "avatar": ch.get("a").and_then(|x| x.as_str()).unwrap_or(""),
                "pub": ch["pub"].as_bool().unwrap_or(false),
                "last": last_text(e),
                "ts": e.and_then(|x| x["ts"].as_i64()).unwrap_or(0),
                "unread": unread(&cid),
                "chain_bad": ch["chain_bad"].as_bool().unwrap_or(false),
                "gap": ch["gap"].as_bool().unwrap_or(false),
                "rot": ch["rot"].as_i64().unwrap_or(0),
                "pend": ch["pend_seq"].as_i64().unwrap_or(0) > ch["last_seq"].as_i64().unwrap_or(0),
            }));
        }
        for (gid, inv) in &self.group_invites {
            out.push(json!({
                "id": format!("inv:{gid}"),
                "kind": "inv",
                "name": inv["name"],
                "admin": self.display_name(inv["admin"].as_str().unwrap_or("")),
                "ts": inv["ts"].as_i64().unwrap_or(0),
                "unread": 1,
            }));
        }
        out.sort_by(|a, b| b["ts"].as_i64().unwrap_or(0).cmp(&a["ts"].as_i64().unwrap_or(0)));
        out
    }

    pub fn messages_view(&mut self, cid: &str) -> Vec<Value> {
        self.purge_ttl();
        let read_up = self.read_in.get(cid).copied().unwrap_or(0);
        let me = self.id();
        let mut out = Vec::new();
        for e in &self.history {
            if e["conv"].as_str() != Some(cid) {
                continue;
            }
            let from_id = e["from"].as_str().unwrap_or("");
            let kind = e["kind"].as_str().unwrap_or("");
            let from_name = if cid.starts_with("ch:") {
                let h = &cid[3..];
                self.channels
                    .get(h)
                    .and_then(|c| c["n"].as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(h)
                    .to_string()
            } else {
                self.display_name(from_id)
            };

            let mut m = json!({
                "dir": e["dir"],
                "from": from_name,
                "kind": kind,
                "text": e["text"],
                "ts": e["ts"],
            });
            for k in ["id", "seq", "q", "ttl", "ed", "pend", "bad", "err"] {
                if let Some(v) = e.get(k).filter(|x| !x.is_null()) {
                    m[k] = v.clone();
                }
            }
            if let Some(rx_obj) = e.get("rx").and_then(|v| v.as_object()) {
                let mut rx_out = Map::new();
                for (em, ids) in rx_obj {
                    let arr = ids.as_array().map(|a| a.len()).unwrap_or(0);
                    let has_me = ids
                        .as_array()
                        .map(|a| a.iter().any(|x| x.as_str() == Some(&me)))
                        .unwrap_or(false);
                    rx_out.insert(em.clone(), json!({ "n": arr, "me": has_me }));
                }
                m["rx"] = Value::Object(rx_out);
            }
            if e["dir"].as_str() == Some("out") && matches!(kind, "msg" | "group_msg") {
                m["seen"] = json!(read_up >= e["ts"].as_i64().unwrap_or(0));
            }
            if matches!(kind, "file" | "group_file" | "chan_file") {
                if let Some(mf) = e.get("manifest").filter(|v| v.is_object()) {
                    let sha = mf["sha256"].as_str().unwrap_or("");
                    let fname_mf = mf.get("name").and_then(|v| v.as_str()).unwrap_or("file");
                    let saved_path: Option<String> = {
                        let vp = crate::core::media_vault::vault_path(&self.downloads_dir, sha);
                        if vp.exists() {
                            Some(vp.to_string_lossy().to_string())
                        } else {
                            self.done_files
                                .get(sha)
                                .cloned()
                                .and_then(|p| {
                                    let pb = Path::new(&p);
                                    if pb.exists() {
                                        Some(p)
                                    } else {
                                        let alt = self.downloads_dir.join(&p);
                                        if alt.exists() {
                                            Some(alt.to_string_lossy().to_string())
                                        } else {
                                            None
                                        }
                                    }
                                })
                                .or_else(|| {
                                    let candidate = self.downloads_dir.join(safe_name(fname_mf));
                                    if candidate.exists() {
                                        Some(candidate.to_string_lossy().to_string())
                                    } else {
                                        None
                                    }
                                })
                        }
                    };
                    m["file"] = json!({
                        "sha": sha,
                        "size": mf["size"],
                        "name": fname_mf,
                        "saved": saved_path,
                        "busy": self.busy_files.contains(sha),
                        "view_once": mf.get("view_once").and_then(|v| v.as_bool()).unwrap_or(false),
                    });
                }
            }
            out.push(m);
        }
        if out.len() > 300 {
            out.split_off(out.len() - 300)
        } else {
            out
        }
    }

    pub fn me_view(&self) -> Value {
        let (up, storing) = self.trackers_up();
        let relays_count = self.live_relays().len() + storing;
        json!({
            "card": self.card(),
            "direct": false,
            "relays": relays_count,
            "relay_on": storing > 0 || !self.live_relays().is_empty(),
            "nat_relay": storing > 0,
            "tracker_ok": self.tracker_ok,
            "trackers": self.trackers.len(),
            "trackers_up": up,
            "tracker_limit": MAX_TRACKERS,
            "error": self.last_error,
            "id": self.id(),
            "invites": self.group_invites.len(),
            "profile": self.profile.clone().unwrap_or(json!({})),
            "bridge": "",
            "bridge_lan": "",
            "bridge_local_only": false,
            "bridges": self.seeds.iter().map(|((h, p), s)| format!("{h}:{p}#{s}")).collect::<Vec<_>>(),
            "unlisted": self.settings["unlisted"],
            "lsd": self.lsd_handle.is_some(),
            "lsd_peers": self.lsd_peers.lock().map(|m| m.len()).unwrap_or(0),
            "net": if self.tracker_ok { "online" } else { "offline" },
            "help_hint": self.settings["help_hint"],
            "error_code": "",
            "queued": self.outbox.len(),
            "default_bridges": self.seed_default.len(),
            "mapped": false,
            "bridge_on": false,
            "learned_bridges": self.bridge_pool.len(),
            "use_tor": self.wire_cfg.proxy.is_some(),
            "tor_addr": self.settings["tor_addr"],
            "cover_traffic": self.settings["cover_traffic"],
            "obfs": self.wire_cfg.obfs,
            "ram_only": self.store.ram_only,
            "cover_sent": 0,
            "cover_kbps": self.settings["cover_kbps"],
            "two_hop": self.settings["two_hop"],
            "invite_code": self.settings["invite_code"],
            "tls": self.wire_cfg.tls,
            "journalist": self.settings["journalist"],
            "ghost": true,
            "hive": true,
            "mesh": self.settings["mesh"],
            "has_duress": self.store.active == "real" && self.store.has_duress(),
            "proxied_mail_reqs": self.proxied_mail_reqs,
            "direct_mail_reqs": self.direct_mail_reqs,
        })
    }

    pub fn settings_info(&self) -> Value {
        json!({
            "settings": self.settings,
            "info": {
                "relay_on": self.trackers_up().1 > 0 || !self.live_relays().is_empty(),
                "reachable": false,
                "mapped": false,
                "map_how": "",
                "lsd_peers": self.lsd_peers.lock().map(|m| m.len()).unwrap_or(0),
                "default_bridges_available": self.seed_default.len(),
                "default_bridges_active": self.seed_default.len(),
                "can_bridge": false,
                "bridge": "",
                "bridge_lan": "",
                "bridge_local_only": false,
                "learned_bridges": self.bridge_pool.len(),
                "last_route_hops": self.last_route_hops.iter().map(|(l, ok)| json!([l, ok])).collect::<Vec<_>>(),
            }
        })
    }

    pub fn search(&self, cid: &str, query: &str) -> Result<Vec<Value>, String> {
        let q = query.trim().to_lowercase();
        if q.chars().count() < 2 {
            return Err("حداقل ۲ کاراکتر وارد کنید".into());
        }
        let mut hits = Vec::new();
        for e in self.history.iter().rev() {
            if e["conv"].as_str() != Some(cid) {
                continue;
            }
            let text = e["text"].as_str().unwrap_or("");
            if text.to_lowercase().contains(&q) {
                hits.push(json!({
                    "kind": e["kind"],
                    "from": self.display_name(e["from"].as_str().unwrap_or("")),
                    "text": text,
                    "ts": e["ts"],
                    "dir": e["dir"],
                    "id": e["id"],
                }));
                if hits.len() >= 60 {
                    break;
                }
            }
        }
        Ok(hits)
    }

    // ---------------------------------------------------------- File Chunking & Fetching

    pub async fn send_file(&mut self, cid: &str, path: &Path) -> Result<(), String> {
        self.send_file_ex(cid, path, false).await
    }

    pub async fn send_file_ex(
        &mut self,
        cid: &str,
        path: &Path,
        view_once: bool,
    ) -> Result<(), String> {
        let raw_data = fs::read(path).map_err(|e| format!("read file: {e}"))?;
        if raw_data.is_empty() {
            return Err("Empty file.".into());
        }
        let fname_hint = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let img_q = self.settings["image_quality"].as_str().unwrap_or("original");
        let mut data = crate::core::media_vault::compress_and_strip_image(&raw_data, fname_hint, img_q);
        if self.settings["voice_scrambler"].as_bool().unwrap_or(false)
            && fname_hint.to_ascii_lowercase().ends_with(".wav")
        {
            data = crate::voice::scramble_wav_bytes(&data);
        }
        let is_chan = cid.starts_with("ch:");
        let limit = if is_chan { MAX_CHAN_FILE } else { MAX_FILE };
        if data.len() > limit {
            return Err("File too large.".into());
        }
        let file_sha = hex::encode(Sha256::digest(&data));
        let mut fk = [0u8; 32];
        OsRng.fill_bytes(&mut fk);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&fk));
        let eff_mode = self.effective_routing_mode(Some(cid));
        let primary_is_https = self
            .trackers
            .first()
            .map(|t| crate::core::http_tracker::is_https_tracker(&t.0))
            .unwrap_or(false);
        let chunk_sz = if eff_mode == "relays_only" {
            CHUNK
        } else if !primary_is_https && data.len() > 2 * 1024 * 1024 {
            512 * 1024
        } else {
            256 * 1024 - 64
        };
        let mut prepared: Vec<(String, Value, Vec<AddrTuple>)> = Vec::new();
        for (idx, part) in data.chunks(chunk_sz).enumerate() {
            let ct = cipher
                .encrypt(Nonce::from_slice(&make_nonce(idx as i64)), Payload { msg: part, aad: b"" })
                .map_err(|_| "chunk encrypt failed".to_string())?;
            let ch_hash = hex::encode(Sha256::digest(&ct));
            let req = json!({ "op": "put_chunk", "blob": b64e(&ct) });
            let tgt = hex::decode(&ch_hash).unwrap_or_default();
            let relays = closest_relays(&tgt, &self.live_relays(), K);
            let srvs: Vec<AddrTuple> = self.trackers.iter().chain(relays.iter()).take(8).cloned().collect();
            prepared.push((ch_hash, req, srvs));
        }

        let mut chunks_meta = Vec::with_capacity(prepared.len());
        if eff_mode != "relays_only" && prepared.len() > 1 {
            // Bounded 4x parallel direct chunk upload in `tracker_first` mode (pooled Noise XX + HTTPS).
            let wcfg = self.wire_cfg.clone();
            let trackers_snap = self.trackers.clone();
            for batch in prepared.chunks(6) {
                let mut js = tokio::task::JoinSet::new();
                for (bi, (_, req, _)) in batch.iter().enumerate() {
                    let req_c = req.clone();
                    let wc = wcfg.clone();
                    let trs = trackers_snap.clone();
                    js.spawn(async move {
                        let mut ok = false;
                        for srv in trs.iter().take(2) {
                            let res = if crate::core::http_tracker::is_https_tracker(&srv.0) {
                                crate::core::http_tracker::https_rpc(&srv.0, srv.1, &req_c, 10).await
                            } else {
                                wire::request(&srv.0, srv.1, srv.2.as_deref(), &req_c, &wc, 10).await
                            };
                            if let Ok(r) = res {
                                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                                    ok = true;
                                    break;
                                }
                            }
                        }
                        (bi, ok)
                    });
                }
                let mut flags = vec![false; batch.len()];
                while let Some(joined) = js.join_next().await {
                    if let Ok((bi, ok)) = joined {
                        flags[bi] = ok;
                    }
                }
                for (bi, (ch_hash, req, srvs)) in batch.iter().enumerate() {
                    if !flags[bi] {
                        let mut oks = 0;
                        for srv in srvs {
                            if let Some(r) = self.proxy_call_for(Some(cid), srv, req, 10).await {
                                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                                    oks += 1;
                                    if oks >= 2 { break; }
                                }
                            }
                        }
                        if oks == 0 {
                            return Err("chunk upload failed".into());
                        }
                    }
                    chunks_meta.push(json!(ch_hash));
                }
            }
        } else {
            for (ch_hash, req, srvs) in prepared {
                let mut oks = 0;
                for srv in &srvs {
                    if let Some(r) = self.proxy_call_for(Some(cid), srv, &req, 10).await {
                        if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                            oks += 1;
                            if oks >= 2 {
                                break;
                            }
                        }
                    }
                }
                if oks == 0 {
                    return Err("chunk upload failed".into());
                }
                chunks_meta.push(json!(ch_hash));
            }
        }

        let fname = safe_name(path.file_name().and_then(|s| s.to_str()).unwrap_or("file"));
        // Save encrypted SHDM container under opaque <sha256>.shdm filename (never plaintext on disk!)
        let local_dst = crate::core::media_vault::vault_path(&self.downloads_dir, &file_sha);
        let mk = self.media_key();
        crate::core::media_vault::seal_to_file(&mk, &local_dst, &data)?;
        self.done_files.insert(
            file_sha.clone(),
            local_dst.to_string_lossy().to_string(),
        );
        let mut manifest = json!({
            "name": fname,
            "size": data.len(),
            "sha256": file_sha,
            "key": b64e(&fk),
            "chunks": chunks_meta,
        });
        if view_once {
            manifest["view_once"] = json!(true);
        }

        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let mid = hex::encode(rnd);
        let ts = now_ts();
        if let Some(h) = cid.strip_prefix("ch:") {
            self.post_channel(h, "", None, Some(manifest)).await?;
        } else if self.contacts.contains_key(cid) {
            self.send_env(cid, json!({ "t": "f", "m": manifest, "i": mid, "ts": ts }))
                .await?;
            self.log_msg(cid, &self.id(), "file", &fname, "out", json!({ "id": mid, "ts": ts, "manifest": manifest }));
        } else if let Some(g) = self.groups.get(cid).cloned() {
            let me = self.id();
            if let Some(members) = g["members"].as_array() {
                for m in members {
                    if let Some(pid) = m.as_str() {
                        if pid != me {
                            let _ = self
                                .send_env(pid, json!({ "t": "gf", "g": cid, "m": manifest, "i": mid, "ts": ts }))
                                .await;
                        }
                    }
                }
            }
            self.log_msg(cid, &me, "group_file", &fname, "out", json!({ "id": mid, "ts": ts, "manifest": manifest }));
        }
        Ok(())
    }

    pub async fn fetch_file(&mut self, sha: &str) -> Result<String, String> {
        self.busy_files.insert(sha.to_string());
        let res = self.fetch_file_inner(sha).await;
        self.busy_files.remove(sha);
        res
    }

    async fn fetch_file_inner(&mut self, sha: &str) -> Result<String, String> {
        let mf = self
            .history
            .iter()
            .find_map(|e| {
                let m = e.get("manifest")?;
                if m["sha256"].as_str() == Some(sha) {
                    Some(m.clone())
                } else {
                    None
                }
            })
            .ok_or_else(|| "اطلاعات فایل در تاریخچه یافت نشد".to_string())?;

        let fk = b64d32(mf["key"].as_str().ok_or("کلید فایل در مانیفست نامعتبر است")?)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&fk));
        let chunks = mf["chunks"].as_array().ok_or("لیست تکه‌های فایل نامعتبر است")?;
        let mut out = Vec::new();
        let eff_dl_mode = self.effective_routing_mode(None);
        let hashes: Vec<String> = chunks
            .iter()
            .map(|v| v.as_str().ok_or_else(|| "هش تکه فایل نامعتبر است".to_string()).map(|s| s.to_string()))
            .collect::<Result<Vec<_>, _>>()?;

        let total_chunks = hashes.len().max(1);
        crate::core::media_vault::set_dl_progress(sha, 0, total_chunks);
        let mut base_idx = 0usize;
        let dl_batch = if eff_dl_mode == "relays_only" { 1 } else { 6 };
        for batch in hashes.chunks(dl_batch) {
            let mut batch_cts: Vec<Option<Vec<u8>>> = vec![None; batch.len()];
            if eff_dl_mode != "relays_only" && batch.len() > 1 {
                let wcfg = self.wire_cfg.clone();
                let trackers_snap = self.trackers.clone();
                let mut js = tokio::task::JoinSet::new();
                for (bi, ch_hash) in batch.iter().enumerate() {
                    let h = ch_hash.clone();
                    let wc = wcfg.clone();
                    let trs = trackers_snap.clone();
                    js.spawn(async move {
                        let req = json!({ "op": "get_chunk", "h": h });
                        for srv in trs.iter().take(2) {
                            let res = if crate::core::http_tracker::is_https_tracker(&srv.0) {
                                crate::core::http_tracker::https_rpc(&srv.0, srv.1, &req, 10).await
                            } else {
                                wire::request(&srv.0, srv.1, srv.2.as_deref(), &req, &wc, 10).await
                            };
                            if let Ok(r) = res {
                                if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                                    if let Some(b) = r.get("blob").and_then(|v| v.as_str()) {
                                        if let Ok(raw) = b64d(b) {
                                            if hex::encode(Sha256::digest(&raw)) == h.to_lowercase() {
                                                return (bi, Some(raw));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        (bi, None)
                    });
                }
                while let Some(joined) = js.join_next().await {
                    if let Ok((bi, ct)) = joined {
                        batch_cts[bi] = ct;
                    }
                }
            }

            for (bi, ch_hash) in batch.iter().enumerate() {
                let idx = base_idx + bi;
                let got_ct = if let Some(ct) = batch_cts[bi].take() {
                    Some(ct)
                } else {
                    let req = json!({ "op": "get_chunk", "h": ch_hash });
                    let tgt = hex::decode(ch_hash).unwrap_or_default();
                    let relays = closest_relays(&tgt, &self.live_relays(), K);
                    let servers: Vec<AddrTuple> = self
                        .trackers
                        .iter()
                        .chain(relays.iter())
                        .take(10)
                        .cloned()
                        .collect();
                    let tried = servers.len();
                    let mut found = None;
                    for srv in servers {
                        if let Some(r) = self.proxy_call(&srv, &req, 10).await {
                            if r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                                if let Some(b) = r.get("blob").and_then(|v| v.as_str()) {
                                    if let Ok(raw) = b64d(b) {
                                        if hex::encode(Sha256::digest(&raw)) == ch_hash.to_lowercase() {
                                            found = Some(raw);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if found.is_none() {
                        return Err(format!("تکه #{} فایل از {tried} سرور دریافت نشد", idx + 1));
                    }
                    found
                };
                let ct = got_ct.unwrap();
                let pt = cipher
                    .decrypt(
                        Nonce::from_slice(&make_nonce(idx as i64)),
                        Payload { msg: &ct, aad: b"" },
                    )
                    .map_err(|_| format!("رمزگشایی تکه #{} ناموفق بود", idx + 1))?;
                out.extend_from_slice(&pt);
            }
            base_idx += batch.len();
            crate::core::media_vault::set_dl_progress(sha, base_idx, total_chunks);
        }
        crate::core::media_vault::clear_dl_progress(sha);

        let actual_file_sha = hex::encode(Sha256::digest(&out));
        if !sha.is_empty() && actual_file_sha != sha.to_lowercase() {
            return Err("هش نهایی فایل دریافت‌شده با مانیفست مطابقت ندارد".into());
        }

        let fname = safe_name(mf["name"].as_str().unwrap_or("file"));
        let dst = crate::core::media_vault::vault_path(&self.downloads_dir, sha);
        let mk = self.media_key();
        crate::core::media_vault::seal_to_file(&mk, &dst, &out)?;
        let full_path = dst.to_string_lossy().to_string();
        self.done_files.insert(sha.to_string(), full_path);
        Ok(fname)
    }

    pub fn media_key(&self) -> [u8; 32] {
        crate::core::media_vault::derive_media_key(&self.ident)
    }

    pub fn panic_wipe(&self) -> usize {
        crate::core::media_vault::purge_all_temp_files();
        let mut wiped = 0;
        for f in ["shade.state", "shade.state.tmp", "settings.json", "settings.json.tmp"] {
            if fs::remove_file(self.data_dir.join(f)).is_ok() {
                wiped += 1;
            }
        }
        if fs::remove_dir_all(&self.downloads_dir).is_ok() {
            wiped += 1;
        }
        wiped
    }
}
