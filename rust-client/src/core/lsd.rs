//! Local Service Discovery (UDP multicast 239.192.152.143:6771 + broadcast fallback)
//! Byte-for-byte compatible with shade/lsd.py.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::{interval, Duration};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 192, 152, 143);
const PORT: u16 = 6771;
const BCAST: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);

#[derive(Clone, Debug)]
pub struct LsdPeer {
    pub host: String,
    pub port: u16,
    pub spub: String,
    pub seen_at: i64,
}

pub struct LsdHandle {
    task: JoinHandle<()>,
}

impl LsdHandle {
    pub fn stop(self) {
        self.task.abort();
    }
}

pub async fn start_lsd(
    spub: String,
    listen_port: u16,
    peers: Arc<Mutex<HashMap<(String, u16), LsdPeer>>>,
) -> Option<LsdHandle> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT))
        .await
        .ok()?;
    let _ = sock.set_broadcast(true);
    let _ = sock.join_multicast_v4(GROUP, Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_multicast_ttl_v4(1);
    let _ = sock.set_multicast_loop_v4(true);

    let sock = Arc::new(sock);
    let msg = serde_json::to_vec(&json!({
        "nx": "lsd1",
        "port": listen_port,
        "spub": spub,
    }))
    .unwrap();

    let sock_tx = sock.clone();
    let task = tokio::spawn(async move {
        let mut tick = interval(Duration::from_secs(30));
        let mut buf = [0u8; 512];
        let mut rate: HashMap<(String, u16), Instant> = HashMap::new();

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let _ = sock_tx.send_to(&msg, SocketAddr::V4(SocketAddrV4::new(GROUP, PORT))).await;
                    let _ = sock_tx.send_to(&msg, SocketAddr::V4(SocketAddrV4::new(BCAST, PORT))).await;
                }
                res = sock.recv_from(&mut buf) => {
                    if let Ok((n, addr)) = res {
                        if n > 300 { continue; }
                        if let Ok(m) = serde_json::from_slice::<Value>(&buf[..n]) {
                            if m.get("nx").and_then(|v| v.as_str()) != Some("lsd1") { continue; }
                            let Some(port) = m.get("port").and_then(|v| v.as_u64()).map(|p| p as u16) else { continue };
                            let Some(peer_spub) = m.get("spub").and_then(|v| v.as_str()) else { continue };
                            if port == 0 || peer_spub == spub || peer_spub.len() != 64 { continue; }
                            let host = addr.ip().to_string();
                            let now_inst = Instant::now();
                            if let Some(last) = rate.get(&(host.clone(), port)) {
                                if now_inst.duration_since(*last) < Duration::from_secs(2) { continue; }
                            }
                            rate.insert((host.clone(), port), now_inst);
                            let ts = crate::core::crypto::now_ts();
                            if let Ok(mut map) = peers.lock() {
                                map.insert((host.clone(), port), LsdPeer {
                                    host,
                                    port,
                                    spub: peer_spub.to_lowercase(),
                                    seen_at: ts,
                                });
                            }
                        }
                    }
                }
            }
        }
    });

    Some(LsdHandle { task })
}
