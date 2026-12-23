//! Framing + transport: SOCKS5 (optional) -> TLS camouflage (optional) ->
//! Obfs XOR wrap (optional) -> Noise XX handshake -> encrypted records.
//! Byte-for-byte compatible with shade/wire.py.

use crate::core::noise::{NoiseError, XX, CipherState};
use rand::{rngs::OsRng, RngCore};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x25519_dalek::{PublicKey, StaticSecret};

pub const MAX_FRAME: usize = 1 << 20;
const REC: usize = 65535 - 16;
const PAD: usize = 64;

#[derive(Clone, Debug, Default)]
pub struct WireConfig {
    pub proxy: Option<(String, u16)>,
    pub obfs: bool,
    pub tls: bool,
    pub tls_sni: String,
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

fn tls_client_config() -> Arc<ClientConfig> {
    static WIRE_TLS_CFG: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    WIRE_TLS_CFG
        .get_or_init(|| {
            let cfg = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();
            Arc::new(cfg)
        })
        .clone()
}

fn tls_sni_for(host: &str, override_sni: &str) -> ServerName<'static> {
    if !override_sni.is_empty() {
        if let Ok(sn) = ServerName::try_from(override_sni.to_string()) {
            return sn;
        }
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ServerName::IpAddress(ip.into());
    }
    ServerName::try_from(host.to_string())
        .unwrap_or_else(|_| ServerName::try_from("localhost".to_string()).unwrap())
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

fn xor_stream(seed: &[u8; 32], byte_offset: u64, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut pos = 0usize;
    while pos < n {
        let abs = byte_offset + pos as u64;
        let block_idx = abs / 32;
        let offset_in_block = (abs % 32) as usize;
        let mut h = Sha256::new();
        h.update(seed);
        h.update(&block_idx.to_be_bytes());
        let block = h.finalize();
        let take = (32 - offset_in_block).min(n - pos);
        out.extend_from_slice(&block[offset_in_block..offset_in_block + take]);
        pos += take;
    }
    out
}

struct ObfsStream {
    inner: Box<dyn AsyncStream>,
    send_seed: [u8; 32],
    recv_seed: [u8; 32],
    send_ctr: u64,
    recv_ctr: u64,
}

impl ObfsStream {
    async fn handshake(mut inner: Box<dyn AsyncStream>) -> Result<Self, String> {
        let epk = StaticSecret::random_from_rng(OsRng);
        let my_pub = PublicKey::from(&epk).to_bytes();
        let mut hello = [0u8; 48];
        OsRng.fill_bytes(&mut hello[..16]);
        hello[16..48].copy_from_slice(&my_pub);

        inner
            .write_all(&hello)
            .await
            .map_err(|e| format!("obfs write: {e}"))?;
        inner.flush().await.ok();

        let mut theirs = [0u8; 48];
        inner
            .read_exact(&mut theirs)
            .await
            .map_err(|e| format!("obfs read: {e}"))?;
        let mut their_pub = [0u8; 32];
        their_pub.copy_from_slice(&theirs[16..48]);
        let shared = epk.diffie_hellman(&PublicKey::from(their_pub)).to_bytes();

        let mut h1 = Sha256::new();
        h1.update(&shared);
        h1.update(b"obfs-i->r");
        let send_seed: [u8; 32] = h1.finalize().into();

        let mut h2 = Sha256::new();
        h2.update(&shared);
        h2.update(b"obfs-r->i");
        let recv_seed: [u8; 32] = h2.finalize().into();

        Ok(Self {
            inner,
            send_seed,
            recv_seed,
            send_ctr: 0,
            recv_ctr: 0,
        })
    }
}

impl AsyncRead for ObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let filled = buf.filled_mut();
            let newly_read = filled.len() - before;
            if newly_read > 0 {
                let ks = xor_stream(&self.recv_seed, self.recv_ctr, newly_read);
                for (b, k) in filled[before..].iter_mut().zip(ks.iter()) {
                    *b ^= *k;
                }
                self.recv_ctr += newly_read as u64;
            }
        }
        poll
    }
}

impl AsyncWrite for ObfsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let ks = xor_stream(&self.send_seed, self.send_ctr, buf.len());
        let xored: Vec<u8> = buf.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();
        let poll = Pin::new(&mut self.inner).poll_write(cx, &xored);
        if let Poll::Ready(Ok(n)) = &poll {
            self.send_ctr += *n as u64;
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn parse_addr(s: &str) -> Option<(String, u16, Option<String>)> {
    let (addr_part, key) = match s.split_once('#') {
        Some((a, k)) => (a, Some(k.trim().to_lowercase())),
        None => (s, None),
    };
    let (host, port_s) = addr_part.rsplit_once(':')?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').to_string();
    let port: u16 = port_s.trim().parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port, key))
}

async fn open_transport(
    host: &str,
    port: u16,
    cfg: &WireConfig,
) -> Result<Box<dyn AsyncStream>, String> {
    let tcp = if let Some((ph, pp)) = &cfg.proxy {
        let mut s = TcpStream::connect((ph.as_str(), *pp))
            .await
            .map_err(|e| format!("socks connect: {e}"))?;
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let user = hex::encode(rnd);
        let ub = user.as_bytes();

        s.write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| e.to_string())?;
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.map_err(|e| e.to_string())?;
        if m[0] != 5 || m[1] == 0xff {
            return Err("socks: no acceptable auth method".into());
        }
        if m[1] == 2 {
            let mut auth = Vec::with_capacity(3 + ub.len() * 2);
            auth.push(0x01);
            auth.push(ub.len() as u8);
            auth.extend_from_slice(ub);
            auth.push(ub.len() as u8);
            auth.extend_from_slice(ub);
            s.write_all(&auth).await.map_err(|e| e.to_string())?;
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar).await.map_err(|e| e.to_string())?;
            if ar[1] != 0 {
                return Err("socks: auth failed".into());
            }
        }
        let hb = host.as_bytes();
        let mut req = Vec::with_capacity(7 + hb.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
        req.extend_from_slice(hb);
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await.map_err(|e| e.to_string())?;

        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
        if hdr[1] != 0 {
            return Err(format!("socks: connect failed ({})", hdr[1]));
        }
        let skip = match hdr[3] {
            1 => 4usize,
            4 => 16usize,
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).await.map_err(|e| e.to_string())?;
                l[0] as usize
            }
            _ => return Err("socks: bad atyp".into()),
        };
        let mut rest = vec![0u8; skip + 2];
        s.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
        s
    } else {
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            TcpStream::connect((host, port)),
        )
        .await
        .map_err(|_| "tcp connect timeout".to_string())?
        .map_err(|e| format!("tcp connect: {e}"))?
    };

    let _ = tcp.set_nodelay(true);

    if cfg.tls {
        let connector = TlsConnector::from(tls_client_config());
        let sni = tls_sni_for(host, &cfg.tls_sni);
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("tls handshake: {e}"))?;
        Ok(Box::new(tls_stream))
    } else {
        Ok(Box::new(tcp))
    }
}

async fn hs_send(s: &mut Box<dyn AsyncStream>, m: &[u8]) -> Result<(), String> {
    let len = (m.len() as u16).to_be_bytes();
    s.write_all(&len).await.map_err(|e| e.to_string())?;
    s.write_all(m).await.map_err(|e| e.to_string())?;
    s.flush().await.map_err(|e| e.to_string())
}

async fn hs_recv(s: &mut Box<dyn AsyncStream>) -> Result<Vec<u8>, String> {
    let mut len_b = [0u8; 2];
    s.read_exact(&mut len_b).await.map_err(|e| e.to_string())?;
    let n = u16::from_be_bytes(len_b) as usize;
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    Ok(buf)
}

pub struct Secure {
    stream: Box<dyn AsyncStream>,
    scs: CipherState,
    rcs: CipherState,
    obfs: bool,
    pub remote_static: [u8; 32],
}

impl Secure {
    async fn send_raw(&mut self, buf: &[u8]) -> Result<(), String> {
        for chunk in buf.chunks(REC) {
            let mut plain = chunk.to_vec();
            if self.obfs {
                let rem = plain.len() % PAD;
                if rem != 0 {
                    let pad_len = PAD - rem;
                    let old_len = plain.len();
                    plain.resize(old_len + pad_len, 0);
                    OsRng.fill_bytes(&mut plain[old_len..]);
                }
            }
            let ct = self
                .scs
                .encrypt(&plain, &[])
                .map_err(|e: NoiseError| e.to_string())?;
            let len = (ct.len() as u16).to_be_bytes();
            self.stream.write_all(&len).await.map_err(|e| e.to_string())?;
            self.stream.write_all(&ct).await.map_err(|e| e.to_string())?;
        }
        self.stream.flush().await.map_err(|e| e.to_string())
    }

    pub async fn send(&mut self, obj: &Value) -> Result<(), String> {
        let data = serde_json::to_vec(obj).map_err(|e| e.to_string())?;
        if data.len() > MAX_FRAME {
            return Err("frame too large".into());
        }
        let mut buf = Vec::with_capacity(4 + data.len());
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(&data);
        self.send_raw(&buf).await
    }

    async fn rec(&mut self) -> Result<Vec<u8>, String> {
        let mut len_b = [0u8; 2];
        self.stream
            .read_exact(&mut len_b)
            .await
            .map_err(|e| e.to_string())?;
        let n = u16::from_be_bytes(len_b) as usize;
        let mut ct = vec![0u8; n];
        self.stream
            .read_exact(&mut ct)
            .await
            .map_err(|e| e.to_string())?;
        self.rcs
            .decrypt(&ct, &[])
            .map_err(|e: NoiseError| e.to_string())
    }

    pub async fn recv(&mut self) -> Result<Value, String> {
        let mut buf = self.rec().await?;
        while buf.len() < 4 {
            buf.extend_from_slice(&self.rec().await?);
        }
        let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if n > MAX_FRAME {
            return Err("frame too large".into());
        }
        let mut body = buf[4..].to_vec();
        while body.len() < n {
            body.extend_from_slice(&self.rec().await?);
        }
        if !self.obfs && body.len() != n {
            return Err("trailing bytes".into());
        }
        serde_json::from_slice(&body[..n]).map_err(|e| e.to_string())
    }
}

pub async fn connect(
    host: &str,
    port: u16,
    pin: Option<&str>,
    cfg: &WireConfig,
    timeout_secs: u64,
) -> Result<Secure, String> {
    let fut = async {
        let mut stream = open_transport(host, port, cfg).await?;
        if cfg.obfs {
            stream = Box::new(ObfsStream::handshake(stream).await?);
        }
        let static_key = StaticSecret::random_from_rng(OsRng);
        let mut hs = XX::new(true, static_key, &[]);
        let m1 = hs.write1(&[]).map_err(|e| e.to_string())?;
        hs_send(&mut stream, &m1).await?;
        let m2 = hs_recv(&mut stream).await?;
        hs.read2(&m2).map_err(|e| e.to_string())?;
        let rs = hs.rs.ok_or_else(|| "missing server static".to_string())?;
        if let Some(p) = pin {
            if !p.is_empty() && hex::encode(rs) != p.to_lowercase() {
                return Err("server key does not match pinned key".into());
            }
        }
        let m3 = hs.write3(&[]).map_err(|e| e.to_string())?;
        hs_send(&mut stream, &m3).await?;
        let (scs, rcs) = hs.split();
        Ok(Secure {
            stream,
            scs,
            rcs,
            obfs: cfg.obfs,
            remote_static: rs,
        })
    };

    timeout(Duration::from_secs(timeout_secs), fut)
        .await
        .map_err(|_| "connection timed out".to_string())?
}

type PoolKey = (String, u16, String, bool, bool);
const POOL_MAX_IDLE: Duration = Duration::from_secs(20);
const POOL_MAX_CONNS: usize = 16;

static CONN_POOL: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<PoolKey, (Secure, std::time::Instant)>>> =
    std::sync::OnceLock::new();

fn conn_pool() -> &'static tokio::sync::Mutex<std::collections::HashMap<PoolKey, (Secure, std::time::Instant)>> {
    CONN_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

pub async fn request(
    host: &str,
    port: u16,
    pin: Option<&str>,
    obj: &Value,
    cfg: &WireConfig,
    timeout_secs: u64,
) -> Result<Value, String> {
    let can_pool = cfg.proxy.is_none();
    let pkey: PoolKey = (
        host.to_string(),
        port,
        pin.unwrap_or("").to_ascii_lowercase(),
        cfg.obfs,
        cfg.tls,
    );

    if can_pool {
        let pooled = {
            let mut map = conn_pool().lock().await;
            map.retain(|_, (_, ts)| ts.elapsed() < POOL_MAX_IDLE);
            map.remove(&pkey).map(|(s, _)| s)
        };
        if let Some(mut c) = pooled {
            let res = timeout(Duration::from_secs(timeout_secs), async {
                c.send(obj).await?;
                c.recv().await
            })
            .await;
            if let Ok(Ok(val)) = res {
                let mut map = conn_pool().lock().await;
                if map.len() < POOL_MAX_CONNS {
                    map.insert(pkey, (c, std::time::Instant::now()));
                }
                return Ok(val);
            }
            // Stale/EOF pooled connection: drop cleanly and fall through to 1 fresh retry.
        }
    }

    let mut c = connect(host, port, pin, cfg, timeout_secs).await?;
    let val = timeout(Duration::from_secs(timeout_secs), async {
        c.send(obj).await?;
        c.recv().await
    })
    .await
    .map_err(|_| "request timed out".to_string())??;

    if can_pool {
        let mut map = conn_pool().lock().await;
        if map.len() >= POOL_MAX_CONNS {
            map.retain(|_, (_, ts)| ts.elapsed() < POOL_MAX_IDLE);
        }
        if map.len() < POOL_MAX_CONNS {
            map.insert(pkey, (c, std::time::Instant::now()));
        }
    }
    Ok(val)
}

/// Pre-warm a single authenticated Noise XX connection into the pool.
/// Caller must only invoke this in `tracker_first` mode (never `relays_only`).
pub async fn prewarm(
    host: &str,
    port: u16,
    pin: Option<&str>,
    cfg: &WireConfig,
    timeout_secs: u64,
) {
    if cfg.proxy.is_some() {
        return;
    }
    let pkey: PoolKey = (
        host.to_string(),
        port,
        pin.unwrap_or("").to_ascii_lowercase(),
        cfg.obfs,
        cfg.tls,
    );
    {
        let mut map = conn_pool().lock().await;
        map.retain(|_, (_, ts)| ts.elapsed() < POOL_MAX_IDLE);
        if map.contains_key(&pkey) {
            return;
        }
    }
    if let Ok(c) = connect(host, port, pin, cfg, timeout_secs).await {
        let mut map = conn_pool().lock().await;
        if map.len() >= POOL_MAX_CONNS {
            map.retain(|_, (_, ts)| ts.elapsed() < POOL_MAX_IDLE);
        }
        if map.len() < POOL_MAX_CONNS {
            map.insert(pkey, (c, std::time::Instant::now()));
        }
    }
}
