//! Framing + transport: Obfs XOR wrap (optional) -> Noise XX handshake -> encrypted records.
//! Supports both server-side accept() and client-side connect()/request() for proxy & probe.
//! Byte-for-byte compatible with shade/wire.py.

use crate::noise::{CipherState, NoiseError, XX};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};

pub const MAX_FRAME: usize = 1 << 20;
const REC: usize = 65535 - 16;
const PAD: usize = 64;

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
        h.update(block_idx.to_be_bytes());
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
    async fn handshake(mut inner: Box<dyn AsyncStream>, initiator: bool) -> Result<Self, String> {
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

        let mut h_ir = Sha256::new();
        h_ir.update(shared);
        h_ir.update(b"obfs-i->r");
        let ir: [u8; 32] = h_ir.finalize().into();

        let mut h_ri = Sha256::new();
        h_ri.update(shared);
        h_ri.update(b"obfs-r->i");
        let ri: [u8; 32] = h_ri.finalize().into();

        let (send_seed, recv_seed) = if initiator { (ir, ri) } else { (ri, ir) };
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

/// Server-side Noise XX handshake accept (matches shade/wire.py::accept).
pub async fn accept(
    tcp: TcpStream,
    static_key: StaticSecret,
    obfs: bool,
    timeout_secs: u64,
) -> Result<Secure, String> {
    let _ = tcp.set_nodelay(true);
    let fut = async {
        let mut stream: Box<dyn AsyncStream> = Box::new(tcp);
        if obfs {
            stream = Box::new(ObfsStream::handshake(stream, false).await?);
        }
        let mut hs = XX::new(false, static_key, &[]);
        let m1 = hs_recv(&mut stream).await?;
        hs.read1(&m1).map_err(|e| e.to_string())?;
        let m2 = hs.write2(&[]).map_err(|e| e.to_string())?;
        hs_send(&mut stream, &m2).await?;
        let m3 = hs_recv(&mut stream).await?;
        hs.read3(&m3).map_err(|e| e.to_string())?;
        let rs = hs.rs.ok_or_else(|| "missing client static".to_string())?;
        let (scs, rcs) = hs.split();
        Ok(Secure {
            stream,
            scs,
            rcs,
            obfs,
            remote_static: rs,
        })
    };
    timeout(Duration::from_secs(timeout_secs), fut)
        .await
        .map_err(|_| "handshake timed out".to_string())?
}

/// Client-side Noise XX connect (used by probe/join connect-back and proxy forwarding).
pub async fn connect(
    host: &str,
    port: u16,
    pin: Option<&str>,
    obfs: bool,
    timeout_secs: u64,
) -> Result<Secure, String> {
    let fut = async {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("tcp connect: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let mut stream: Box<dyn AsyncStream> = Box::new(tcp);
        if obfs {
            stream = Box::new(ObfsStream::handshake(stream, true).await?);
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
            obfs,
            remote_static: rs,
        })
    };
    timeout(Duration::from_secs(timeout_secs), fut)
        .await
        .map_err(|_| "connection timed out".to_string())?
}

pub async fn request(
    host: &str,
    port: u16,
    pin: Option<&str>,
    obj: &Value,
    obfs: bool,
    timeout_secs: u64,
) -> Result<Value, String> {
    let mut c = connect(host, port, pin, obfs, timeout_secs).await?;
    timeout(Duration::from_secs(timeout_secs), async {
        c.send(obj).await?;
        c.recv().await
    })
    .await
    .map_err(|_| "request timed out".to_string())?
}
