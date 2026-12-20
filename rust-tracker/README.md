# S.H.A.D.E Pure-Rust Tracker (`shade-tracker`)

A standalone, wire-compatible pure-Rust tracker & relay server matching `shade/server.py`, `shade/wire.py`, `shade/noise.py`, `shade/onion.py`, and the local admin panel in `shade/panel.py`. The original Python tracker (`run_tracker.py` + `shade/server.py`) remains completely untouched so you can run either one.

## Build

```bash
cd rust-tracker
cargo build --release
```

The binary is built at `target/release/shade-tracker` (or `target\release\shade-tracker.exe` on Windows). It uses the same crate versions as `rust-client/Cargo.toml` with zero C-library or web-framework dependencies.

## Run

### 1. Default (without admin web panel)

The admin web panel is **strictly opt-in** and stays off unless you pass `--panel` or `-panel`:

```bash
./target/release/shade-tracker \
  --host 0.0.0.0 \
  --port 9000 \
  --public-host YOUR_PUBLIC_IP_OR_DOMAIN \
  --data-dir .shade_tracker
```

On startup it persists its X25519 identity keypair in `<data-dir>/tracker_state.json` and prints the exact tracker line to paste into `default_tracker.txt`:

```text
tracker code (put it in default_tracker.txt):
  YOUR_PUBLIC_IP_OR_DOMAIN:9000#<64-hex-pubkey>
```

### 2. With the opt-in admin web panel

Pass `-panel` or `--panel` to launch the local dark Obsidian admin dashboard (binds `127.0.0.1:7788` by default):

```bash
./target/release/shade-tracker \
  --host 0.0.0.0 \
  --port 9000 \
  --public-host YOUR_PUBLIC_IP_OR_DOMAIN \
  --data-dir .shade_tracker \
  --panel
```

If you don't pass `--panel-token` / `--admin-pass` (or set `SHADE_ADMIN_PASS`), a random 32-hex access token is generated and printed in the terminal on startup.

Custom panel host, port, and token:

```bash
./target/release/shade-tracker \
  --host 0.0.0.0 \
  --port 9000 \
  --public-host YOUR_PUBLIC_IP_OR_DOMAIN \
  --panel \
  --panel-host 127.0.0.1 \
  --panel-port 7788 \
  --panel-token YOUR_SECRET_TOKEN
```

On a headless VPS, keep `--panel-host 127.0.0.1` and forward the port over SSH:

```bash
ssh -L 7788:127.0.0.1:7788 user@your-vps
```

### Common tracker flags

- `--host <IP>` — Bind address (default `0.0.0.0`)
- `--port <PORT>` — Listen port (default `9000`)
- `--public-host <HOST>` — Public IP/domain printed in the tracker code
- `--directory-only` — Only serve peer/bridge discovery (no mail/chunk storage)
- `--chan-store` — Keep channel storage enabled even with `--directory-only`
- `--data-dir <PATH>` — Persistent identity directory (default `.shade_tracker`)
- `--seeds <LIST>` — Comma-separated `host:port#64hexkey` initial peers
- `--peer-ttl <SECS>` — Peer lifetime in seconds (default `86400`)
- `--invite-only <CODE>` / `--invite-only-strict` / `--invite-relays` — Invite-gated bridge/relay lists
- `--pow <BITS>` — Proof-of-work difficulty (`0..=32`) for listing relays/bridges
- `--obfs` — Enable XOR obfuscation envelope (must match clients)
- `--allow-private-proxy` — Allow proxy forwarding to private/loopback IPs for LAN tests

### Python tracker (unchanged alternative)

```bash
python run_tracker.py --host 0.0.0.0 --port 9000 --public-host YOUR_PUBLIC_IP_OR_DOMAIN
```

## Admin Panel Capabilities

- Tracker code (`host:port#64hexkey`) with hide/show & copy buttons
- Mode badges (`storing` / `directory-only`, `chan_store`, `obfs`, `pow`, `invite-only`)
- Live counters: peers, bridges, NAT relays, mail boxes/blobs, chunks, channels/posts, proxy requests, connections, total requests, rate-limited requests, RAM bar, uptime
- Live switches (`pex`, `mail`, `chunks`, `chans`, `nat_relay`, `punch`) and tunable limits (`peer_ttl`, `max_store_mb`, `rate`, `write_rate`)
- Safe admin actions: **Prune Now** (expired mail/chunks/peers/NAT/nonces), **Rotate Invite Code** (when `--invite-only` is enabled), RAM flush buttons, and auto-refresh toggle
- Peer table (address, type, truncated pubkey, last seen) and channel summary table (truncated ID, post count, meta flag, rotations, bytes) — never exposes private keys or decrypted content
- Security: `127.0.0.1` default bind, constant-time token auth, `HttpOnly; SameSite=Strict` session cookie, Host/Origin CSRF validation, strict CSP

## Supported Wire Operations

- `ping`, `whoami`, `peers`, `probe`, `join`
- `put`, `fetch` (Ed25519 signature verified over `fetch|{box}|{ts}|{nonce}` with 60s skew & 120s replay cache)
- `put_chunk`, `get_chunk` (SHA-256 content-addressed with TTL sweep)
- `chan_put`, `chan_meta`, `chan_get` (first-writer-wins meta, owner updates, signed key-rotation chain, bounded ring buffer)
- `proxy` (depth cap `2`, self-loop guard returning `{"ok": false, "err": "loop"}`, private-IP guard)
- `onion` (X25519 + HKDF-SHA256 + ChaCha20-Poly1305 sealed request/response)
- `punch`, `relay_work`, `relay_req`, `relay_resp`, `relay_result` (NAT relay brokering)
- Periodic background pruning every 600s for expired mail, chunks, nonces, peers, and NAT state

> **Default-ON Admin Panel (v47.1):** Running `shade-tracker` with no flags automatically starts the local admin web panel on `http://127.0.0.1:7788` with an auto-generated access token (or `--panel-token` / `--admin-pass` / `SHADE_ADMIN_PASS`). Pass `--no-panel` to disable it.
