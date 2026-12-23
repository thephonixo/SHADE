# Security Policy

## Project Status

S.H.A.D.E (`v48.0`) is **alpha software** and has **not** been independently audited by a third-party cryptography firm. Do not rely on it for life-critical, journalistic, or high-stakes operational security.

## Design Notes

- End-to-end encryption primitives are implemented using RustCrypto crates (`x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `scrypt`).
- Media stored locally is encrypted at rest (`*.shdm` ChaCha20-Poly1305 containers) using an HKDF-derived vault key held only in memory while unlocked.
- Raw user IDs are kept internal to core routing/crypto modules and hidden from user-facing UI views.
- Both Cloudflare Worker tracker editions (`worker.js` and `worker_dashboard.js`) act as blind zero-metadata relays and do not read, store, or log client IPs, `User-Agent` headers, or per-user request logs.

## Reporting a Vulnerability

Please do **not** open public GitHub issues containing active exploits or sensitive proof-of-concept details. Report security issues responsibly via:

- **GitHub**: https://github.com/thephonixo/SHADE (private advisory / repository contact)
- **X (Twitter)**: https://x.com/thephonixo

Please include:
1. Affected component (`rust-client`, `rust-tracker`, `cloudflare-worker`, or Python tracker).
2. Version and OS.
3. Minimal reproduction steps and potential impact.

Thank you for helping improve S.H.A.D.E responsibly.
