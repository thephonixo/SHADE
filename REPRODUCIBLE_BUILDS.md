# Reproducible Builds & Checksum Verification

S.H.A.D.E builds cleanly from source with pure-Rust dependencies (`ring` + `webpki-roots`, zero CMake/NASM). Use `--locked --release` so Cargo enforces the exact dependency graph from `Cargo.lock`.

## Desktop Client (`rust-client/`)

### Linux / macOS
```bash
cd rust-client
cargo build --locked --release
sha256sum target/release/shade-desktop
```

### Windows (PowerShell)
```powershell
cd rust-client
cargo build --locked --release
Get-FileHash target\release\shade-desktop.exe -Algorithm SHA256
```

## Tracker (`rust-tracker/`)

### Linux / macOS
```bash
cd rust-tracker
cargo build --locked --release
sha256sum target/release/shade-tracker
```

### Windows (PowerShell)
```powershell
cd rust-tracker
cargo build --locked --release
Get-FileHash target\release\shade-tracker.exe -Algorithm SHA256
```

## Publishing Release Checksums
When tagging a release on GitHub, publish the output of `sha256sum` / `Get-FileHash` alongside the compiled binary so users can verify their local build matches the release asset.

Note: Byte-for-byte identical binaries across different OS/toolchain versions require matching the exact `rustc --version` (`cargo --version`) used to build the release.
