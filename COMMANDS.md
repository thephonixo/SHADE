# S.H.A.D.E — Quick Commands Sheet

Ready-to-copy commands for building and running the pure-Rust tracker (`rust-tracker/`), the Python tracker (`run_tracker.py`), and the pure-Rust desktop client (`rust-client/`).

---

> **v47.1 Update:** `shade-tracker` now enables the local admin web panel **by default** on `http://127.0.0.1:7788` (printing the auto-generated 32-hex token on startup). Pass `--no-panel` (or `-no-panel`) to run headless without the web panel.

## 1. Pure-Rust Tracker (`rust-tracker/`)

### Build once
```bash
cd rust-tracker
cargo build --release
```
*(Output binary: `rust-tracker/target/release/shade-tracker` on Linux/macOS, `rust-tracker\target\release\shade-tracker.exe` on Windows.)*

### Run WITHOUT admin web panel (default)
```bash
./rust-tracker/target/release/shade-tracker \
  --host 0.0.0.0 \
  --port 9000 \
  --public-host YOUR_IP_OR_DOMAIN \
  --data-dir .shade_tracker
```
Windows (PowerShell / CMD):
```bat
rust-tracker\target\release\shade-tracker.exe --host 0.0.0.0 --port 9000 --public-host YOUR_IP_OR_DOMAIN --data-dir .shade_tracker
```

### Run WITH opt-in admin panel (auto-generated token printed on startup)
```bash
./rust-tracker/target/release/shade-tracker \
  --host 0.0.0.0 \
  --port 9000 \
  --public-host YOUR_IP_OR_DOMAIN \
  --data-dir .shade_tracker \
  --panel
```
Windows:
```bat
rust-tracker\target\release\shade-tracker.exe --host 0.0.0.0 --port 9000 --public-host YOUR_IP_OR_DOMAIN --data-dir .shade_tracker --panel
```

### Run WITH custom `--panel-host`, `--panel-port`, and `--panel-token`
```bash
./rust-tracker/target/release/shade-tracker \
  --host 0.0.0.0 \
  --port 9000 \
  --public-host YOUR_IP_OR_DOMAIN \
  --data-dir .shade_tracker \
  --panel \
  --panel-host 127.0.0.1 \
  --panel-port 7788 \
  --panel-token YOUR_SECRET_TOKEN
```
Windows:
```bat
rust-tracker\target\release\shade-tracker.exe --host 0.0.0.0 --port 9000 --public-host YOUR_IP_OR_DOMAIN --data-dir .shade_tracker --panel --panel-host 127.0.0.1 --panel-port 7788 --panel-token YOUR_SECRET_TOKEN
```

### SSH tunnel for headless VPS panel access
```bash
ssh -L 7788:127.0.0.1:7788 user@your-vps
```
Then open `http://127.0.0.1:7788/` in your local browser.

### One-click launcher scripts (in project root)
- **Windows:** `run_tracker_rust.bat` (no panel) | `run_tracker_rust_panel.bat` (with panel)
- **Linux/macOS:** `./run_tracker_rust.sh` (no panel) | `./run_tracker_rust_panel.sh` (with panel)

---

## 2. Python Tracker (`run_tracker.py` — unchanged)

### Run WITH admin panel (Python default)
```bash
python run_tracker.py --host 0.0.0.0 --port 7777 --public-host YOUR_IP_OR_DOMAIN -panel
```

### Run WITHOUT admin panel
```bash
python run_tracker.py --host 0.0.0.0 --port 7777 --public-host YOUR_IP_OR_DOMAIN --no-panel
```

---

## 3. Pure-Rust Desktop Client (`rust-client/`)

### Build & run
```bash
cd rust-client
cargo build --release
```

Run the compiled binary:
- **Linux/macOS:** `./rust-client/target/release/shade-desktop`
- **Windows:** `rust-client\target\release\shade-desktop.exe`

*(Quick dev run: `cd rust-client && cargo run --release`)*
