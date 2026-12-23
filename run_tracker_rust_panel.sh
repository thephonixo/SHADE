#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
BIN="./rust-tracker/target/release/shade-tracker"

if [[ ! -x "$BIN" ]]; then
  echo "[S.H.A.D.E] Building rust-tracker (release)..."
  (cd rust-tracker && cargo build --release)
fi

read -r -p "Public IP or domain [default: 127.0.0.1]: " INPUT_HOST || true
PUBLIC_HOST="${INPUT_HOST:-127.0.0.1}"

echo
echo "Starting S.H.A.D.E pure-Rust tracker WITH opt-in admin panel (127.0.0.1:7788)..."
"$BIN" --host 0.0.0.0 --port 9000 --public-host "$PUBLIC_HOST" --data-dir .shade_tracker --panel
echo
read -r -p "Press Enter to exit..." _ || true
