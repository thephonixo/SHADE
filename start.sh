#!/bin/sh
cd "$(dirname "$0")"
if [ -x "rust-client/target/release/shade-desktop" ]; then
  exec "./rust-client/target/release/shade-desktop"
fi
cd rust-client && exec cargo run --release
