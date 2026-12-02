#!/usr/bin/env bash
# Builds the browser calculator into crates/sec-web/www/pkg (git-ignored). Needs the wasm32-unknown-unknown target and wasm-bindgen-cli
# (`rustup target add wasm32-unknown-unknown`, `cargo install wasm-bindgen-cli --version 0.2.130 --locked`; the CLI must match the library).
# Then serve crates/sec-web/www over HTTP, for example:  python3 -m http.server -d crates/sec-web/www 8000
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build -p sec-web --target wasm32-unknown-unknown --release
wasm-bindgen --target web --no-typescript --out-dir crates/sec-web/www/pkg target/wasm32-unknown-unknown/release/sec_web.wasm
ls -l crates/sec-web/www/pkg
