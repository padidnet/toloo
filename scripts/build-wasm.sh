#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

mkdir -p web/src/generated
cargo build \
  --locked \
  --release \
  --lib \
  --target wasm32-unknown-unknown \
  --no-default-features \
  --features wasm

wasm-bindgen \
  --target web \
  --no-typescript \
  --out-dir web/src/generated \
  --out-name toloo_wasm \
  target/wasm32-unknown-unknown/release/toloo.wasm

echo "WASM bridge generated at web/src/generated/toloo_wasm.js"
