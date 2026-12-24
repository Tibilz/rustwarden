#!/usr/bin/env bash
# Baut die Chrome-Variante (auch für Edge/Brave/Vivaldi) nach dist/chrome und dist/rustwarden-chrome.zip.
#   ./build-chrome.sh            WASM-Kern neu bauen und Erweiterung zusammenstellen
#   ./build-chrome.sh --no-wasm  vorhandenes extension/wasm verwenden
# Laden: chrome://extensions → Entwicklermodus → „Entpackte Erweiterung laden“ → dist/chrome
set -euo pipefail
cd "$(dirname "$0")"
OUT=dist/chrome

if [[ "${1:-}" != "--no-wasm" || ! -f extension/wasm/rw_core_bg.wasm ]]; then
  echo "==> Rust-Kern testen"
  (cd core && cargo test --release --quiet)
  echo "==> WASM bauen"
  export RUSTFLAGS="--remap-path-prefix=$HOME=~ --remap-path-prefix=$PWD=."
  (cd core && wasm-pack build --release --target no-modules --no-typescript --out-dir ../extension/wasm)
  rm -f extension/wasm/package.json extension/wasm/.gitignore extension/wasm/README.md
fi

echo "==> Chrome-Erweiterung zusammenstellen"
rm -rf $OUT
mkdir -p $OUT
cp -R extension/. $OUT/
cp chrome/compat.js chrome/offscreen.html chrome/offscreen.js $OUT/
node chrome/manifest.js $OUT
find $OUT -name .DS_Store -delete
rm -f dist/rustwarden-chrome.zip
(cd $OUT && zip -qr -X ../rustwarden-chrome.zip .)
echo "==> Fertig: $OUT (entpackt laden) bzw. dist/rustwarden-chrome.zip"
