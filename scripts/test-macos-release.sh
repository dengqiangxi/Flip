#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p scripts src-tauri src
cp "$root/scripts/build-macos-release.sh" "$root/scripts/install-macos-app.sh" scripts/
cp "$root/src-tauri/tauri.conf.json" src-tauri/
export CARGO_TARGET_DIR="$work/target"
cat > Cargo.toml <<'TOML'
[package]
name = "flip"
version = "0.0.0"
edition = "2021"
[profile.release]
strip = "symbols"
TOML
cat > src/main.rs <<'RS'
#[inline(never)]
fn flip_strip_probe(x: i32) -> i32 { x + 1 }
fn main() { assert_eq!(flip_strip_probe(std::hint::black_box(41)), 42); }
RS

verify_package() {
  bash scripts/build-macos-release.sh --skip-frontend --identity - "$@"
  local app=dist-release/Flip.app
  local binary="$app/Contents/MacOS/Flip"
  nm -a target/release/flip > input.symbols
  grep -Fq flip_strip_probe input.symbols || { echo "Expected unstripped Cargo output" >&2; exit 1; }
  nm -a "$binary" > app.symbols
  if grep -Fq flip_strip_probe app.symbols; then
    echo "Unstripped local symbol found in the signed bundle" >&2
    exit 1
  fi
  codesign --verify --deep --strict "$app"
  "$binary"
}

verify_package
verify_package --skip-cargo


# A failed final move must restore the original app, without touching /Applications.
mkdir -p applications bin
bash scripts/install-macos-app.sh dist-release/Flip.app applications
old_inode="$(stat -f %i applications/Flip.app)"
cat >bin/mv <<'SH'
#!/bin/bash
if [[ "$1" == */new.app ]]; then exit 79; fi
exec /bin/mv "$@"
SH
chmod +x bin/mv
if PATH="$work/bin:$PATH" bash scripts/install-macos-app.sh dist-release/Flip.app applications; then
  echo 'Expected simulated install failure' >&2
  exit 1
fi
[[ "$(stat -f %i applications/Flip.app)" == "$old_inode" ]]
codesign --verify --deep --strict applications/Flip.app
bash scripts/install-macos-app.sh dist-release/Flip.app applications
[[ "$(stat -f %i applications/Flip.app)" != "$old_inode" ]]
