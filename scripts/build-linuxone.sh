#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "$(uname -m)" != "s390x" ]]; then
  echo "Build must run natively on IBM LinuxOne (uname -m = s390x)." >&2
  exit 2
fi
if ! lscpu 2>/dev/null | grep -qi 'Byte Order:.*Big Endian'; then
  echo "LinuxOne fallback requires a confirmed Big-Endian host." >&2
  exit 2
fi
if ! rustc --version | grep -Eq '1\.94([.]|$)'; then
  echo "Install the project's supported Rust 1.94 toolchain before building." >&2
  rustc --version >&2 || true
  exit 2
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/build/target}"
cargo build --release --manifest-path "$ROOT/core/Cargo.toml"
install -D -m 0755 "$CARGO_TARGET_DIR/release/orion-linuxone-core" \
  "${ORION_INSTALL_BIN:-$ROOT/build/orion-linuxone-core}"
echo "Built LinuxOne core at ${ORION_INSTALL_BIN:-$ROOT/build/orion-linuxone-core}"
echo "This is a local build only; no service was installed or started."
