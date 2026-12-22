#!/usr/bin/env bash
set -euo pipefail
model="${1:-${ORION_LFM_GGUF_PATH:-}}"
expected="${ORION_LFM_GGUF_SHA256:-}"
if [[ -z "$model" || ! -f "$model" ]]; then
  echo "Supply the tested converted model path via argument or ORION_LFM_GGUF_PATH." >&2
  exit 2
fi
name="$(basename "$model" | tr '[:upper:]' '[:lower:]')"
if [[ "$name" != *"lfm2.5-1.2b-thinking"* || ( "$name" != *"-be"* && "$name" != *".be."* ) ]]; then
  echo "Only a Big-Endian LFM2.5-1.2B-Thinking artifact is accepted; renaming is not conversion." >&2
  exit 2
fi
magic="$(head -c 4 "$model")"
if [[ "$magic" != "GGUF" ]]; then
  echo "Model does not have GGUF magic." >&2
  exit 2
fi
version_bytes="$(od -An -tx1 -j4 -N4 "$model" | tr -d '[:space:]')"
case "$version_bytes" in
  00000001|00000002|00000003) ;;
  *) echo "GGUF header is not a supported big-endian version 1–3." >&2; exit 2 ;;
esac
if [[ ! "$expected" =~ ^[[:xdigit:]]{64}$ ]]; then
  echo "Set ORION_LFM_GGUF_SHA256 to the tested artifact's 64-digit SHA-256." >&2
  exit 2
fi
actual="$(sha256sum "$model" | awk '{print $1}')"
if [[ "${actual,,}" != "${expected,,}" ]]; then
  echo "Digest mismatch: expected $expected, got $actual" >&2
  exit 1
fi
file "$model"
printf 'Pinned GGUF SHA-256 verified: %s\n' "$actual"
printf 'Hash verification does not establish model loadability, accuracy, memory, or speed.\n'
