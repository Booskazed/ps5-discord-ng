#!/usr/bin/env bash
set -euo pipefail
export PS5_PAYLOAD_SDK="${PS5_PAYLOAD_SDK:-$HOME/ps5-payload-sdk}"
export LLVM_CONFIG="${LLVM_CONFIG:-$HOME/bin/llvm-config}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$ROOT_DIR/out"
mkdir -p "$OUT_DIR"

"$PS5_PAYLOAD_SDK/bin/prospero-clang" \
  -O2 -Wall -Wextra \
  "$SCRIPT_DIR/avcap2_probe.c" \
  -o "$OUT_DIR/avcap2-probe.elf"

ls -la "$OUT_DIR/avcap2-probe.elf"
echo "OK -> out/avcap2-probe.elf"
