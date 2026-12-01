#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$ROOT/out"
mkdir -p "$OUT"

export PS5_PAYLOAD_SDK="${PS5_PAYLOAD_SDK:-$HOME/ps5-payload-sdk}"
export LLVM_CONFIG="${LLVM_CONFIG:-$HOME/bin/llvm-config}"
CC="$PS5_PAYLOAD_SDK/bin/prospero-clang"

bash "$ROOT/caves/build_caves.sh"
"$CC" -Wall -Wextra -O2 -I"$HERE" -o "$OUT/ps5-discord-ng.elf" \
    "$HERE/main.c" "$HERE/libressl_dyn.c" "$HERE/vault.c" \
    "$HERE/remote_auth.c" "$HERE/qr_svg.c" "$HERE/setup_http.c" "$HERE/presence.c" \
    -lpthread -lkernel_sys
echo "OK -> out/ps5-discord-ng.elf ($(stat -c %s "$OUT/ps5-discord-ng.elf") bytes)"
