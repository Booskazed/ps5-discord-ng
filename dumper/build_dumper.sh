#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$ROOT/out"
mkdir -p "$OUT"

export PS5_PAYLOAD_SDK="${PS5_PAYLOAD_SDK:-$HOME/ps5-payload-sdk}"
CC="$PS5_PAYLOAD_SDK/bin/prospero-clang"

"$CC" -Wall -Wextra -O2 "$HERE/ps5_discord_dump.c" -lkernel -o "$OUT/ps5-discord-dump.elf"
ls -la "$OUT/ps5-discord-dump.elf"
