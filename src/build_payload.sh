#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$ROOT/out"
STREAM="$ROOT/stream"
PREFIX="${DAVE_PREFIX:-$HOME/dave-ps5-test/prefix}"
BUILD="/tmp/ps5-discord-ng-build"

rm -rf "$BUILD"
mkdir -p "$OUT" "$BUILD"

export PS5_PAYLOAD_SDK="${PS5_PAYLOAD_SDK:-$HOME/ps5-payload-sdk}"
export LLVM_CONFIG="${LLVM_CONFIG:-$HOME/bin/llvm-config}"
export PATH="$PS5_PAYLOAD_SDK/bin:$PATH"

CC="$PS5_PAYLOAD_SDK/bin/prospero-clang"
CXX="$PS5_PAYLOAD_SDK/bin/prospero-clang++"

bash "$ROOT/caves/build_caves.sh"
bash "$ROOT/web/embed.sh"

GIT_SHA="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo dev)"
CFLAGS="-Wall -Wextra -O2 -DDNG_GIT_SHA=\"$GIT_SHA\" -I$HERE -I$STREAM -I$PREFIX/include"
CXXFLAGS="-Wall -Wextra -O2 -std=c++17 -DDNG_GIT_SHA=\"$GIT_SHA\" -I$HERE -I$STREAM -I$PREFIX/include"

OBJS=()

for f in main libressl_dyn vault remote_auth qr_svg setup_http presence hbc_patch hermes_ui syslog_pump kmem_lock; do
    "$CC" $CFLAGS -c "$HERE/$f.c" -o "$BUILD/$f.o"
    OBJS+=("$BUILD/$f.o")
done

for f in stream_log stream_avcap stream_ws stream_dave stream_rtp stream_http discord_ident; do
    "$CC" $CFLAGS -c "$STREAM/$f.c" -o "$BUILD/$f.o"
    OBJS+=("$BUILD/$f.o")
done

"$CXX" $CXXFLAGS -c "$STREAM/stream_gw.cpp" -o "$BUILD/stream_gw.o"
OBJS+=("$BUILD/stream_gw.o")

# Route every SDK kernel read/write entry point through kmem_lock.c (see kmem_lock.h).
KMEM_WRAP=""
for s in mdbg_copyout kernel_proc_copyin kernel_get_vmem_protection kernel_set_vmem_protection \
         kernel_mprotect kernel_dynlib_handle kernel_dynlib_resolve kernel_dynlib_mapbase_addr \
         kernel_get_fw_version kernel_get_ucred_authid kernel_set_ucred_authid \
         kernel_get_ucred_caps kernel_set_ucred_caps; do
    KMEM_WRAP="$KMEM_WRAP -Wl,--wrap=$s"
done

"$CXX" "${OBJS[@]}" $KMEM_WRAP \
    "$PREFIX/lib/libdave.a" \
    "$PREFIX/lib/libmlspp.a" \
    "$PREFIX/lib/libhpke.a" \
    "$PREFIX/lib/libbytes.a" \
    "$PREFIX/lib/libtls_syntax.a" \
    "$PREFIX/lib/libopus.a" \
    "$PREFIX/lib/libssl.a" \
    "$PREFIX/lib/libcrypto.a" \
    -lpthread -lkernel_sys \
    -o "$OUT/ps5-discord-ng.elf"

strip --strip-debug "$OUT/ps5-discord-ng.elf"
echo "OK -> out/ps5-discord-ng.elf ($(stat -c %s "$OUT/ps5-discord-ng.elf") bytes)"
