#!/usr/bin/env bash
set -euo pipefail

export PS5_PAYLOAD_SDK="${PS5_PAYLOAD_SDK:-$HOME/ps5-payload-sdk}"
export LLVM_CONFIG="${LLVM_CONFIG:-$HOME/bin/llvm-config}"
export PATH="$PS5_PAYLOAD_SDK/bin:$PATH"

PREFIX="$HOME/dave-ps5-test/prefix"
REPO="/mnt/c/Users/RebelGiraffe/Documents/dev/ps5-discord-ng"
SRC="$REPO/stream"
OUT="$REPO/out/ps5-discord-stream.elf"
BUILD="/tmp/ps5-discord-stream-build"

rm -rf "$BUILD"
mkdir -p "$BUILD" "$REPO/out"

CFLAGS="-O2 -Wall -Wextra -I$PREFIX/include -I$SRC"
CXXFLAGS="-O2 -std=c++17 -Wall -Wextra -I$PREFIX/include -I$SRC"

echo "=== Compiling C sources ==="
for f in stream_main stream_avcap stream_ws stream_dave stream_rtp stream_http; do
    echo "  CC $f.c"
    prospero-clang $CFLAGS -c "$SRC/$f.c" -o "$BUILD/$f.o"
done

echo "=== Compiling C++ sources ==="
echo "  CXX stream_gw.cpp"
prospero-clang++ $CXXFLAGS -c "$SRC/stream_gw.cpp" -o "$BUILD/stream_gw.o"

echo "=== Linking $OUT ==="
prospero-clang++ \
    "$BUILD/stream_main.o" \
    "$BUILD/stream_avcap.o" \
    "$BUILD/stream_ws.o" \
    "$BUILD/stream_dave.o" \
    "$BUILD/stream_rtp.o" \
    "$BUILD/stream_http.o" \
    "$BUILD/stream_gw.o" \
    "$PREFIX/lib/libdave.a" \
    "$PREFIX/lib/libmlspp.a" \
    "$PREFIX/lib/libhpke.a" \
    "$PREFIX/lib/libbytes.a" \
    "$PREFIX/lib/libtls_syntax.a" \
    "$PREFIX/lib/libopus.a" \
    "$PREFIX/lib/libssl.a" \
    "$PREFIX/lib/libcrypto.a" \
    -lpthread -lkernel_sys \
    -o "$OUT"

strip --strip-debug "$OUT"
ls -lh "$OUT"
echo "=== BUILD SUCCESS ==="
