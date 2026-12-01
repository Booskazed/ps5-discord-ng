#!/usr/bin/env bash
set -euo pipefail
export PS5_PAYLOAD_SDK="${PS5_PAYLOAD_SDK:-$HOME/ps5-payload-sdk}"
export LLVM_CONFIG="${LLVM_CONFIG:-$HOME/bin/llvm-config}"
export PATH="$PS5_PAYLOAD_SDK/bin:$PATH"

ROOT="$HOME/dave-ps5-test"
PFX="$ROOT/prefix"
mkdir -p "$ROOT" "$PFX"
cd "$ROOT"

[ -d libdave ] || git clone --depth 1 https://github.com/discord/libdave.git
MLSPP_REF=$(python3 -c 'import json; d=json.load(open("libdave/cpp/vcpkg-alts/overlay-ports/mlspp/vcpkg.json")); print(d.get("version", d.get("version-string", "main")))')
echo "=== MLSPP_REF=$MLSPP_REF ==="

[ -d json ] || git clone --depth 1 https://github.com/nlohmann/json.git
[ -d boringssl ] || git clone --depth 1 https://github.com/google/boringssl.git
sed -i 's/if (getentropy(out, todo) != 0) {/arc4random_buf(out, todo); if (0) {/' boringssl/crypto/rand/getentropy.cc
if [ ! -d mlspp ]; then
  git clone --depth 1 https://github.com/cisco/mlspp.git
fi
(cd mlspp && git fetch --depth 1 origin "$MLSPP_REF" && git checkout -f FETCH_HEAD)
sed -i '/add_subdirectory(mls_ds)/d; /add_subdirectory(mls_vectors)/d' mlspp/lib/CMakeLists.txt || true

echo "=== 1. nlohmann_json ==="
prospero-cmake -S json -B build-json -DCMAKE_INSTALL_PREFIX="$PFX" -DJSON_BuildTests=OFF
cmake --build build-json --target install

echo "=== 2. BoringSSL (libcrypto + libssl) ==="
if [ ! -f "$PFX/lib/libcrypto.a" ] || [ ! -f "$PFX/lib/libssl.a" ]; then
  prospero-cmake -S boringssl -B build-bssl \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PFX" \
    -DCMAKE_AR:FILEPATH=/usr/bin/ar \
    -DCMAKE_RANLIB:FILEPATH=/usr/bin/ranlib \
    -DBUILD_TESTING=OFF \
    -DOPENSSL_NO_ASM=ON \
    -DCMAKE_C_FLAGS="-DOPENSSL_NO_ASM -Wno-error" \
    -DCMAKE_CXX_FLAGS="-DOPENSSL_NO_ASM -Wno-error"
  cmake --build build-bssl --target crypto ssl -j"$(nproc)"
  mkdir -p "$PFX/lib" "$PFX/include"
  cp -a boringssl/include/openssl "$PFX/include/"
  find build-bssl -name "libcrypto.a" -o -name "libssl.a" | xargs -I{} cp {} "$PFX/lib/"
fi

echo "=== 3. mlspp ==="
if [ ! -f "$PFX/lib/libmlspp.a" ] || ! grep -q "namespace mlspp" "$PFX/include/mlspp/namespace.h" 2>/dev/null; then
  rm -rf build-mlspp
  prospero-cmake -S mlspp -B build-mlspp \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PFX" \
    -DCMAKE_PREFIX_PATH="$PFX" \
    -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=BOTH \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=BOTH \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=BOTH \
    -Dnlohmann_json_DIR="$PFX/share/cmake/nlohmann_json" \
    -DCMAKE_AR:FILEPATH=/usr/bin/ar \
    -DCMAKE_RANLIB:FILEPATH=/usr/bin/ranlib \
    -DOPENSSL_ROOT_DIR="$PFX" \
    -DOPENSSL_INCLUDE_DIR="$PFX/include" \
    -DBORINGSSL_INCLUDE_DIR="$PFX/include" \
    -DOPENSSL_CRYPTO_LIBRARY="$PFX/lib/libcrypto.a" \
    -DOPENSSL_SSL_LIBRARY="$PFX/lib/libssl.a" \
    -DMLS_CXX_NAMESPACE=mlspp \
    -DREQUIRE_BORINGSSL=ON \
    -DTESTING=OFF \
    -DCMAKE_CXX_FLAGS="-Wno-error"
  cmake --build build-mlspp -j"$(nproc)"
  cmake --install build-mlspp
fi

echo "=== 4. libdave ==="
rm -rf build-dave
prospero-cmake -S libdave/cpp -B build-dave \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PFX" \
  -DCMAKE_PREFIX_PATH="$PFX" \
  -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=BOTH \
  -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=BOTH \
  -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=BOTH \
  -Dnlohmann_json_DIR="$PFX/share/cmake/nlohmann_json" \
  -DMLSPP_DIR="$PFX/share/MLSPP" \
  -DCMAKE_AR:FILEPATH=/usr/bin/ar \
  -DCMAKE_RANLIB:FILEPATH=/usr/bin/ranlib \
  -DOPENSSL_ROOT_DIR="$PFX" \
  -DOPENSSL_INCLUDE_DIR="$PFX/include" \
  -DBORINGSSL_INCLUDE_DIR="$PFX/include" \
  -DOPENSSL_CRYPTO_LIBRARY="$PFX/lib/libcrypto.a" \
  -DOPENSSL_SSL_LIBRARY="$PFX/lib/libssl.a" \
  -DREQUIRE_BORINGSSL=ON \
  -DTESTING=OFF \
  -DCMAKE_CXX_FLAGS="-Wno-error"
cmake --build build-dave -j"$(nproc)"
cmake --install build-dave

echo "=== 5. libopus ==="
[ -d opus ] || git clone --depth 1 --branch v1.5.2 https://github.com/xiph/opus.git
if [ ! -f "$PFX/lib/libopus.a" ]; then
  rm -rf build-opus
  prospero-cmake -S opus -B build-opus \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PFX" \
    -DCMAKE_AR:FILEPATH=/usr/bin/ar \
    -DCMAKE_RANLIB:FILEPATH=/usr/bin/ranlib \
    -DOPUS_BUILD_TESTING=OFF -DOPUS_BUILD_PROGRAMS=OFF -DBUILD_SHARED_LIBS=OFF
  cmake --build build-opus -j"$(nproc)"
  cmake --install build-opus
fi

echo "=== SUCCESS ==="
ls -lh "$PFX/lib/"*.a
