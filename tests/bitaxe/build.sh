#!/bin/sh
# Build bitaxe_host: ESP-Miner's own Stratum V2 client code, compiled for
# Linux with small ESP-IDF shims, driven like the firmware's SV2 task.
#
#   tests/bitaxe/build.sh [out-dir]          (default: build/bitaxe)
#
# ESP-Miner (GPL-3.0) and mbedTLS are fetched at pinned revisions into the
# out dir at build time; no firmware source is kept in this repository.
# Needs git, cmake, a C compiler, libsodium and libsecp256k1 >= 0.4 with
# the ellswift, schnorrsig and extrakeys modules (via PKG_CONFIG_PATH).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=${1:-"$ROOT/build/bitaxe"}
ESP_MINER_REV=${ESP_MINER_REV:-cd470d4df1944fb71b6c07d101a5fddade9ac02d}
MBEDTLS_TAG=${MBEDTLS_TAG:-v3.6.4}
mkdir -p "$OUT"

if [ ! -d "$OUT/ESP-Miner/.git" ]; then
	git clone -q https://github.com/bitaxeorg/ESP-Miner "$OUT/ESP-Miner"
fi
git -C "$OUT/ESP-Miner" fetch -q origin "$ESP_MINER_REV" 2>/dev/null || true
git -C "$OUT/ESP-Miner" checkout -q "$ESP_MINER_REV"

if [ ! -f "$OUT/mbedtls-prefix/lib/libmbedcrypto.a" ]; then
	rm -rf "$OUT/mbedtls"
	git clone -q --depth 1 -b "$MBEDTLS_TAG" https://github.com/Mbed-TLS/mbedtls "$OUT/mbedtls"
	git -C "$OUT/mbedtls" submodule update -q --init --depth 1
	cmake -S "$OUT/mbedtls" -B "$OUT/mbedtls/build" -DCMAKE_BUILD_TYPE=Release -DENABLE_TESTING=OFF \
		-DENABLE_PROGRAMS=OFF -DCMAKE_INSTALL_PREFIX="$OUT/mbedtls-prefix" > /dev/null
	cmake --build "$OUT/mbedtls/build" -j"$(nproc 2>/dev/null || echo 4)" > /dev/null
	cmake --install "$OUT/mbedtls/build" > /dev/null
fi

E="$OUT/ESP-Miner/components"
SECP_CFLAGS=$(pkg-config --cflags libsecp256k1)
SECP_LIBS=$(pkg-config --libs libsecp256k1)
SECP_LIBDIR=$(pkg-config --variable=libdir libsecp256k1)
# -Wno-format: the firmware prints uint32_t with %lu, which is right on the
# 32-bit ESP32 and only cosmetic here.
${CC:-cc} -O2 -g -Wall -Wno-format -Wno-unused-function \
	-I"$HERE/shim" -I"$E/stratum_v2/include" -I"$E/stratum/include" -I"$E/mining_job/include" \
	-I"$OUT/mbedtls-prefix/include" $SECP_CFLAGS -I"$ROOT/src" -I"$ROOT/tools" \
	"$HERE/bitaxe_host.c" "$HERE/shim_impl.c" \
	"$E/stratum_v2/sv2_noise.c" "$E/stratum_v2/sv2_protocol.c" \
	"$E/stratum/mining.c" "$E/stratum/mining_job.c" "$E/stratum/utils.c" "$E/stratum/hash_bytes.c" \
	"$E/stratum/base58.c" "$E/stratum/miner_job.c" "$E/mining_job/asic_job.c" \
	"$ROOT/tools/sv2_share.c" "$ROOT/tools/sv2_sha256.c" "$ROOT/src/sv2_codec.c" "$ROOT/src/sv2_crypto_sodium.c" \
	-L"$OUT/mbedtls-prefix/lib" -lmbedcrypto $SECP_LIBS -lsodium -lpthread -lm \
	-Wl,-rpath,"$SECP_LIBDIR" -o "$OUT/bitaxe_host"
echo "built: $OUT/bitaxe_host (ESP-Miner $(git -C "$OUT/ESP-Miner" rev-parse --short HEAD))"
