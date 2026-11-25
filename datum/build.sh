#!/bin/sh
# Assemble a DATUM Gateway tree with the Stratum V2 server and build it.
#
#   datum/build.sh [build-dir]        (default: build/datum)
#
# The pristine gateway lives in third_party/datum_gateway (a submodule).
# This script copies it, applies datum/patches/*.patch, drops in the sv2
# core and datum_sv2.c, and runs cmake.  Nothing in the submodule is
# modified.  PKG_CONFIG_PATH must find libsecp256k1 >= 0.4 (except for
# the SRI backend below).
#
#   SV2_BACKEND=sri datum/build.sh [build-dir]
#
# builds the same gateway with its protocol layer from the SRI Rust crates
# (doc/SRI_BACKEND.md): libsv2_sri and sri-capi/shim take the place of
# src/sv2_*.c, datum_sv2.c is unchanged, and datum/patches-sri/*.patch
# links the library instead of libsecp256k1.  The library is built with
# sri-capi/build.sh into <build-dir>/sri-capi, which needs cargo; point
# SV2_SRI_PREFIX at an existing sri-capi/build.sh prefix to reuse one.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-"$HERE/build/datum"}
SRC="$OUT/datum_gateway"
BACKEND=${SV2_BACKEND:-c}
case "$BACKEND" in
	c|sri) ;;
	*) echo "SV2_BACKEND must be c (default) or sri" >&2; exit 1 ;;
esac

rm -rf "$SRC"
mkdir -p "$OUT"
cp -r "$HERE/third_party/datum_gateway" "$SRC"
rm -rf "$SRC/.git"

for p in "$HERE"/datum/patches/*.patch; do
	patch -p1 -d "$SRC" --silent < "$p"
done

if [ "$BACKEND" = sri ]; then
	SRI_PREFIX=${SV2_SRI_PREFIX:-"$OUT/sri-capi"}
	[ -n "${SV2_SRI_PREFIX:-}" ] || "$HERE/sri-capi/build.sh" "$SRI_PREFIX"
	PKG_CONFIG_PATH="$SRI_PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	export PKG_CONFIG_PATH
	for p in "$HERE"/datum/patches-sri/*.patch; do
		patch -p1 -d "$SRC" --silent < "$p"
	done
	# the shim's sv2_noise.h replaces src/'s; the key file code is
	# backend-neutral and comes along
	cp "$HERE"/src/sv2_*.h "$HERE"/src/sv2_base58.c "$HERE"/src/sv2_keyfile.c "$SRC/src/"
	cp "$HERE"/sri-capi/shim/sv2_backend_sri.c "$HERE"/sri-capi/shim/sv2_noise.h "$HERE"/sri-capi/shim/secp256k1.h "$SRC/src/"
	# and the channel layer on channels_sv2 in place of datum/'s
	cp "$HERE"/sri-capi/shim/datum_sv2_channel_sri.c "$SRC/src/datum_sv2_channel.c"
else
	cp "$HERE"/src/sv2_*.c "$HERE"/src/sv2_*.h "$SRC/src/"
	cp "$HERE"/datum/datum_sv2_channel.c "$SRC/src/"
	rm -f "$SRC/src/sv2_tests.c"
fi
cp "$HERE"/datum/datum_sv2.c "$HERE"/datum/datum_sv2.h "$HERE"/datum/datum_sv2_channel.h "$SRC/src/"

cmake -S "$SRC" -B "$OUT/build" ${DATUM_CMAKE_ARGS:-} > /dev/null
cmake --build "$OUT/build" -j"$(nproc 2>/dev/null || echo 4)"
echo "built: $OUT/build/datum_gateway"
