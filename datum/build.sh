#!/bin/sh
# Assemble a DATUM Gateway tree with the Stratum V2 server and build it.
#
#   datum/build.sh [build-dir]        (default: build/datum)
#
# The pristine gateway lives in third_party/datum_gateway (a submodule).
# This script copies it, applies datum/patches/*.patch, drops in the sv2
# core and datum_sv2.c, and runs cmake.  Nothing in the submodule is
# modified.  PKG_CONFIG_PATH must find libsecp256k1 >= 0.4.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-"$HERE/build/datum"}
SRC="$OUT/datum_gateway"

rm -rf "$SRC"
mkdir -p "$OUT"
cp -r "$HERE/third_party/datum_gateway" "$SRC"
rm -rf "$SRC/.git"

for p in "$HERE"/datum/patches/*.patch; do
	patch -p1 -d "$SRC" --silent < "$p"
done

cp "$HERE"/src/sv2_*.c "$HERE"/src/sv2_*.h "$SRC/src/"
rm -f "$SRC/src/sv2_tests.c"
cp "$HERE"/datum/datum_sv2.c "$HERE"/datum/datum_sv2.h "$SRC/src/"

cmake -S "$SRC" -B "$OUT/build" ${DATUM_CMAKE_ARGS:-} > /dev/null
cmake --build "$OUT/build" -j"$(nproc 2>/dev/null || echo 4)"
echo "built: $OUT/build/datum_gateway"
