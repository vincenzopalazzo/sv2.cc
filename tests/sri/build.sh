#!/bin/sh
# Fetch and build, at pinned revisions, the SRI software the interop suite
# (tests/datum_sri_interop.sh) runs against a gateway:
#
#   sri_peer               interop/ in this repository, on the SRI protocol
#                          crates at the revision interop/Cargo.toml pins
#   translator_sv2         the SRI Translator Proxy, from sv2-apps
#   mining_device          SRI's CPU mining device, from sv2-apps
#   message_generator_sv2  SRI's scripted SV2 peer
#   cpuminer               cpuminer-opt, the Stratum V1 miners behind tProxy
#
#   tests/sri/build.sh [out-dir]          (default: build/sri)
#
# Needs git, a C toolchain with autotools, libcurl, OpenSSL, GMP and zlib
# headers, the Cap'n Proto compiler (sv2-apps' Bitcoin Core IPC types) and
# rustup; sv2-apps builds with the toolchain its rust-toolchain.toml names.
# Sources go to <out-dir>/src (SRI_SRC overrides); rerunning reuses them.
# <out-dir>/REVISIONS records what was built.
set -eu
HERE=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-"$HERE/build/sri"}
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
SRC=${SRI_SRC:-"$OUT/src"}

SV2_APPS_REV=b2100d9a72b118c381fddf69d25d581957296198
MG_REV=934ac1fc9d6480c45dc4ec3436a18092e44212db
CPUMINER_OPT_REV=b34565bfaca5da9ed894a326e3ba0dfe459550a4 # v26.1

mkdir -p "$OUT" "$SRC"

# fetch <url> <rev> <dir>: a shallow checkout of exactly <rev>
fetch() {
	[ -d "$3/.git" ] || { git init -q "$3" && git -C "$3" remote add origin "$1"; }
	git -C "$3" fetch -q --depth 1 origin "$2"
	git -C "$3" checkout -q --detach FETCH_HEAD
}

echo "== sri_peer"
CARGO_TARGET_DIR="$OUT/target/interop" cargo build --release --manifest-path "$HERE/interop/Cargo.toml"
cp "$OUT/target/interop/release/sri_peer" "$OUT/"

echo "== sv2-apps $SV2_APPS_REV: translator_sv2, mining_device"
fetch https://github.com/stratum-mining/sv2-apps "$SV2_APPS_REV" "$SRC/sv2-apps"
# rustup picks the pinned toolchain from the working directory
(cd "$SRC/sv2-apps" &&
	CARGO_TARGET_DIR="$OUT/target/sv2-apps" cargo build --release --locked -p translator_sv2 --bin translator_sv2 &&
	CARGO_TARGET_DIR="$OUT/target/sv2-apps" cargo build --release --locked -p integration_tests_sv2 --bin mining_device)
cp "$OUT/target/sv2-apps/release/translator_sv2" "$OUT/target/sv2-apps/release/mining_device" "$OUT/"

echo "== stratum-message-generator $MG_REV"
fetch https://github.com/stratum-mining/stratum-message-generator "$MG_REV" "$SRC/stratum-message-generator"
(cd "$SRC/stratum-message-generator" &&
	CARGO_TARGET_DIR="$OUT/target/mg" cargo build --release --locked)
cp "$OUT/target/mg/release/message_generator_sv2" "$OUT/"

echo "== cpuminer-opt $CPUMINER_OPT_REV"
fetch https://github.com/JayDDee/cpuminer-opt "$CPUMINER_OPT_REV" "$SRC/cpuminer-opt"
case "$(uname -m)" in
	aarch64 | arm64) ARCH_FLAGS="-march=armv8-a+crypto+sha2+aes -flax-vector-conversions" ;;
	*) ARCH_FLAGS="-march=native" ;;
esac
(cd "$SRC/cpuminer-opt" && ./autogen.sh > /dev/null 2>&1 &&
	CFLAGS="-O3 $ARCH_FLAGS" ./configure --with-curl > /dev/null &&
	make -j"$(nproc 2>/dev/null || echo 4)" > /dev/null)
cp "$SRC/cpuminer-opt/cpuminer" "$OUT/cpuminer"

STRATUM_REV=$(sed -n 's/^noise_sv2 = .*rev = "\([0-9a-f]*\)".*/\1/p' "$HERE/interop/Cargo.toml")
APPS_STRATUM_REV=$(grep -A2 '^name = "stratum-core"' "$SRC/sv2-apps/Cargo.lock" | sed -n 's/.*#\([0-9a-f]*\)"$/\1/p')
cat > "$OUT/REVISIONS" <<EOF
stratum (SRI protocol crates) for sri_peer   $STRATUM_REV
sv2-apps (translator_sv2, mining_device)     $SV2_APPS_REV
  its stratum-core                           $APPS_STRATUM_REV
stratum-message-generator                    $MG_REV
cpuminer-opt                                 $CPUMINER_OPT_REV (v26.1)
interoperability-tests-sv2                   2ed87cfb63f13067245c5d1e4a49f98f21e31c9e (scenario catalog; sri_peer conformance runs its scenarios)
rustc                                        $(rustc --version)
  for sv2-apps (its rust-toolchain.toml)     $(cd "$SRC/sv2-apps" && rustc --version)
EOF
cat "$OUT/REVISIONS"
echo "built: $OUT"
