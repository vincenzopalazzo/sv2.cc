#!/bin/sh
# Interoperability between a DATUM Gateway's Stratum V2 server and the SRI
# (Stratum V2 Reference Implementation) software, in one run:
#
#   peer           sri_peer on the SRI protocol crates mines on extended and
#                  standard channels; a wrong authority key is refused
#   conformance    the Mining Protocol Server scenarios catalogued by
#                  stratum-mining/interoperability-tests-sv2, run by sri_peer
#   mg             SRI's message generator, scripted connections
#   mining_device  SRI's CPU mining device (sv2-apps), standard channel
#   tproxy         the SRI Translator Proxy (sv2-apps), several Stratum V1
#                  CPU miners aggregated into one extended channel
#
#   tests/datum_sri_interop.sh <datum_gateway> [suite...]
#
# Every suite starts its own fake node and gateway from <datum_gateway>; the
# suites rely only on the gateway's JSON configuration (a stratum_v2 section
# with an authority_key_file), not on its log, so the same run works for any
# gateway build (tests/sri/lib.sh).  SRI_BIN is where tests/sri/build.sh put
# the SRI tools (default build/sri); its REVISIONS file is printed with the
# results.  SRI_RESULTS=<file> also writes the summary there.  Exit status is
# 1 if any check failed.
set -eu
[ $# -ge 1 ] || { echo "usage: $0 <datum_gateway> [peer conformance mg mining_device tproxy]"; exit 2; }
DATUM="$1"
shift
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
SRI_BIN=${SRI_BIN:-"$HERE/../build/sri"}
case "$SRI_BIN" in /*) ;; *) SRI_BIN="$PWD/$SRI_BIN" ;; esac
export SRI_BIN
SUITES=${*:-peer conformance mg mining_device tproxy}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
# fifty ports per run, ten per suite, below Linux's ephemeral range
BASE0=$((26000 + ($$ % 60) * 50))

i=0
for s in $SUITES; do
	[ -f "$HERE/sri/$s.sh" ] || { echo "no suite $s"; exit 2; }
	echo "=================== $s"
	RC=0
	BASE=$((BASE0 + i * 10)) sh "$HERE/sri/$s.sh" "$DATUM" > "$OUT/$s.log" 2>&1 || RC=$?
	grep -v "^RESULT " "$OUT/$s.log" || true
	grep "^RESULT " "$OUT/$s.log" | sed 's/^RESULT //' || true
	if [ "$RC" -ne 0 ] && ! grep -q "^RESULT FAIL" "$OUT/$s.log"; then
		echo "RESULT FAIL          $s/run                        the suite exited $RC without a failed check" >> "$OUT/$s.log"
	fi
	i=$((i + 1))
done

{
	echo "=================== SRI interop summary"
	echo "gateway: $DATUM"
	if [ -f "$SRI_BIN/REVISIONS" ]; then cat "$SRI_BIN/REVISIONS"; else echo "(no $SRI_BIN/REVISIONS)"; fi
	echo
	for s in $SUITES; do sed -n 's/^RESULT //p' "$OUT/$s.log"; done
	echo
	for status in PASS FAIL "NOT EXERCISED" INFO; do
		printf '%-14s %s\n' "$status" "$(cat "$OUT"/*.log | grep -c "^RESULT $status " || true)"
	done
} > "$OUT/summary"
cat "$OUT/summary"
if [ -n "${SRI_RESULTS:-}" ]; then
	mkdir -p "$(dirname "$SRI_RESULTS")"
	cp "$OUT/summary" "$SRI_RESULTS"
fi
if cat "$OUT"/*.log | grep -q "^RESULT FAIL "; then exit 1; fi
