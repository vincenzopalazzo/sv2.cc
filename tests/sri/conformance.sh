#!/bin/sh
# The Mining Protocol Server scenarios of stratum-mining/interoperability-tests-sv2
# (COVERAGE.md), run by sri_peer on the SRI crates; see interop/src/conformance.rs.
# The node's blocks are difficulty 256 (nbits 1c00ffff) so the difficulty-1
# shares the valid-share scenarios grind are shares, not blocks.
#
#   tests/sri/conformance.sh <datum_gateway>     (SRI_BIN: where sri_peer is)
set -eu
SUITE=conformance
. "$(dirname "$0")/lib.sh"
sri_init "$@"
need sri_peer
sri_start 1c00ffff

RC=0
"$SRI_BIN/sri_peer" conformance 127.0.0.1:$V2 "$AUTH" > "$W/conformance.log" 2>&1 || RC=$?
grep -E "^(found share|extended share|standard share|conformance:)" "$W/conformance.log" || true
sed -n -E 's/^(PASS|FAIL|NOT EXERCISED) +([A-Z0-9-]+) +(.*)$/\1|\2|\3/p' "$W/conformance.log" > "$W/rows"
while IFS='|' read -r status id detail; do
	result "$status" "$id" "$detail"
done < "$W/rows"
if ! grep -q "^conformance:" "$W/conformance.log"; then
	tail -8 "$W/conformance.log"
	result FAIL run "sri_peer stopped before the end (exit $RC)"
fi
sri_finish
