#!/bin/sh
# SRI's own CPU mining device (sv2-apps integration-tests mining_device)
# against the gateway.  It opens a standard channel, the only kind it has,
# with REQUIRES_STANDARD_JOBS, measures its hashrate and announces it, and
# mines until stopped; the suite stops it once the node has its block.
#
#   tests/sri/mining_device.sh <datum_gateway>    (SRI_BIN: where mining_device is)
set -eu
SUITE=mining_device
. "$(dirname "$0")/lib.sh"
sri_init "$@"
need mining_device
sri_start

TIMEOUT=${TIMEOUT:-900}
"$SRI_BIN/mining_device" --address-pool 127.0.0.1:$V2 --pubkey-pool "$AUTH" \
	--id-user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.mining-device > "$W/md.log" 2>&1 &
MD=$!
EXTRA_PIDS=$MD
START=$(date +%s)
while [ "$(node_blocks)" -lt 1 ] || ! grep -q "Received SubmitSharesSuccess" "$W/md.log"; do
	kill -0 $MD 2>/dev/null || break
	[ $(($(date +%s) - START)) -lt "$TIMEOUT" ] || break
	sleep 2
done
kill $MD 2>/dev/null || true
plain "$W/md.log" > "$W/md.txt"
grep -E "SetupConnectionSuccess|Measured CPU hashrate|channel opened|Found share|SubmitShares" "$W/md.txt" | sed 's/^[^ ]* *INFO [^ ]* //' | head -8

check() { # check <name> <pattern> <detail>
	if grep -q "$2" "$W/md.txt"; then result PASS "$1" "$3"; else result FAIL "$1" "no \"$2\" in the mining device's log"; fi
}
check setup "Received \`SetupConnectionSuccess\`" "SetupConnection with REQUIRES_STANDARD_JOBS accepted"
check standard-channel "channel opened with" "standard channel opened: $(sed -n 's/.*\(channel id [0-9]*\).*/\1/p' "$W/md.txt" | head -1)"
check job "Received SetNewPrevHash" "future NewMiningJob and SetNewPrevHash received"
check share "Received SubmitSharesSuccess" "share found $(($(date +%s) - START)) s after start, SubmitShares.Success"
B=$(node_blocks)
if [ "$B" -ge 1 ]; then
	result PASS block "the share was a block, submitted and accepted by the node"
else
	result FAIL block "the node accepted no block in $TIMEOUT s"
fi
sri_finish
