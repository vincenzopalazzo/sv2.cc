#!/bin/sh
# Cross-implementation test: the SRI reference crates (Rust) against the C
# simulators, both roles, both channel types, plus a wrong-authority
# rejection.  Requires the sri_peer binary from interop/.
set -eu
POOL="$1"
MINER="$2"
SRI="$3"
S=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$S"' EXIT
BASE=$((21000 + ($$ % 800) * 10))

wait_for() {
	i=0
	while ! grep -q "$2" "$1" 2>/dev/null; do
		i=$((i + 1)); [ $i -lt 100 ] || { echo "timeout waiting for $2"; cat "$1"; exit 1; }
		sleep 0.1
	done
}

echo "== SRI initiator -> C pool (extended)"
"$POOL" --port $BASE --once > "$S/pool1.log" 2>&1 &
wait_for "$S/pool1.log" listening
AUTH=$(sed -n 's/.*authority_hex: //p' "$S/pool1.log")
"$SRI" initiator 127.0.0.1:$BASE "$AUTH" | tail -2
wait
grep -q "accepted share 1" "$S/pool1.log"

echo "== SRI initiator -> C pool (standard)"
P=$((BASE + 1))
"$POOL" --port $P --once > "$S/pool2.log" 2>&1 &
wait_for "$S/pool2.log" listening
AUTH2=$(sed -n 's/.*authority_hex: //p' "$S/pool2.log")
"$SRI" initiator 127.0.0.1:$P "$AUTH2" standard | tail -2
wait
grep -q "accepted share 1" "$S/pool2.log"

echo "== SRI initiator with the wrong authority key is refused"
P=$((BASE + 2))
"$POOL" --port $P --once > "$S/pool3.log" 2>&1 &
wait_for "$S/pool3.log" listening
if "$SRI" initiator 127.0.0.1:$P "$AUTH" > "$S/wrong.log" 2>&1; then
	echo "expected certificate rejection"; exit 1
fi
grep -q "certificate rejected" "$S/wrong.log" || grep -q "step_2" "$S/wrong.log"
wait || true

echo "== C miner -> SRI responder (extended)"
P=$((BASE + 3))
"$SRI" responder $P > "$S/resp1.log" 2>&1 &
wait_for "$S/resp1.log" listening
AUTH=$(sed -n 's/.*authority_hex: //p' "$S/resp1.log")
"$MINER" --port $P --authority-hex "$AUTH" --shares 1 | tail -2
wait
grep -q "INTEROP OK" "$S/resp1.log"

echo "== C miner -> SRI responder (standard)"
P=$((BASE + 4))
"$SRI" responder $P > "$S/resp2.log" 2>&1 &
wait_for "$S/resp2.log" listening
AUTH=$(sed -n 's/.*authority_hex: //p' "$S/resp2.log")
"$MINER" --port $P --authority-hex "$AUTH" --shares 1 --standard | tail -2
wait
grep -q "INTEROP OK" "$S/resp2.log"

echo "== C miner with the wrong authority key refuses the SRI responder"
P=$((BASE + 5))
"$SRI" responder $P > "$S/resp3.log" 2>&1 &
wait_for "$S/resp3.log" listening
if "$MINER" --port $P --authority-hex "$AUTH2" > "$S/wrong2.log" 2>&1; then
	echo "expected certificate rejection"; exit 1
fi
grep -q "certificate rejected" "$S/wrong2.log"
kill $(jobs -p) 2>/dev/null || true
wait 2>/dev/null || true
echo "interop: all passed"
