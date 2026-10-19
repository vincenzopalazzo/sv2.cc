#!/bin/sh
# Runs the pool simulator and the miner simulator against each other on a
# random loopback port and checks that a share is accepted.
set -eu
POOL="$1"
MINER="$2"
PORT=$((20000 + ($$ % 1000) * 10))
LOG=$(mktemp)
"$POOL" --port "$PORT" --once --diff-shift 12 > "$LOG" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true; rm -f "$LOG"' EXIT
# wait for the listener
for i in $(seq 1 50); do
	if grep -q "listening" "$LOG" 2>/dev/null; then break; fi
	sleep 0.1
done
AUTH=$(sed -n 's/.*authority: //p' "$LOG")
"$MINER" --host 127.0.0.1 --port "$PORT" --authority "$AUTH" --shares 3
wait $PID
grep -q "accepted share 3" "$LOG"
