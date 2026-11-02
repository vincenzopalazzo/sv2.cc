#!/bin/sh
# sv2_miner_sim against public SV2 pools: the SRI pool and CKpool's solo
# pool, on extended and standard channels.  It needs the internet and the
# pools being up, so it is not part of ctest.
#
# On the SRI pool the miner mines real shares (its difficulty is tiny) and
# passes once SHARES of them are acknowledged.  CKpool's minimum difficulty
# is out of reach for a CPU, so there it checks the handshake, the channel
# and that a second job arrives.  CKpool pays a solo block to the user
# identity, so the CKpool cases run only with CKPOOL_USER set to your own
# Bitcoin address (optionally .worker).
#
#   CKPOOL_USER=bc1q....worker tests/live_pool.sh <sv2_miner_sim> [sri|ckpool|all]
set -eu
MINER="$1"
WHICH="${2:-all}"
SRI_HOST=${SRI_HOST:-75.119.150.111}
SRI_PORT=${SRI_PORT:-3333}
SRI_KEY=${SRI_KEY:-9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72}
SRI_USER=${SRI_USER:-sv2cc-live}
CKPOOL_HOST=${CKPOOL_HOST:-stratum.ckpool.org}
CKPOOL_PORT=${CKPOOL_PORT:-3336}
CKPOOL_KEY=${CKPOOL_KEY:-9anrRNhBh7869XtNnFcCuGBRZP51E635qGbu457J5kHdszhfRc3}
CKPOOL_USER=${CKPOOL_USER:-}
SHARES=${SHARES:-3}
TIMEOUT=$(command -v timeout || command -v gtimeout || true)
W=$(mktemp -d)
# KEEP_WORKDIR=1 leaves the miner logs behind for inspection
trap '[ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
FAILED=0

# run <name> <seconds> <miner args...>
run() {
	name=$1
	secs=$2
	shift 2
	rc=0
	if [ -n "$TIMEOUT" ]; then
		"$TIMEOUT" "$secs" "$MINER" "$@" > "$W/$name.log" 2>&1 || rc=$?
	else
		"$MINER" "$@" > "$W/$name.log" 2>&1 || rc=$?
	fi
	if [ $rc -eq 0 ]; then
		echo "ok   $name: $(tail -1 "$W/$name.log" | cut -d' ' -f2-)"
	else
		[ $rc -eq 124 ] && echo "FAIL $name: no result in $secs s" || echo "FAIL $name: exit $rc"
		tail -5 "$W/$name.log" | sed 's/^/    /'
		FAILED=$((FAILED + 1))
	fi
}

case "$WHICH" in sri|all)
	echo "== SRI pool $SRI_HOST:$SRI_PORT"
	run sri-extended 300 --host "$SRI_HOST" --port "$SRI_PORT" --authority "$SRI_KEY" --user "$SRI_USER" --shares "$SHARES"
	run sri-standard 300 --host "$SRI_HOST" --port "$SRI_PORT" --authority "$SRI_KEY" --user "$SRI_USER" --shares "$SHARES" --standard
esac

case "$WHICH" in ckpool|all)
	echo "== CKpool $CKPOOL_HOST:$CKPOOL_PORT"
	if [ -z "$CKPOOL_USER" ]; then
		echo "skip: set CKPOOL_USER to your Bitcoin address"
	else
		# the first job, then the one CKpool sends every 30 s
		run ckpool-extended 120 --host "$CKPOOL_HOST" --port "$CKPOOL_PORT" --authority "$CKPOOL_KEY" --user "$CKPOOL_USER" --new-jobs 2
		run ckpool-standard 120 --host "$CKPOOL_HOST" --port "$CKPOOL_PORT" --authority "$CKPOOL_KEY" --user "$CKPOOL_USER" --new-jobs 2 --standard
	fi
esac

[ $FAILED -eq 0 ] && echo "live pools: all passed" || { echo "live pools: $FAILED failed"; exit 1; }
