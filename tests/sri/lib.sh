# Shared by the SRI interop suites in tests/sri/, sourced, not run.
#
# Every suite starts its own tests/fake_bitcoind.py and gateway the same
# way, relying only on what any DATUM Gateway with an SV2 server needs:
# its JSON configuration with a stratum_v2 section, an authority key file,
# and the SV2 port.  The key file is created here (tests/sri/authority_key.py)
# so the public key is known without reading the gateway's log, readiness
# is the SV2 port accepting connections, and blocks are what the fake node
# accepted.  Nothing depends on the gateway's log lines, so the suites run
# unchanged against another gateway build given as <datum_gateway>.
#
# A suite sets SUITE, sources this file, calls sri_init "$@", and reports
# each check with result; it exits 1 if any check failed.

SRI_HERE=$(cd "$(dirname "$0")" && pwd)
TESTS=$(cd "$SRI_HERE/.." && pwd)
FAILED=0

# result <PASS|FAIL|NOT EXERCISED|INFO> <check> <detail>; INFO records an
# outcome that is neither, such as where a gateway's limits lie
result() {
	printf 'RESULT %-13s %-32s %s\n' "$1" "$SUITE/$2" "$3"
	[ "$1" != FAIL ] || FAILED=1
}

# sri_init <datum_gateway>: paths, ports, work directory, cleanup
sri_init() {
	DATUM="$1"
	# the gateway runs from its work directory, so a relative path must be resolved first
	case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
	SRI_BIN=${SRI_BIN:-"$TESTS/../build/sri"}
	case "$SRI_BIN" in /*) ;; *) SRI_BIN="$PWD/$SRI_BIN" ;; esac
	# ten ports per suite, below Linux's ephemeral range
	BASE=${BASE:-$((30000 + ($$ % 200) * 10))}
	RPC=$BASE
	V1=$((BASE + 1))
	V2=$((BASE + 2))
	API=$((BASE + 3))
	W=$(mktemp -d)
	NODE_PID=""
	DATUM_PID=""
	EXTRA_PIDS=""
	# KEEP_WORKDIR=1 leaves the logs behind for inspection
	trap 'sri_cleanup' EXIT
}

sri_cleanup() {
	kill $EXTRA_PIDS $DATUM_PID $NODE_PID 2>/dev/null || true
	wait 2>/dev/null || true
	if [ -n "${KEEP_WORKDIR:-}" ]; then echo "logs kept in $W"; else rm -rf "$W"; fi
}

# need <binary>...: fail the suite if a tool is missing
need() {
	for b in "$@"; do
		[ -x "$SRI_BIN/$b" ] || { result FAIL tools "missing $SRI_BIN/$b; tests/sri/build.sh builds it"; exit 1; }
	done
}

wait_for() {
	i=0
	while ! grep -q "$2" "$1" 2>/dev/null; do
		i=$((i + 1)); [ $i -lt "${3:-600}" ] || { echo "timeout waiting for \"$2\" in $1"; tail -20 "$1"; return 1; }
		sleep 0.1
	done
}

wait_port() {
	i=0
	until python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 1).close()' "$1" "$2" 2>/dev/null; do
		i=$((i + 1)); [ $i -lt "${3:-600}" ] || return 1
		sleep 0.1
	done
}

# sri_start [nbits]: the fake node (regtest difficulty by default) and the
# gateway, non-pooled; sets AUTH to the base58 authority key
sri_start() {
	python3 "$TESTS/fake_bitcoind.py" --port $RPC ${1:+--nbits $1} --state "$W/state.json" > "$W/node.log" 2>&1 &
	NODE_PID=$!
	wait_for "$W/node.log" listening 300 || exit 1
	AUTH=$(python3 -I "$SRI_HERE/authority_key.py" "$W/authority.key")
	cat > "$W/datum.json" <<JSON
{
	"bitcoind": { "rpcuser": "x", "rpcpassword": "y", "rpcurl": "http://127.0.0.1:$RPC", "work_update_seconds": 5, "notify_fallback": true },
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "vardiff_min": 1, "max_threads": 1, "max_clients_per_thread": 32, "max_clients": 32 },
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, "authority_key_file": "$W/authority.key", "max_threads": 1, "max_clients_per_thread": 32, "max_clients": 32 },
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "sri-$SUITE" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "" },
	"logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
	"datum": { "pool_host": "", "pooled_mining_only": false }
}
JSON
	(cd "$W" && exec "$DATUM" -c "$W/datum.json" > "$W/datum.log" 2>&1) &
	DATUM_PID=$!
	if ! wait_port 127.0.0.1 $V2 600; then
		result FAIL gateway "the SV2 port $V2 never opened"
		tail -20 "$W/datum.log"
		exit 1
	fi
	echo "gateway up on $V2, authority $AUTH"
}

# blocks the fake node accepted
node_blocks() {
	python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))['blocks']))" "$W/state.json"
}

# strip ANSI colour from SRI's tracing logs
plain() {
	sed 's/\x1b\[[0-9;]*m//g' "$@"
}

sri_finish() {
	if [ "$FAILED" -ne 0 ]; then
		echo "--- gateway log tail"
		tail -25 "$W/datum.log"
	fi
	exit "$FAILED"
}
