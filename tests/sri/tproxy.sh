#!/bin/sh
# Stratum V1 miners through the SRI Translator Proxy (sv2-apps
# translator_sv2) into the gateway, the way OCEAN's integration plan brings
# V1 hardware to it: tProxy in aggregated mode, every miner behind one
# extended channel.  The checks, all from tProxy's side and the node's:
#   1. tProxy asks for downstream_extranonce2_size + 2 rollable bytes (the 2
#      hold its per-miner index) and gets one channel for all the miners;
#   2. shares from at least two different V1 miners are accepted and each is
#      a block the node accepts.  A block is credited to the miner whose
#      extranonce1 (from tProxy's monitoring API) is in its coinbase
#      scriptSig;
#   3. nothing tProxy forwarded was refused, except stale shares that raced
#      a new block;
#   4. how far downstream_extranonce2_size can go: 6 (8 bytes upstream)
#      must open; what happens at 7 (9 bytes) is recorded as INFO, since a
#      gateway that rolls only 8 bytes, as DATUM's does, refuses it.
#
# The node runs at nbits 1d00ffff, a network target equal to the gateway's
# difficulty-1 floor.  At regtest difficulty tProxy forwards every share as
# a block candidate, since each meets the network target, and a gateway
# that refuses shares under difficulty 1 (DATUM's V1 server does) turns
# most of them away; datum/README.md has the details.
#
#   tests/sri/tproxy.sh <datum_gateway>   (SRI_BIN: translator_sv2, cpuminer)
#
# cpuminer is cpuminer-opt or pooler's minerd, anything that takes
# "-a sha256d -o stratum+tcp://host:port -u user -p pass -t threads".  Each
# block is a difficulty-1 share, 2^32 hashes: use a build with the SHA
# extensions.  MINERS (3), MINER_THREADS (4) and TIMEOUT (900 s) tune it.
set -eu
SUITE=tproxy
. "$(dirname "$0")/lib.sh"
sri_init "$@"
need translator_sv2 cpuminer
MINERS=${MINERS:-3}
MINER_THREADS=${MINER_THREADS:-4}
TIMEOUT=${TIMEOUT:-900}
TP=$((BASE + 4))
MON=$((BASE + 7))
sri_start 1d00ffff

TPROXY_PID=""
MINER_PIDS=""

# start_tproxy <name> <downstream_extranonce2_size> <sv1 port> [monitoring port]
start_tproxy() {
	MONITORING=""
	[ -z "${4:-}" ] || MONITORING="monitoring_address = \"127.0.0.1:$4\""
	cat > "$W/$1.toml" <<TOML
downstream_address = "127.0.0.1"
downstream_port = $3
max_supported_version = 2
min_supported_version = 2
downstream_extranonce2_size = $2
aggregate_channels = true
$MONITORING
monitoring_cache_refresh_secs = 1

[downstream_difficulty_config]
min_individual_miner_hashrate = 50_000_000.0
shares_per_minute = 30.0
enable_vardiff = true
job_keepalive_interval_secs = 60

[[upstreams]]
address = "127.0.0.1"
port = $V2
authority_pubkey = "$AUTH"
user_identity = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
TOML
	RUST_LOG=info "$SRI_BIN/translator_sv2" -c "$W/$1.toml" > "$W/$1.log" 2>&1 &
	TPROXY_PID=$!
	EXTRA_PIDS="$TPROXY_PID $MINER_PIDS"
	wait_for "$W/$1.log" "Translator Proxy: listening on 127.0.0.1:$3" || exit 1
}

# start_miner <name> <sv1 port> <threads>
start_miner() {
	"$SRI_BIN/cpuminer" -a sha256d -o stratum+tcp://127.0.0.1:$2 -u "$1" -p x -t "$3" > "$W/$1.log" 2>&1 &
	MINER_PIDS="$MINER_PIDS $!"
	EXTRA_PIDS="$TPROXY_PID $MINER_PIDS"
}

stop_all() {
	kill $TPROXY_PID $MINER_PIDS 2>/dev/null || true
	wait $TPROXY_PID $MINER_PIDS 2>/dev/null || true
	TPROXY_PID=""
	MINER_PIDS=""
	EXTRA_PIDS=""
}

# blocks per miner, by extranonce1 in the coinbase scriptSig; the last
# line is the number of miners with at least one
credit() {
	curl -sf "http://127.0.0.1:$MON/api/v1/sv1/clients" > "$W/clients.json" || echo '{"items":[]}' > "$W/clients.json"
	python3 - "$W/state.json" "$W/clients.json" <<'PY'
import json, sys
scripts = json.load(open(sys.argv[1])).get("coinbase_scripts", [])
clients = sorted(json.load(open(sys.argv[2]))["items"], key=lambda c: c["client_id"])
with_blocks = 0
for c in clients:
    n = sum(1 for s in scripts if c["extranonce1_hex"] in s)
    print("  %s: extranonce1 %s, %d blocks" % (c["sv1_username"], c["extranonce1_hex"], n))
    with_blocks += n > 0
print(with_blocks)
PY
}

echo "== $MINERS V1 miners through tProxy (aggregated, downstream_extranonce2_size 4)"
start_tproxy tproxy4 4 $TP $MON
n=1
while [ $n -le "$MINERS" ]; do
	start_miner miner$n $TP "$MINER_THREADS"
	n=$((n + 1))
done
if wait_for "$W/tproxy4.log" "OpenExtendedMiningChannelSuccess\|OpenMiningChannelError" 300 && grep -q "OpenExtendedMiningChannelSuccess" "$W/tproxy4.log"; then
	REQ=$(grep -o "min_extranonce_size: [0-9]*" "$W/tproxy4.log" | head -1)
	GRANTED=$(grep -o "extranonce_size: [0-9]*, extranonce_prefix: InnerOwned { len: [0-9]*, data: [0-9a-f]* }" "$W/tproxy4.log" | head -1 | sed 's/InnerOwned { len: [0-9]*, data: \([0-9a-f]*\) }/\1/')
	if [ "$REQ" = "min_extranonce_size: 6" ]; then
		result PASS channel "tProxy asked $REQ, got $GRANTED"
	else
		result FAIL channel "tProxy asked $REQ (expected 6), got $GRANTED"
	fi
else
	result FAIL channel "$(grep -o "Received: OpenMiningChannelError([^)]*)" "$W/tproxy4.log" | head -1)"
	sri_finish
fi

START=$(date +%s)
while :; do
	GOT=$(credit | tail -1)
	[ "$GOT" -ge 2 ] && break
	[ $(($(date +%s) - START)) -lt "$TIMEOUT" ] || break
	sleep 5
done
ELAPSED=$(($(date +%s) - START))
credit | sed '$d'
stop_all

BLOCKS=$(node_blocks)
OPENED=$(grep -c "Received: OpenExtendedMiningChannelSuccess" "$W/tproxy4.log" || true)
FORWARDED=$(grep -c "valid share, forwarding it to upstream" "$W/tproxy4.log" || true)
ACCEPTED=$(grep -c "Received: SubmitSharesSuccess" "$W/tproxy4.log" || true)
STALE=$(grep "Received: SubmitSharesError" "$W/tproxy4.log" | grep -c "stale-share" || true)
REFUSED=$(grep "Received: SubmitSharesError" "$W/tproxy4.log" | grep -v "stale-share" | grep -o "error_code=[a-z-]*" | sort | uniq -c | tr '\n' ' ' || true)
if [ "$OPENED" -eq 1 ]; then
	result PASS aggregated "one upstream channel carries all $MINERS miners"
else
	result FAIL aggregated "tProxy opened $OPENED upstream channels for $MINERS miners"
fi
if [ "$GOT" -ge 2 ]; then
	result PASS miners "blocks from $GOT different V1 miners after $ELAPSED s"
else
	result FAIL miners "only $GOT miners found a block in $TIMEOUT s"
fi
if [ "$ACCEPTED" -ge "$BLOCKS" ] && [ "$BLOCKS" -ge 2 ]; then
	result PASS blocks "$ACCEPTED shares accepted, $BLOCKS blocks submitted and accepted by the node"
else
	result FAIL blocks "$ACCEPTED shares accepted, $BLOCKS blocks accepted by the node"
fi
if [ -z "$REFUSED" ]; then
	result PASS forwarded "tProxy forwarded $FORWARDED shares: $ACCEPTED accepted, $STALE stale, none refused"
else
	result FAIL forwarded "tProxy forwarded $FORWARDED shares, refused: $REFUSED"
fi

# probe <name> <downstream_extranonce2_size> <port>: open a channel with one
# miner, print what tProxy asked and was answered
probe() {
	start_tproxy "$1" "$2" "$3"
	start_miner "probe$2" "$3" 1
	wait_for "$W/$1.log" "OpenExtendedMiningChannelSuccess\|OpenMiningChannelError" 300 || true
	PROBE_REQ=$(grep -o "min_extranonce_size: [0-9]*" "$W/$1.log" | head -1)
	PROBE_ERR=$(grep -o "Received: OpenMiningChannelError([^)]*)" "$W/$1.log" | head -1 | sed 's/Received: //')
	grep -q "OpenExtendedMiningChannelSuccess" "$W/$1.log" && PROBE_OK=1 || PROBE_OK=0
	stop_all
}

echo "== downstream_extranonce2_size 6: 8 bytes upstream"
probe tproxy6 6 $((TP + 1))
if [ "$PROBE_REQ" = "min_extranonce_size: 8" ] && [ $PROBE_OK -eq 1 ]; then
	result PASS extranonce2-size-6 "tProxy asked $PROBE_REQ, channel opened"
else
	result FAIL extranonce2-size-6 "tProxy asked $PROBE_REQ: ${PROBE_ERR:-no channel}"
fi

echo "== downstream_extranonce2_size 7: 9 bytes upstream"
probe tproxy7 7 $((TP + 2))
if [ $PROBE_OK -eq 1 ]; then
	result INFO extranonce2-size-7 "tProxy asked $PROBE_REQ, channel opened: this gateway rolls more than 8 bytes"
elif [ -n "$PROBE_ERR" ]; then
	# DATUM's extranonce leaves 8 rollable bytes, so refusing 9 is the
	# gateway's limit, not a fault
	result INFO extranonce2-size-7 "tProxy asked $PROBE_REQ, gateway answered $PROBE_ERR; tProxy then exits"
else
	result FAIL extranonce2-size-7 "tProxy asked $PROBE_REQ and got no answer"
fi
sri_finish
