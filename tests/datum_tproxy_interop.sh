#!/bin/sh
# Stratum V1 miners through the SRI Translator Proxy into the patched DATUM
# Gateway: fake bitcoind -> DATUM Gateway -> SV2 -> tProxy (sv2-apps
# translator_sv2) -> Stratum V1 -> several CPU miners.
#
# This is how OCEAN's integration plan brings V1 hardware to the gateway:
# tProxy in aggregated mode, every miner behind one extended channel.  The
# test checks:
#   1. tProxy asks for downstream_extranonce2_size + 2 rollable bytes (the 2
#      hold its per-miner index), and the gateway opens one channel with its
#      8 bytes for all the miners;
#   2. shares from at least two different V1 miners are accepted and each is
#      a block the node accepts.  A block is credited to the miner whose
#      extranonce1 (from tProxy's monitoring API) is in its coinbase
#      scriptSig;
#   3. the gateway refused nothing tProxy forwarded, except stale shares
#      that raced a new block;
#   4. downstream_extranonce2_size 6 (8 bytes upstream) is the largest that
#      opens a channel; 7 asks for 9 and is refused with
#      extranonce-size-unsupported.
#
# The node runs at nbits 1d00ffff, a network target equal to the gateway's
# difficulty-1 floor.  At regtest difficulty tProxy would forward every
# share as a block candidate, since each one meets the network target, and
# the gateway refuses those under difficulty 1 (DATUM's V1 server does the
# same); datum/README.md has the details.
#
#   tests/datum_tproxy_interop.sh <datum_gateway> <translator_sv2> <cpuminer>
#
# <cpuminer> is cpuminer-opt or pooler's minerd, anything that takes
# "-a sha256d -o stratum+tcp://host:port -u user -p pass -t threads".  Each
# block is a difficulty-1 share, 2^32 hashes: use a build with the SHA
# extensions.  MINERS (3), MINER_THREADS (4) and TIMEOUT (900 s) tune it.
set -eu
DATUM="$1"
# the gateway runs from its work directory, so a relative path must be resolved first
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
TPROXY="$2"
CPUMINER="$3"
MINERS=${MINERS:-3}
MINER_THREADS=${MINER_THREADS:-4}
TIMEOUT=${TIMEOUT:-900}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
NODE_PID=""
DATUM_PID=""
TPROXY_PID=""
MINER_PIDS=""
# KEEP_WORKDIR=1 leaves the logs behind for inspection
trap 'kill $NODE_PID $DATUM_PID $TPROXY_PID $MINER_PIDS 2>/dev/null; [ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
# ten ports per instance, below Linux's ephemeral range; a different block
# from the other datum tests so they can run side by side
BASE=$((28000 + ($$ % 200) * 10))
RPC=$BASE
V1=$((BASE + 1))
V2=$((BASE + 2))
API=$((BASE + 3))
TP=$((BASE + 4))
MON=$((BASE + 7))

wait_for() {
	i=0
	while ! grep -q "$2" "$1" 2>/dev/null; do
		i=$((i + 1)); [ $i -lt "${3:-600}" ] || { echo "timeout waiting for \"$2\" in $1"; tail -20 "$1"; exit 1; }
		sleep 0.1
	done
}

python3 "$HERE/fake_bitcoind.py" --port $RPC --nbits 1d00ffff --state "$W/state.json" > "$W/node.log" 2>&1 &
NODE_PID=$!
wait_for "$W/node.log" listening 300

cat > "$W/datum.json" <<JSON
{
	"bitcoind": { "rpcuser": "x", "rpcpassword": "y", "rpcurl": "http://127.0.0.1:$RPC", "work_update_seconds": 5, "notify_fallback": true },
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "vardiff_min": 1, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, "authority_key_file": "$W/authority.key", "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "tproxy" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "" },
	"logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
	"datum": { "pool_host": "", "pooled_mining_only": false }
}
JSON

(cd "$W" && exec "$DATUM" -c "$W/datum.json" > "$W/datum.log" 2>&1) &
DATUM_PID=$!
# "Init complete" is logged before the listener thread binds; this line is not
wait_for "$W/datum.log" "DATUM Socket listener thread active for 'Stratum V2 Server'"
AUTH=$(sed -n 's/.*authority public key: //p' "$W/datum.log" | head -1)
echo "datum up, authority $AUTH"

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
	RUST_LOG=info "$TPROXY" -c "$W/$1.toml" > "$W/$1.log" 2>&1 &
	TPROXY_PID=$!
	wait_for "$W/$1.log" "Translator Proxy: listening on 127.0.0.1:$3"
}

# start_miner <name> <sv1 port> <threads>
start_miner() {
	"$CPUMINER" -a sha256d -o stratum+tcp://127.0.0.1:$2 -u "$1" -p x -t "$3" > "$W/$1.log" 2>&1 &
	MINER_PIDS="$MINER_PIDS $!"
}

stop_all() {
	kill $TPROXY_PID $MINER_PIDS 2>/dev/null || true
	wait $TPROXY_PID $MINER_PIDS 2>/dev/null || true
	TPROXY_PID=""
	MINER_PIDS=""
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
wait_for "$W/datum.log" "SV2 extended channel .* opened"
grep -o "min_extranonce_size: [0-9]*" "$W/tproxy4.log" | head -1
grep -q "min_extranonce_size: 6" "$W/tproxy4.log" || { echo "tProxy did not ask for 4 + 2 bytes"; exit 1; }
grep -o "extranonce_size: [0-9]*, extranonce_prefix: InnerOwned { len: [0-9]*, data: [0-9a-f]* }" "$W/tproxy4.log" | head -1
sed -n 's/.*\(SV2 extended channel .* opened for [^ ]*\).*/\1/p' "$W/datum.log"

START=$(date +%s)
while :; do
	GOT=$(credit | tail -1)
	[ "$GOT" -ge 2 ] && break
	[ $(($(date +%s) - START)) -lt "$TIMEOUT" ] || { echo "only $GOT miners found a block in $TIMEOUT s"; credit; exit 1; }
	sleep 5
done
echo "after $(($(date +%s) - START)) s:"
credit | sed '$d'
stop_all

BLOCKS=$(python3 -c "import json;print(len(json.load(open('$W/state.json'))['blocks']))")
CHANNELS=$(grep -c "SV2 extended channel .* opened" "$W/datum.log" || true)
[ "$CHANNELS" -eq 1 ] || { echo "expected one aggregated channel, the gateway opened $CHANNELS"; exit 1; }
FORWARDED=$(grep -c "valid share, forwarding it to upstream" "$W/tproxy4.log" || true)
ACCEPTED=$(grep -c "Received: SubmitSharesSuccess" "$W/tproxy4.log" || true)
STALE=$(grep "Received: SubmitSharesError" "$W/tproxy4.log" | grep -c "stale-share" || true)
echo "tProxy forwarded $FORWARDED shares: $ACCEPTED accepted, $STALE stale; the node accepted $BLOCKS blocks"
if grep "Received: SubmitSharesError" "$W/tproxy4.log" | grep -v "stale-share"; then
	echo "the gateway refused shares tProxy forwarded"; exit 1
fi
[ "$ACCEPTED" -ge "$BLOCKS" ] || { echo "fewer accepted shares than blocks"; exit 1; }
OK=$(grep -c "submitted to upstream node successfully" "$W/datum.log" || true)
[ "$OK" -ge "$BLOCKS" ] || { echo "only $OK successful submissions for $BLOCKS blocks"; exit 1; }

echo "== downstream_extranonce2_size 6: 8 bytes upstream, the most the gateway rolls"
start_tproxy tproxy6 6 $((TP + 1))
start_miner probe6 $((TP + 1)) 1
wait_for "$W/tproxy6.log" "OpenExtendedMiningChannelSuccess\|OpenMiningChannelError"
grep -o "min_extranonce_size: [0-9]*" "$W/tproxy6.log" | head -1
grep -q "min_extranonce_size: 8" "$W/tproxy6.log" || { echo "tProxy did not ask for 6 + 2 bytes"; exit 1; }
grep -q "OpenExtendedMiningChannelSuccess" "$W/tproxy6.log" || { echo "the gateway refused 8 bytes"; grep OpenMiningChannelError "$W/tproxy6.log"; exit 1; }
echo "channel opened"
stop_all

echo "== downstream_extranonce2_size 7: 9 bytes upstream, refused"
start_tproxy tproxy7 7 $((TP + 2))
start_miner probe7 $((TP + 2)) 1
wait_for "$W/tproxy7.log" "OpenExtendedMiningChannelSuccess\|OpenMiningChannelError"
grep -o "min_extranonce_size: [0-9]*" "$W/tproxy7.log" | head -1
grep -q "min_extranonce_size: 9" "$W/tproxy7.log" || { echo "tProxy did not ask for 7 + 2 bytes"; exit 1; }
grep -q "OpenMiningChannelError(request_id: 1, error_code: extranonce-size-unsupported)" "$W/tproxy7.log" || { echo "expected extranonce-size-unsupported"; grep -i "OpenExtendedMiningChannel" "$W/tproxy7.log"; exit 1; }
grep -o "Received: OpenMiningChannelError([^)]*)" "$W/tproxy7.log" | head -1
grep -q "asked for 9 rollable extranonce bytes" "$W/datum.log" || { echo "the gateway did not log the refusal"; exit 1; }
stop_all

H=$(python3 -c "import json;print(json.load(open('$W/state.json'))['height'])")
echo "datum tproxy interop: $BLOCKS blocks from V1 miners through one aggregated channel, chain height $H"
