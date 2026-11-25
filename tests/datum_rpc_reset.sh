#!/bin/sh
# The gateway keeps fetching templates when the node resets a kept-alive
# connection.
#
# DATUM reuses its connections to the node. When the node closed one while
# the path between them was down, the gateway's next request on it gets a
# TCP reset, and curl has to send the request again on a new connection.
# tests/rpc_reset_proxy.py does that to every connection: the first request
# is answered, the second is reset. Templates come every 5 s for RUN_S
# seconds (30); not one fetch may fail, and the proxy must have reset connections.
#
# On the live gateway this wedged the template thread: with libcurl 8.14
# every later request failed with "necessary data rewind was not possible"
# until a restart (datum/patches/0002-jsonrpc-rewind-request.patch).
#
#   tests/datum_rpc_reset.sh <datum_gateway>
set -eu
DATUM="$1"
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
SECONDS_RUN=${RUN_S:-30}
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/dev_credentials.sh"
W=$(mktemp -d)
NODE_PID=""
PROXY_PID=""
DATUM_PID=""
trap 'kill $NODE_PID $PROXY_PID $DATUM_PID 2>/dev/null; [ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
BASE=$((26000 + ($$ % 200) * 10))
RPC=$BASE
PROXY=$((BASE + 1))
V1=$((BASE + 2))
V2=$((BASE + 3))
API=$((BASE + 4))

python3 "$HERE/fake_bitcoind.py" --port $RPC --state "$W/state.json" > "$W/node.log" 2>&1 &
NODE_PID=$!
python3 "$HERE/rpc_reset_proxy.py" --port $PROXY --upstream $RPC > "$W/proxy.log" 2>&1 &
PROXY_PID=$!
i=0; while ! { grep -q listening "$W/node.log" && grep -q listening "$W/proxy.log"; } 2>/dev/null; do i=$((i+1)); [ $i -lt 300 ] || { cat "$W/node.log" "$W/proxy.log"; exit 1; }; sleep 0.1; done

cat > "$W/datum.json" <<JSON
{
	"bitcoind": { "rpcuser": "x", "rpcpassword": "y", "rpcurl": "http://127.0.0.1:$PROXY", "work_update_seconds": 5, "notify_fallback": true },
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, $SV2_DEV_KEYS, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "rpc-reset" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "" },
	"logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
	"datum": { "pool_host": "", "pooled_mining_only": false }
}
JSON

(cd "$W" && exec "$DATUM" -c "$W/datum.json" > "$W/datum.log" 2>&1) &
DATUM_PID=$!
sleep "$SECONDS_RUN"

TEMPLATES=$(grep -c "DEBUG: height: " "$W/datum.log" || true)
FAILED=$(grep -c "Could not fetch new template" "$W/datum.log" || true)
RESETS=$(grep -c "^reset " "$W/proxy.log" || true)
echo "$SECONDS_RUN s: $TEMPLATES templates, $FAILED failed fetches, $RESETS connections reset by the node"
[ "$RESETS" -ge 2 ] || { echo "the proxy reset fewer than 2 connections: the gateway did not reuse them"; exit 1; }
[ "$FAILED" -eq 0 ] || { echo "template fetches failed when a reused connection was reset:"; sed -n 's/.*HTTP request failed: //p' "$W/datum.log" | sort | uniq -c | head -5; exit 1; }
[ "$TEMPLATES" -ge $((SECONDS_RUN / 5 - 2)) ] || { echo "only $TEMPLATES templates in $SECONDS_RUN s"; tail -20 "$W/datum.log"; exit 1; }
echo "PASS: the gateway kept fetching templates while the node reset its kept-alive connections"
