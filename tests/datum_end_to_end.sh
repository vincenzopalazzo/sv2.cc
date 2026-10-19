#!/bin/sh
# Full chain: fake bitcoind -> DATUM Gateway (patched) -> SV2 -> sv2_miner_sim.
#
# The fake node hands out regtest-difficulty templates, so the first share
# DATUM accepts at difficulty 1 is a block: DATUM must submit it, the node
# must accept it, and DATUM must move every SV2 channel to the new tip.
# Finding a difficulty-1 share is 2^32 hashes of CPU work; with the SHA
# extensions and four cores that is a few minutes.  Use a release build of
# sv2_miner_sim: a sanitizer build hashes six times slower.
#
#   tests/datum_end_to_end.sh <datum_gateway> <sv2_miner_sim> [blocks]
set -eu
DATUM="$1"
# the gateway runs from its work directory, so a relative path must be resolved first
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
MINER="$2"
BLOCKS="${3:-1}"
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
NODE_PID=""
DATUM_PID=""
# KEEP_WORKDIR=1 leaves the logs behind for inspection
trap 'kill $NODE_PID $DATUM_PID 2>/dev/null; [ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
# ten ports per instance so concurrent runs never overlap, below Linux's
# ephemeral range (32768 and up) so no outgoing connection holds one
BASE=$((24000 + ($$ % 200) * 10))
RPC=$BASE
V1=$((BASE + 1))
V2=$((BASE + 2))
API=$((BASE + 3))

python3 "$HERE/fake_bitcoind.py" --port $RPC --state "$W/state.json" > "$W/node.log" 2>&1 &
NODE_PID=$!
i=0; while ! grep -q listening "$W/node.log" 2>/dev/null; do i=$((i+1)); [ $i -lt 300 ] || { cat "$W/node.log"; exit 1; }; sleep 0.1; done

cat > "$W/datum.json" <<JSON
{
	"bitcoind": { "rpcuser": "x", "rpcpassword": "y", "rpcurl": "http://127.0.0.1:$RPC", "work_update_seconds": 5, "notify_fallback": true },
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "vardiff_min": 1, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, "authority_key_file": "$W/authority.key", "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "end-to-end" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "" },
	"logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
	"datum": { "pool_host": "", "pooled_mining_only": false }
}
JSON

(cd "$W" && exec "$DATUM" -c "$W/datum.json" > "$W/datum.log" 2>&1) &
DATUM_PID=$!
# "Init complete" is logged before the listener thread binds; this line is not
i=0; while ! grep -q "DATUM Socket listener thread active for 'Stratum V2 Server'" "$W/datum.log" 2>/dev/null; do i=$((i+1)); [ $i -lt 600 ] || { cat "$W/datum.log"; exit 1; }; sleep 0.1; done
AUTH=$(sed -n 's/.*authority public key: //p' "$W/datum.log" | head -1)
echo "datum up, authority $AUTH"

# The miner keeps mining until DATUM has accepted BLOCKS shares; on this
# chain each one is a block.
MINER_RC=0
"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.e2e --shares "$BLOCKS" > "$W/miner.log" 2>&1 || MINER_RC=$?
grep -E "found share|SubmitShares|activates|done:|diff=|abandon|exhausted" "$W/miner.log"
[ "$MINER_RC" -eq 0 ] || { echo "miner exited with $MINER_RC"; tail -20 "$W/miner.log"; exit 1; }

sleep 2
echo "--- gateway log (SV2 and block lines)"
grep -E "SV2|BLOCK FOUND|submitblock|NEW NETWORK BLOCK|Empty work" "$W/datum.log" | grep -v "DEBUG: New SV2 client" | tail -40
echo "---"
grep -q "BLOCK FOUND (SV2)" "$W/datum.log" || { echo "DATUM did not report a block"; tail -30 "$W/datum.log"; exit 1; }
# DATUM submits each block twice (redundant thread plus synchronous call);
# at least one copy per block must have been accepted
OK=$(grep -c "submitted to upstream node successfully" "$W/datum.log" || true)
[ "$OK" -ge "$BLOCKS" ] || { echo "only $OK successful submissions for $BLOCKS blocks"; exit 1; }
H=$(python3 -c "import json;print(json.load(open('$W/state.json'))['height'])")
[ "$H" -ge $((100 + BLOCKS)) ] || { echo "fake node height is $H, expected at least $((100 + BLOCKS))"; cat "$W/node.log"; exit 1; }
grep -q "accepted block" "$W/node.log"

# the dashboard shows the SV2 server and the key miners must pin
curl -s "http://127.0.0.1:$API/" > "$W/home.html" || { echo "dashboard not reachable"; exit 1; }
grep -q "Stratum V2 Server Info" "$W/home.html" || { echo "dashboard lacks the SV2 section"; exit 1; }
grep -q "$AUTH" "$W/home.html" || { echo "dashboard lacks the authority key"; exit 1; }
grep -q "Listening on port $V2" "$W/home.html" || { echo "dashboard lacks the SV2 status"; exit 1; }
echo "datum end-to-end: $BLOCKS blocks mined over SV2, chain height $H"
