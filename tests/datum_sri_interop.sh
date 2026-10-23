#!/bin/sh
# The SRI reference crates against the patched DATUM Gateway itself:
# fake bitcoind -> DATUM Gateway -> SV2 -> sri_peer (Rust, SRI crates).
#
# sri_peer runs the handshake with the gateway's authority key, opens an
# extended channel, mines one share on the gateway's job and expects
# SubmitShares.Success; then the same on a standard channel, where the
# gateway computes the merkle root.  The fake node has regtest difficulty,
# so each accepted share is also a block the gateway must submit, and the
# second channel has to follow the gateway to the tip the first one made.
# A third connection pins the wrong authority key and must be refused.
#
# Difficulty 1 is the gateway's floor, 2^32 hashes per share; sri_peer
# searches on every core with the SHA extensions, so each share takes
# seconds, not the minutes of a plain software hash.
#
#   tests/datum_sri_interop.sh <datum_gateway> <sri_peer>
set -eu
DATUM="$1"
# the gateway runs from its work directory, so a relative path must be resolved first
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
SRI="$2"
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
NODE_PID=""
DATUM_PID=""
# KEEP_WORKDIR=1 leaves the logs behind for inspection
trap 'kill $NODE_PID $DATUM_PID 2>/dev/null; [ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
# ten ports per instance, below Linux's ephemeral range; a different block
# from the other datum tests so they can run side by side
BASE=$((26000 + ($$ % 200) * 10))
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
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "sri-interop" },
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

run_sri() {
	name="$1"; shift
	if ! "$SRI" initiator 127.0.0.1:$V2 "$@" > "$W/$name.log" 2>&1; then
		echo "sri_peer ($name) failed"; cat "$W/$name.log"
		echo "--- gateway log"; grep SV2 "$W/datum.log" | tail -20
		exit 1
	fi
	grep -E "^(SetupConnectionSuccess|Open|NewExtendedMiningJob|NewMiningJob|SetNewPrevHash|found share|SubmitSharesSuccess|INTEROP)" "$W/$name.log"
	echo "($(grep -c "^work update" "$W/$name.log" || true) routine job updates during the search)"
	grep -q "INTEROP OK" "$W/$name.log"
}

echo "== SRI initiator -> gateway (extended channel)"
run_sri extended "$AUTH"
echo "== SRI initiator -> gateway (standard channel)"
run_sri standard "$AUTH" standard

echo "== SRI initiator pinning the wrong authority key is refused"
# secp256k1's generator, a valid key the gateway does not hold
WRONG=79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
if "$SRI" initiator 127.0.0.1:$V2 $WRONG > "$W/wrong.log" 2>&1; then
	echo "expected certificate rejection"; cat "$W/wrong.log"; exit 1
fi
grep -q "step_2" "$W/wrong.log" || { echo "refused for the wrong reason"; cat "$W/wrong.log"; exit 1; }
echo "refused: $(grep -o 'step_2[^"]*' "$W/wrong.log" | head -1)"

sleep 2
echo "--- gateway log (SV2 and block lines)"
grep -E "SV2|BLOCK FOUND|submitblock|NEW NETWORK BLOCK" "$W/datum.log" | grep -v "DEBUG: New SV2 client" | tail -30
echo "---"
FOUND=$(grep -c "BLOCK FOUND (SV2)" "$W/datum.log" || true)
[ "$FOUND" -ge 2 ] || { echo "DATUM reported $FOUND blocks, expected 2"; exit 1; }
OK=$(grep -c "submitted to upstream node successfully" "$W/datum.log" || true)
[ "$OK" -ge 2 ] || { echo "only $OK successful submissions for 2 blocks"; exit 1; }
H=$(python3 -c "import json;print(json.load(open('$W/state.json'))['height'])")
[ "$H" -ge 102 ] || { echo "fake node height is $H, expected at least 102"; cat "$W/node.log"; exit 1; }
# the wrong-key connection fails on SRI's side; the gateway itself must not
# have refused anything SRI sent
if grep -E "SV2 frame from .* rejected|SV2 handshake failed|unhandled message type" "$W/datum.log"; then
	echo "gateway refused SRI input"; exit 1
fi
echo "datum sri interop: extended and standard channels accepted, 2 blocks, chain height $H"
