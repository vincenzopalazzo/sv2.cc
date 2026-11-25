#!/bin/sh
# Mine through the patched DATUM Gateway with ESP-Miner's SV2 client code.
#
# Regtest mode (default): starts its own bitcoind, fills the mempool so jobs
# carry a merkle path, and checks that every block the "Bitaxe" finds is
# accepted by Bitcoin Core.
#
#   BITCOIN_BIN=/path/with/bitcoind tests/bitaxe/run.sh <datum_gateway> <bitaxe_host> [blocks]
#
# External node mode: point the gateway at an existing node (any network)
# and check that the device connects, gets work and has a share accepted.
# Nothing is sent to a pool: the gateway runs non-pooled.
#
#   NODE_RPC_URL=http://host:8332 NODE_RPC_USER=u NODE_RPC_PASS=p \
#   PAYOUT_ADDRESS=bc1q... tests/bitaxe/run.sh <datum_gateway> <bitaxe_host> [shares]
#
# KEEP=1 keeps the work directory and its logs.
set -eu
GW="$1"; BX="$2"; N="${3:-2}"
# the gateway runs from its work directory, so a relative path must be resolved first
case "$GW" in /*) ;; *) GW="$PWD/$GW" ;; esac
. "$(cd "$(dirname "$0")/.." && pwd)/dev_credentials.sh"
W=$(mktemp -d); NODE_UP=0; GW_PID=""; BX_PID=""
# below Linux's ephemeral range (32768 and up), so no outgoing connection holds one
BASE=$((28000 + ($$ % 200) * 10)); RPC=$BASE; P2P=$((BASE+1)); V1=$((BASE+2)); V2=$((BASE+3)); API=$((BASE+4))
CLI() { "$BITCOIN_BIN/bitcoin-cli" -regtest -datadir="$W/node" -rpcport=$RPC -rpcuser=x -rpcpassword=y "$@"; }
cleanup() {
	[ -n "$BX_PID" ] && kill $BX_PID 2>/dev/null
	[ -n "$GW_PID" ] && kill $GW_PID 2>/dev/null
	[ $NODE_UP = 1 ] && CLI stop > /dev/null 2>&1
	sleep 1
	if [ -n "${KEEP:-}" ]; then echo "logs in $W"; else rm -rf "$W"; fi
}
trap cleanup EXIT

if [ -n "${NODE_RPC_URL:-}" ]; then
	MODE=external
	RPCURL="$NODE_RPC_URL"; RPCUSER="${NODE_RPC_USER:-}"; RPCPASS="${NODE_RPC_PASS:-}"
	PAYOUT="${PAYOUT_ADDRESS:?set PAYOUT_ADDRESS to an address on the node's network}"
	echo "external node $RPCURL, payout $PAYOUT"
else
	MODE=regtest
	: "${BITCOIN_BIN:?set BITCOIN_BIN to the directory holding bitcoind and bitcoin-cli}"
	RPCURL="http://127.0.0.1:$RPC"; RPCUSER=x; RPCPASS=y
	# DATUM only parses bc/tb addresses; regtest accepts any output script.
	PAYOUT=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx
	mkdir -p "$W/node"
	"$BITCOIN_BIN/bitcoind" -regtest -datadir="$W/node" -rpcport=$RPC -port=$P2P -rpcuser=x -rpcpassword=y -listen=0 -daemon=1 -printtoconsole=0 > /dev/null
	NODE_UP=1
	i=0; until CLI getblockcount > /dev/null 2>&1; do i=$((i+1)); [ $i -lt 150 ] || { echo "bitcoind did not start"; exit 1; }; sleep 0.2; done
	# The address is the BIP 173 test vector for the private key 1, so its
	# coinbases can be spent with that key's WIF and no wallet.  Coinbases
	# mature after 100 blocks.  Starting above height 16 also avoids DATUM
	# writing the BIP 34 height as a data push, which Bitcoin Core rejects
	# for heights 1-16 (it wants OP_1..OP_16).
	NTX=${NTX:-6}
	CLI generatetoaddress $((100 + NTX)) bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080 > /dev/null
	k=1; while [ $k -le $NTX ]; do
		CB=$(CLI getblock "$(CLI getblockhash $k)" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tx"][0])')
		IN=$(printf '[{"txid":"%s","vout":0}]' "$CB"); OUT='[{"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080":49.999}]'
		PREV=$(printf '[{"txid":"%s","vout":0,"scriptPubKey":"0014751e76e8199196d454941c45d1b3a323f1433bd6","amount":50}]' "$CB")
		SIG=$(CLI signrawtransactionwithkey "$(CLI createrawtransaction "$IN" "$OUT")" '["cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"]' "$PREV" \
			| python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["complete"], d; print(d["hex"])')
		CLI sendrawtransaction "$SIG" > /dev/null
		k=$((k+1))
	done
	echo "bitcoind regtest at height $(CLI getblockcount), $NTX transactions in the mempool"
fi

cat > "$W/datum.json" <<JSON
{
 "bitcoind": { "rpcuser": "$RPCUSER", "rpcpassword": "$RPCPASS", "rpcurl": "$RPCURL", "work_update_seconds": 15, "notify_fallback": true },
 "stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "vardiff_min": 1, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
 "stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, $SV2_DEV_KEYS, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
 "mining": { "pool_address": "$PAYOUT", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "bitaxe-test" },
 "api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "secret123" },
 "logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
 "datum": { "pool_host": "", "pooled_mining_only": false }
}
JSON
(cd "$W" && exec "$GW" -c "$W/datum.json" > "$W/gw.log" 2>&1) & GW_PID=$!
# "Init complete" is logged before the listener thread binds; this line is not
i=0; until grep -q "DATUM Socket listener thread active for 'Stratum V2 Server'" "$W/gw.log" 2>/dev/null; do
	i=$((i+1)); [ $i -lt 1200 ] || { tail -30 "$W/gw.log"; exit 1; }; sleep 0.1
done
AUTH=$(sed -n 's/.*authority public key: //p' "$W/gw.log" | head -1)
echo "gateway up, SV2 on 127.0.0.1:$V2, authority $AUTH"
[ $MODE = regtest ] && H0=$(CLI getblockcount)

"$BX" --port $V2 --authority "$AUTH" --user "$PAYOUT.bitaxe" --shares "$N" > "$W/bitaxe.log" 2>&1 & BX_PID=$!
i=0; until grep -q "Mining channel opened" "$W/bitaxe.log" 2>/dev/null; do
	i=$((i+1)); [ $i -lt 300 ] || { cat "$W/bitaxe.log"; exit 1; }; sleep 0.1
done
curl -s --digest --user admin:secret123 "http://127.0.0.1:$API/v1/stratum_v2_client_list" \
	| python3 -c 'import json,sys; d=json.load(sys.stdin); [print("gateway sees", t+"/"+c, v.get("auth_username"), "vdiff", v.get("vdiff"), "coinbase", v.get("coinbase")) for t,cs in d.items() for c,v in cs.items()]' || true
RC=0; wait $BX_PID || RC=$?; BX_PID=""
grep -E "certificate verified|\(bitaxe-host\)" "$W/bitaxe.log" | grep -vE "NewExtendedMiningJob .*future=0|Submitted share" | sed 's/^/  bitaxe | /'
REJ=$(grep -c "Share rejected" "$W/bitaxe.log" || true)
[ $RC -eq 0 ] || { echo "RESULT: FAIL, device exited $RC"; KEEP=1; exit 1; }
[ "$REJ" -eq 0 ] || { echo "RESULT: FAIL, $REJ shares rejected"; KEEP=1; exit 1; }
if [ $MODE = external ]; then
	echo "RESULT: OK, the ESP-Miner SV2 client connected and had $N shares accepted"
	exit 0
fi
sleep 3
H1=$(CLI getblockcount)
h=$((H0+1)); while [ $h -le $H1 ]; do
	echo "  block $h: $(CLI getblock "$(CLI getblockhash $h)" | python3 -c 'import json,sys; b=json.load(sys.stdin); print(len(b["tx"]), "txs,", b["confirmations"], "confirmations,", b["hash"])')"
	h=$((h+1))
done
if [ $((H1 - H0)) -ge "$N" ]; then
	echo "RESULT: OK, $((H1 - H0)) blocks mined by the ESP-Miner SV2 client and accepted by bitcoind"
else
	echo "RESULT: FAIL, node went from $H0 to $H1"; KEEP=1; exit 1
fi
