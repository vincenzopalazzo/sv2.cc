#!/bin/sh
# The gateway on a key file issued where the authority key is kept
# (stratum_v2.active_static_key): what it refuses at startup, a miner that
# pins another authority is refused, and a renewed key file is taken
# without a restart while a miner connected before keeps its session.  A
# bad file put in its place is refused and the certificate in use stays.
#
#   tests/datum_key_file.sh <datum_gateway> <sv2_miner_sim> <sv2_cert>
#
# The gateway reads a changed key file on its minute tick, so this takes
# two to three minutes.  No share is mined.
set -eu
DATUM="$1"
# the gateway runs from its work directory, so relative paths must be resolved first
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
MINER="$2"
CERT="$3"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/dev_credentials.sh"
W=$(mktemp -d)
NODE_PID=""
DATUM_PID=""
LONG_PID=""
trap 'kill $NODE_PID $DATUM_PID $LONG_PID 2>/dev/null; [ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
BASE=$((25000 + ($$ % 200) * 10))
RPC=$BASE
V1=$((BASE + 1))
V2=$((BASE + 2))
API=$((BASE + 3))
fail() { echo "FAIL: $*"; tail -20 "$W/datum.log" 2>/dev/null; exit 1; }
field() { sed -n "s/^$1 = \"\(.*\)\"\$/\1/p" "$2"; }
wait_log() { i=0; while ! grep -q "$1" "$W/datum.log" 2>/dev/null; do i=$((i+1)); [ $i -lt "$2" ] || fail "no \"$1\" in the gateway log"; sleep 0.1; done; }

python3 "$HERE/fake_bitcoind.py" --port $RPC --state "$W/state.json" > "$W/node.log" 2>&1 &
NODE_PID=$!
i=0; while ! grep -q listening "$W/node.log" 2>/dev/null; do i=$((i+1)); [ $i -lt 300 ] || { cat "$W/node.log"; exit 1; }; sleep 0.1; done

# the authority, kept where the gateway does not run
"$CERT" keygen > "$W/authority"
AUTH=$(field public_key "$W/authority")
issue() { SV2_AUTHORITY_SECRET_KEY=$(field secret_key "$W/authority") "$CERT" issue-certificate --valid-from "$1" --valid-for "$2" --toml "$3" > /dev/null; }
NOW=$(date +%s)

config() {
	cat > "$W/datum.json" <<JSON
{
	"bitcoind": { "rpcuser": "x", "rpcpassword": "y", "rpcurl": "http://127.0.0.1:$RPC", "work_update_seconds": 5, "notify_fallback": true },
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "vardiff_min": 1, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, $1, "max_threads": 1, "max_clients_per_thread": 16, "max_clients": 16 },
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "key-file" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "" },
	"logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
	"datum": { "pool_host": "", "pooled_mining_only": false }
}
JSON
}
start() {
	(cd "$W" && exec "$DATUM" -c "$W/datum.json" > "$W/datum.log" 2>&1) &
	DATUM_PID=$!
}
# refused <stratum_v2 members> <what the log must say>: the gateway stops at startup
refused() {
	config "$1"
	start
	i=0; while kill -0 $DATUM_PID 2>/dev/null; do i=$((i+1)); [ $i -lt 300 ] || fail "the gateway started with $1"; sleep 0.1; done
	DATUM_PID=""
	grep -q "$2" "$W/datum.log" || fail "the refusal of $1 does not say \"$2\""
	echo "refused at startup: $2"
}
miner() { "$MINER" --port $V2 --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.$1 --jobs 1 --authority "$2" > "$W/$1.log" 2>&1; }

issue $((NOW - 60)) 3600 "$W/key1.toml"
issue 1000 60 "$W/expired.toml"
cp "$W/key1.toml" "$W/open.toml"
chmod 644 "$W/open.toml"
refused "\"authority_key_file\": \"$W/authority.key\"" "authority_key_file and certificate_validity_hours are not accepted"
refused "\"listen_addr\": \"127.0.0.1\"" "needs a static key and a certificate issued for it"
refused "\"static_private_key\": \"$SV2_DEV_STATIC_KEY\"" "certificate is missing"
refused "\"active_static_key\": \"$W/none.toml\"" "the file cannot be opened"
refused "\"active_static_key\": \"$W/open.toml\"" "users other than its owner can access the file"
refused "\"active_static_key\": \"$W/expired.toml\"" "the certificate is not valid now: it is valid from"
refused "\"active_static_key\": \"$W/key1.toml\", \"authority_public_key\": \"$SV2_DEV_AUTHORITY\"" "is not signed by authority $SV2_DEV_AUTHORITY"

cp -p "$W/key1.toml" "$W/key.toml"
config "\"active_static_key\": \"$W/key.toml\""
start
wait_log "DATUM Socket listener thread active for 'Stratum V2 Server'" 600
grep -q "authority public key: $AUTH" "$W/datum.log" || fail "the gateway serves another authority key"
echo "gateway up on its key file, authority $AUTH"

miner first "$AUTH" || fail "a miner pinning the authority was refused"
if miner wrong "$SV2_DEV_AUTHORITY"; then fail "a miner pinning another authority got in"; fi
grep -q "certificate rejected" "$W/wrong.log" || fail "the other authority's miner: $(tail -1 "$W/wrong.log")"
echo "the authority's miner got in, another authority's was refused"

# a miner that stays: its second job activation comes after the renewal
"$MINER" --port $V2 --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.long --jobs 2 --authority "$AUTH" > "$W/long.log" 2>&1 &
LONG_PID=$!
i=0; while ! grep -q "handshake complete" "$W/long.log" 2>/dev/null; do i=$((i+1)); [ $i -lt 300 ] || fail "the long miner did not connect"; sleep 0.1; done

# renewal: a new static key with a new certificate, renamed into place
issue $((NOW - 60)) 7200 "$W/key2.toml"
UNTIL=$("$CERT" inspect-certificate "$(field certificate "$W/key2.toml")" | sed -n 's/^not_valid_after = [0-9]*  # //p')
mv "$W/key2.toml" "$W/key.toml"
wait_log "took the renewed key file $W/key.toml, certificate valid until $UNTIL" 900
miner renewed "$AUTH" || fail "a miner was refused after the renewal"
curl -s -o /dev/null --data-binary '{"method":"setnbits","params":["207ffff0"],"id":1}' "http://127.0.0.1:$RPC/"
wait $LONG_PID || fail "the miner connected before the renewal lost its session: $(tail -3 "$W/long.log")"
LONG_PID=""
echo "renewed without a restart; the miner connected before kept its session"

# a bad file in its place is refused, and the certificate in use stays
printf 'static_private_key = "%s"\n' "$SV2_DEV_STATIC_KEY" > "$W/bad.toml"
chmod 600 "$W/bad.toml"
mv "$W/bad.toml" "$W/key.toml"
wait_log "refused the key file $W/key.toml (certificate is missing)" 900
miner after_bad "$AUTH" || fail "a miner was refused after a bad key file"
echo "a bad key file was refused; the renewed certificate stays"

# one out of its window is refused once, not again on every check
cp -p "$W/expired.toml" "$W/key.toml"
wait_log "refused the key file $W/key.toml (the certificate is not valid now" 900
sleep 65
n=$(grep -c "refused the key file $W/key.toml (the certificate is not valid now" "$W/datum.log")
[ "$n" -eq 1 ] || fail "the expired key file was refused $n times in two checks"
echo "an expired key file was refused once"

echo "datum_key_file: all checks passed"
