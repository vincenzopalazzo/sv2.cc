#!/bin/sh
# The gateway serves a certificate issued where the authority key is kept
# (stratum_v2.certificate_file, sv2-spec#234 section 4.8).
#
# sv2_cert makes an authority key in one directory and issues a bundle for
# the gateway in another; the gateway starts from the bundle with no
# authority secret on its side and must not create one. A miner pinning
# the authority key completes the handshake and takes a job; one pinning
# another key is refused. A renewed bundle dropped in while it runs is
# taken within a minute, with no restart: a bad one is refused and the old
# certificate stays, a good one (here from another authority, so the switch
# shows) serves the next handshakes, and a miner connected before keeps its
# session and gets the next tip. A miner that trusts both authority keys,
# as clients do while the authority key changes, gets in before and after. The gateway refuses to start on a
# certificate over another key and on a file that is not a bundle, and
# warns when an authority key file is still next to it.
#
# The SRI build cannot serve a pre-issued certificate until noise_sv2 can
# (stratum#2437); with SRI=1 the test checks that it refuses to start and
# says why.
#
#   tests/datum_certificate_file.sh <datum_gateway> <sv2_miner_sim> <sv2_cert>
set -eu
DATUM="$1"
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
MINER="$2"
CERT="$3"
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
NODE_PID=""
DATUM_PID=""
trap 'kill $NODE_PID $DATUM_PID 2>/dev/null; [ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
BASE=$((25000 + ($$ % 200) * 10))
RPC=$BASE
V1=$((BASE + 1))
V2=$((BASE + 2))
API=$((BASE + 3))
fail() { echo "FAIL: $*"; exit 1; }

python3 "$HERE/fake_bitcoind.py" --port $RPC --state "$W/state.json" > "$W/node.log" 2>&1 &
NODE_PID=$!
i=0; while ! grep -q listening "$W/node.log" 2>/dev/null; do i=$((i+1)); [ $i -lt 300 ] || { cat "$W/node.log"; exit 1; }; sleep 0.1; done

# where the authority key is kept, and the gateway's own directory
mkdir -p "$W/offline" "$W/gw"
"$CERT" keygen "$W/offline/authority.key" > "$W/keygen.log"
AUTH=$(sed -n 's/^authority public key.*: //p' "$W/keygen.log")
"$CERT" issue -a "$W/offline/authority.key" -o "$W/gw/server.bundle" -d 7 > /dev/null
"$CERT" keygen "$W/offline/other.key" > "$W/other.log"
OTHER=$(sed -n 's/^authority public key.*: //p' "$W/other.log")
"$CERT" issue -a "$W/offline/other.key" -o "$W/offline/other.bundle" -d 7 > /dev/null

# start <name> <certificate_file>: the gateway in $W/gw, its log in $W/<name>.log
start() {
	cat > "$W/$1.json" <<JSON
{
	"bitcoind": { "rpcuser": "x", "rpcpassword": "y", "rpcurl": "http://127.0.0.1:$RPC", "work_update_seconds": 5, "notify_fallback": true },
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, "certificate_file": "$2", "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "certificate" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "" },
	"logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
	"datum": { "pool_host": "", "pooled_mining_only": false }
}
JSON
	(cd "$W/gw" && exec "$DATUM" -c "$W/$1.json" > "$W/$1.log" 2>&1) &
	DATUM_PID=$!
}
# up: wait for the SV2 listener; down: wait for the process to exit, non-zero
up() {
	i=0; while ! grep -q "DATUM Socket listener thread active for 'Stratum V2 Server'" "$W/$1.log" 2>/dev/null; do
		i=$((i+1)); [ $i -lt 600 ] && kill -0 $DATUM_PID 2>/dev/null || { tail -20 "$W/$1.log"; fail "$1: the gateway did not come up"; }; sleep 0.1
	done
}
down() {
	i=0; while kill -0 $DATUM_PID 2>/dev/null; do i=$((i+1)); [ $i -lt 100 ] || fail "$1: the gateway kept running"; sleep 0.1; done
	if wait $DATUM_PID; then fail "$1: the gateway exited with 0"; fi
	DATUM_PID=""
}
stop() { kill $DATUM_PID 2>/dev/null; wait $DATUM_PID 2>/dev/null || true; DATUM_PID=""; }
# log_wait <log> <pattern> <seconds>: the certificate tick runs every minute
log_wait() {
	i=0; while ! grep -q "$2" "$1" 2>/dev/null; do i=$((i+1)); [ $i -lt $(($3 * 10)) ] || { tail -20 "$1"; fail "no \"$2\" in $1 after $3 s"; }; sleep 0.1; done
}
# install <bundle>: replace the gateway's bundle in one rename, as an operator would
install_bundle() { cp "$1" "$W/gw/next.bundle"; chmod 600 "$W/gw/next.bundle"; mv "$W/gw/next.bundle" "$W/gw/server.bundle"; }

if [ "${SRI:-0}" = 1 ]; then
	start sri "$W/gw/server.bundle"
	down sri
	grep -q "cannot serve a pre-issued certificate" "$W/sri.log" || { tail -20 "$W/sri.log"; fail "the SRI build did not say why it refused"; }
	echo "PASS: the SRI build refuses a pre-issued certificate and says why"
	exit 0
fi

# a bundle whose certificate is over another static key, from another authority
sed "s/^certificate .*/$(grep '^certificate ' "$W/offline/other.bundle")/" "$W/gw/server.bundle" > "$W/gw/swapped.bundle"
chmod 600 "$W/gw/swapped.bundle"
cp -p "$W/gw/server.bundle" "$W/offline/first.bundle"

start good "$W/gw/server.bundle"
up good
grep -q "authority public key: $AUTH\$" "$W/good.log" || fail "the gateway names another authority key"
grep -q "Stratum V2 certificate from $W/gw/server.bundle, valid from" "$W/good.log" || fail "no certificate line in the log"
if grep -q "is still on this host" "$W/good.log"; then fail "warned about an authority key file that is not there"; fi
[ ! -e "$W/gw/datum_sv2_authority.key" ] || fail "the gateway created an authority key file"

# a miner pinning the authority key takes a job; one pinning another key does not
"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.cert --jobs 1 > "$W/miner.log" 2>&1 || { tail -20 "$W/miner.log"; fail "a miner pinning the authority key was refused"; }
if "$MINER" --port $V2 --authority "$OTHER" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.other --jobs 1 > "$W/other-miner.log" 2>&1; then
	fail "a miner pinning another authority key was accepted"
fi

# renewal while running: a miner connected before stays connected throughout
"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.stays --jobs 2 > "$W/stays.log" 2>&1 &
STAYS_PID=$!
log_wait "$W/good.log" "sv2_open_channel.*stays" 30

# a bad bundle is refused and the certificate in use stays
install_bundle "$W/gw/swapped.bundle"
log_wait "$W/good.log" "Refusing the new Stratum V2 certificate bundle in $W/gw/server.bundle: the certificate is not the authority's signature" 130
"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.still --jobs 1 > "$W/still.log" 2>&1 || { tail -5 "$W/still.log"; fail "the gateway stopped serving its certificate after refusing a bad bundle"; }

# a miner trusting the old and the new authority key gets in on the old one
"$MINER" --port $V2 --authority "$AUTH" --authority "$OTHER" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.both --jobs 1 > "$W/both-before.log" 2>&1 || { tail -5 "$W/both-before.log"; fail "a miner trusting both keys was refused before the change"; }
grep -q "authenticated by authority key 1 of 2" "$W/both-before.log" || fail "the miner trusting both keys did not name the old one"

# a good one from another authority takes over without a restart
install_bundle "$W/offline/other.bundle"
log_wait "$W/good.log" "Stratum V2 certificate renewed from $W/gw/server.bundle" 130
log_wait "$W/good.log" "authority public key changed from $AUTH to $OTHER" 5
kill -0 $DATUM_PID 2>/dev/null || fail "the gateway exited during the renewal"
"$MINER" --port $V2 --authority "$OTHER" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.renewed --jobs 1 > "$W/renewed.log" 2>&1 || { tail -5 "$W/renewed.log"; fail "a miner pinning the new authority was refused after the renewal"; }
if "$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.old --jobs 1 > "$W/old.log" 2>&1; then
	fail "the old certificate is still served after the renewal"
fi
"$MINER" --port $V2 --authority "$AUTH" --authority "$OTHER" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.both --jobs 1 > "$W/both-after.log" 2>&1 || { tail -5 "$W/both-after.log"; fail "a miner trusting both keys was refused after the change"; }
grep -q "authenticated by authority key 2 of 2" "$W/both-after.log" || fail "the miner trusting both keys did not name the new one"

# the connection from before the renewal gets the next tip
kill -0 $STAYS_PID 2>/dev/null || { tail -5 "$W/stays.log"; fail "the miner connected before the renewal lost its connection"; }
curl -s -o /dev/null --data-binary '{"method":"setnbits","params":["207ffff0"],"id":1}' "http://127.0.0.1:$RPC/"
i=0; while kill -0 $STAYS_PID 2>/dev/null; do i=$((i+1)); [ $i -lt 300 ] || { kill $STAYS_PID; tail -5 "$W/stays.log"; fail "the miner connected before the renewal got no new tip"; }; sleep 0.1; done
wait $STAYS_PID || { tail -5 "$W/stays.log"; fail "the miner connected before the renewal failed"; }
stop
install_bundle "$W/offline/first.bundle"

# a certificate over another static key, from another authority
start swapped "$W/gw/swapped.bundle"
down swapped
grep -q "not the authority's signature" "$W/swapped.log" || { tail -5 "$W/swapped.log"; fail "no reason given for a swapped certificate"; }

# not a bundle
grep -v '^static_secret ' "$W/gw/server.bundle" > "$W/gw/short.bundle"
start short "$W/gw/short.bundle"
down short
grep -q "is not a certificate bundle" "$W/short.log" || { tail -5 "$W/short.log"; fail "no reason given for a short bundle"; }

# an authority key file left on the gateway's host is not used, but named
cp "$W/offline/authority.key" "$W/gw/datum_sv2_authority.key"
start leftover "$W/gw/server.bundle"
up leftover
grep -q "datum_sv2_authority.key, an authority secret key file, is still on this host" "$W/leftover.log" || fail "no warning about the authority key file"
stop

echo "PASS: the gateway serves a pre-issued certificate without the authority secret"
