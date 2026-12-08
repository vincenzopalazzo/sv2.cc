#!/bin/sh
# Pooled mining over the whole chain, the way a Bitaxe mines on OCEAN:
#
#   miner --SV2--> DATUM Gateway (patched) --DATUM protocol--> fake DATUM pool
#                        |
#                        +--RPC--> fake bitcoind (templates, blocks)
#
# The gateway runs pooled-only against tests/fake_datum_pool.py, which plays
# OCEAN's side of the DATUM protocol: handshake, encrypted channel, client
# configuration, coinbasers with payout outputs, template validation and
# share responses.  The pool rebuilds every share from the job data the
# gateway sends it and checks the hash, the claimed difficulty and the
# coinbase payouts, so a share only counts if the SV2 path produced exactly
# the work DATUM expects.
#
# A miner that takes --channels (sv2_miner_sim does) opens CHANNELS (3)
# channels on its one connection, extended and standard in turn, each with
# its own worker name, the way a proxy without channel aggregation brings
# its miners: every channel needs pool shares of its own, credited to its
# worker and built on its own extranonce prefix.
#
# The chain starts at a hard target, so the first SHARES shares are pool
# shares only.  The test then makes the target easy, and the following
# shares are blocks: the gateway submits each to the node and to the pool,
# and the miner moves to the new tip, whose coinbaser comes from the pool.
# The test stops the miner once the pool has a share on a tip the miner's
# own block created.
#
#   tests/datum_pooled_end_to_end.sh <datum_gateway> <miner> [shares] [blocks]
#
# <miner> is build/sv2_miner_sim or build/bitaxe/bitaxe_host (ESP-Miner's SV2
# client code); both take the same flags, except that bitaxe_host has one
# channel only.  MINER_ARGS adds flags, for example MINER_ARGS="--threads 8";
# CHANNELS=1 keeps sv2_miner_sim to one channel.  Every share is a difficulty-1 share, 2^32
# hashes; use a release build.  KEEP_WORKDIR=1 keeps the logs.
#
# POOL_MIN_DIFF=131072 (what OCEAN sends today) checks the pool minimum
# instead: the pool configures the gateway with it, and every SV2 channel must
# open at it.  The channel's Success carries the minimum and the first message
# after the Success is the channel's first job, as the spec requires (5.3.15
# and 5.3.16): no SetTarget comes in between.  No CPU reaches that difficulty,
# so this mode stops once the channels are open and checked.
#
# VENDOR=bitaxe makes sv2_miner_sim announce itself as a Bitaxe, and checks
# the coinbase the gateway gives it: ESP-Miner reads the payouts it shows
# right after an extranonce that ends the scriptSig.  Use it with CHANNELS=1,
# as a Bitaxe opens one channel.
set -eu
DATUM="$1"
# the gateway runs from its work directory, so a relative path must be resolved first
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
MINER="$2"
SHARES="${3:-2}"
BLOCKS="${4:-1}"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/dev_credentials.sh"
W=$(mktemp -d)
NODE_PID=""
POOL_PID=""
DATUM_PID=""
MINER_PID=""
trap 'kill $MINER_PID $DATUM_PID $POOL_PID $NODE_PID 2>/dev/null; [ -n "${KEEP_WORKDIR:-}" ] && echo "logs kept in $W" || rm -rf "$W"' EXIT
# below Linux's ephemeral range (32768 and up), so no outgoing connection holds one
BASE=$((26000 + ($$ % 200) * 10))
RPC=$BASE
V1=$((BASE + 1))
V2=$((BASE + 2))
API=$((BASE + 3))
POOL=$((BASE + 4))
USER=bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.pooled
if "$MINER" --help 2>&1 | grep -q -- --channels; then CHANNELS=${CHANNELS:-3}; else CHANNELS=1; fi
# the worker names the pool must credit: one per channel
if [ "$CHANNELS" -gt 1 ]; then
	CHANNEL_ARGS="--channels $CHANNELS --mixed"
	USERS=$(i=1; while [ $i -le "$CHANNELS" ]; do printf '"%s.%d",' "$USER" $i; i=$((i + 1)); done)
else
	CHANNEL_ARGS=""
	USERS="\"$USER\","
fi
USERS="[${USERS%,}]"
VENDOR_ARGS=""
[ -z "${VENDOR:-}" ] || VENDOR_ARGS="--vendor $VENDOR"
# about one difficulty-1 share in 65536 is a block at this target
HARD_NBITS=1b00ffff
EASY_NBITS=207fffff

wait_for() { # file pattern tries
	i=0; while ! grep -q "$2" "$1" 2>/dev/null; do i=$((i+1)); [ $i -lt "$3" ] || { echo "timed out waiting for '$2' in $1"; tail -30 "$1"; exit 1; }; sleep 0.1; done
}
pool_state() { python3 -c "import json,sys; s=json.load(open('$W/pool.json')); print($1)"; }

python3 "$HERE/fake_bitcoind.py" --port $RPC --state "$W/node.json" --nbits $HARD_NBITS > "$W/node.log" 2>&1 &
NODE_PID=$!
POOL_MIN_DIFF=${POOL_MIN_DIFF:-1}
python3 "$HERE/fake_datum_pool.py" --port $POOL --state "$W/pool.json" --min-diff $POOL_MIN_DIFF > "$W/pool.log" 2>&1 &
POOL_PID=$!
wait_for "$W/node.log" listening 300
wait_for "$W/pool.log" listening 300
POOL_KEY=$(sed -n 's/^fake_datum_pool: pubkey //p' "$W/pool.log")

cat > "$W/datum.json" <<JSON
{
	"bitcoind": { "rpcuser": "x", "rpcpassword": "y", "rpcurl": "http://127.0.0.1:$RPC", "work_update_seconds": 5, "notify_fallback": true },
	"stratum": { "listen_addr": "127.0.0.1", "listen_port": $V1, "vardiff_min": 1, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, $SV2_DEV_KEYS, "max_threads": 1, "max_clients_per_thread": 8, "max_clients": 8 },
	"mining": { "pool_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "coinbase_tag_primary": "sv2.cc", "coinbase_tag_secondary": "pooled" },
	"api": { "listen_addr": "127.0.0.1", "listen_port": $API, "admin_password": "secret123" },
	"logger": { "log_to_console": true, "log_level_console": 1, "log_to_file": false },
	"datum": { "pool_host": "127.0.0.1", "pool_port": $POOL, "pool_pubkey": "$POOL_KEY", "pooled_mining_only": true, "pool_pass_full_users": true }
}
JSON

(cd "$W" && exec "$DATUM" -c "$W/datum.json" > "$W/datum.log" 2>&1) &
DATUM_PID=$!
# "Init complete" is logged before the listener thread binds; this line is not
wait_for "$W/datum.log" "DATUM Socket listener thread active for 'Stratum V2 Server'" 1200
grep -q "DATUM Server MOTD" "$W/datum.log" || { echo "gateway did not complete the DATUM handshake"; tail -30 "$W/datum.log"; exit 1; }
AUTH=$(sed -n 's/.*authority public key: //p' "$W/datum.log" | head -1)
echo "pool up, gateway up and configured by the pool, SV2 authority $AUTH"

"$MINER" --port $V2 --authority "$AUTH" --user "$USER" --shares 1000000 $CHANNEL_ARGS $VENDOR_ARGS ${MINER_ARGS:-} > "$W/miner.log" 2>&1 &
MINER_PID=$!

if [ "${VENDOR:-}" = bitaxe ]; then
	# the future job for a tip carries the empty coinbase, the same for
	# every miner; the next job carries the pool's payouts
	wait_for "$W/miner.log" "NewExtendedMiningJob .* future=0 " 600
	! grep -q "extranonce not at the end of the scriptSig" "$W/miner.log" || { echo "FAIL: a Bitaxe got a coinbase whose extranonce does not end the scriptSig"; grep NewExtendedMiningJob "$W/miner.log" | tail -3; exit 1; }
	echo "a Bitaxe's coinbase ends the scriptSig with the extranonce, as ESP-Miner expects"
fi

if [ "$POOL_MIN_DIFF" -gt 1 ]; then
	wait_for "$W/datum.log" "SV2 extended channel .* opened" 300
	[ "$CHANNELS" -le 1 ] || wait_for "$W/miner.log" "channels open on one connection" 300
	sleep 1
	# the lowest difficulty of every channel, not only each connection's first
	VDIFF=$(curl -s --digest --user admin:secret123 "http://127.0.0.1:$API/v1/stratum_v2_client_list" | python3 -c '
import json, sys
conns = [v for cs in json.load(sys.stdin).values() for v in cs.values()]
print(min([v["vdiff"] for v in conns] + [c["vdiff"] for v in conns for c in v.get("channels", [])]))')
	grep -E "DATUM Pool Min Diff|SV2 extended channel" "$W/datum.log" | sed 's/^/  gateway | /'
	[ "$VDIFF" -ge "$POOL_MIN_DIFF" ] || { echo "FAIL: SV2 channel at difficulty $VDIFF, below the pool minimum $POOL_MIN_DIFF"; exit 1; }
	FIRST=""
	if grep -q "MiningChannelSuccess channel=" "$W/miner.log"; then
		# sv2_miner_sim logs what it receives in the order of the wire, and
		# says so when a channel gets anything before its first job
		i=0; while [ "$(grep -c "SetNewPrevHash activates job" "$W/miner.log")" -lt "$CHANNELS" ]; do
			i=$((i+1)); [ $i -lt 300 ] || { echo "FAIL: not every channel got its first job"; tail -30 "$W/miner.log"; exit 1; }
			sleep 0.1
		done
		grep -E "MiningChannelSuccess|SetTarget|Mining(Extended)?Job id=|SetNewPrevHash" "$W/miner.log" | head -$((CHANNELS * 4)) | sed 's/^/  miner | /'
		! grep -q "before the channel's first job" "$W/miner.log" || { echo "FAIL: a channel's first job was not the first message after its Success (spec 5.3.15, 5.3.16)"; grep "before the channel's first job" "$W/miner.log"; exit 1; }
		# every Success at the pool minimum, so no SetTarget has to follow it
		OPENED=$(awk -v min="$POOL_MIN_DIFF" '/MiningChannelSuccess channel=/ { n++; for (i = 1; i <= NF; i++) if ($i ~ /^diff=/ && substr($i, 6) + 0 < min * 0.999) low++ } END { print n + 0, low + 0 }' "$W/miner.log")
		[ "$OPENED" = "$CHANNELS 0" ] || { echo "FAIL: $CHANNELS channels must open at the pool minimum $POOL_MIN_DIFF; opened and below it: $OPENED"; grep "MiningChannelSuccess" "$W/miner.log"; exit 1; }
		FIRST="; each opened at it, with its first job right after the Success"
	fi
	echo "datum pooled end-to-end: the pool minimum $POOL_MIN_DIFF reached every SV2 channel ($CHANNELS on the connection, lowest difficulty $VDIFF$FIRST)"
	exit 0
fi

until_pool() { # python condition on the pool state s, what it waits for
	i=0; while [ "$(pool_state "1 if ($1) else 0" 2>/dev/null || echo 0)" != 1 ]; do
		kill -0 $MINER_PID 2>/dev/null || { echo "FAIL: the miner exited while waiting for $2"; tail -20 "$W/miner.log"; exit 1; }
		i=$((i+1)); [ $i -lt 9000 ] || { echo "FAIL: timed out waiting for $2"; tail -20 "$W/pool.log"; exit 1; }
		sleep 0.2
	done
}
ACCEPTED='[x for x in s["shares"] if x["verdict"] == "accepted"]'
BLOCKED='[x for x in s["shares"] if x["verdict"] == "accepted" and x["block"]]'

# pool shares on the hard target first, from every channel
until_pool "s['shares_accepted'] >= $SHARES and all(s['users'].get(u, 0) >= 1 for u in $USERS)" "$SHARES pool shares and one from every channel"
if [ "$CHANNELS" -gt 1 ]; then
	# the API lists every channel of the connection
	CL=$(curl -s --digest --user admin:secret123 "http://127.0.0.1:$API/v1/stratum_v2_client_list" | python3 -c '
import json, sys
conns = [v for cs in json.load(sys.stdin).values() for v in cs.values()]
print(" ".join(str(v.get("channel_count", 0)) for v in conns), sorted(c["auth_username"] for v in conns for c in v.get("channels", [])) == sorted('"$USERS"'))')
	TOTAL=$(curl -s "http://127.0.0.1:$API/v1/stratum_v2_server_info" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s["totalConnections"], s["totalChannels"])')
	[ "$CL" = "$CHANNELS True" ] && [ "$TOTAL" = "1 $CHANNELS" ] || { echo "FAIL: the API shows channels '$CL' and connections/channels '$TOTAL' for $CHANNELS channels on one connection"; exit 1; }
	echo "the API lists $CHANNELS channels on one connection, one per worker"
fi
echo "pool accepted $(pool_state 's["shares_accepted"]') shares; lowering the target so the next shares are blocks"
curl -s -o /dev/null --data-binary "{\"method\":\"setnbits\",\"params\":[\"$EASY_NBITS\"],\"id\":1}" "http://127.0.0.1:$RPC/"
curl -s -o /dev/null "http://127.0.0.1:$API/NOTIFY"

# then BLOCKS blocks, and a share on a tip the miner only reached through a
# block it found itself
until_pool "len($BLOCKED) >= $BLOCKS and max(x['height'] for x in $ACCEPTED) > min(x['height'] for x in $BLOCKED)" "$BLOCKS blocks and a share on the new tip"
kill $MINER_PID
wait $MINER_PID 2>/dev/null || true
MINER_PID=""
sleep 3

echo "--- miner"
grep -E "certificate verified|Mining channel opened|found share|accepted share|Share accepted|SetTarget|diff=|done:|rejected" "$W/miner.log" | tail -20 | sed 's/^/  /'
echo "--- pool"
grep -E "handshake|configuration|coinbaser|validated|ACCEPTED|REJECTED|does NOT" "$W/pool.log" | tail -30 | sed 's/^/  /'
echo "--- gateway"
grep -E "DATUM Server MOTD|DATUM Pool|BLOCK FOUND|submitted to upstream|Share accepted|rejected our share" "$W/datum.log" | tail -20 | sed 's/^/  /'
echo "---"

fail() { echo "FAIL: $*"; KEEP_WORKDIR=1; exit 1; }
ACC=$(pool_state 's["shares_accepted"]')
REJ=$(pool_state 's["shares_rejected"]')
PBLK=$(pool_state 's["blocks"]')
NBLK=$(python3 -c "import json; print(len(json.load(open('$W/node.json'))['blocks']))")
[ "$REJ" -eq 0 ] || fail "pool rejected $REJ shares: $(pool_state 's["reject_reasons"]')"
[ "$ACC" -ge $((SHARES + BLOCKS + 1)) ] || fail "pool accepted only $ACC shares"
# A share the miner sends just as a block moves the chain on reaches the
# gateway after the new SetNewPrevHash, and stale-share is the right answer
# to it.  That is the one reject that passes, and only for a share whose
# channel logged a SetNewPrevHash between the share and its answer
# (sv2_miner_sim abandons a scan the moment it reads one, so it never sends
# work it already knows is stale).  Any other reject is a failure.
REJECTS=$(python3 - "$W/miner.log" <<'EOF'
import re, sys
prevhashes, sent, stale, bad = {}, {}, 0, []
for line in open(sys.argv[1], errors="replace"):
	m = re.search(r"SetNewPrevHash activates job \d+ channel=([0-9a-f]+) ", line)
	if m:
		prevhashes[m.group(1)] = prevhashes.get(m.group(1), 0) + 1
		continue
	m = re.search(r"SubmitShares(?:Extended|Standard) seq=(\d+) job=\d+ channel=([0-9a-f]+)", line)
	if m:
		sent[(m.group(2), m.group(1))] = prevhashes.get(m.group(2), 0)
		continue
	m = re.search(r"SubmitSharesError seq=(\d+): (\S+) channel=([0-9a-f]+)", line)
	if m:
		seq, code, channel = m.groups()
		if code == "stale-share" and (channel, seq) in sent and prevhashes.get(channel, 0) > sent[(channel, seq)]:
			stale += 1
			continue
	if re.search(r"share rejected|rejected share|SubmitSharesError", line, re.I):
		bad.append(line.strip())
print(stale, len(bad))
for line in bad[:5]:
	print("  " + line)
EOF
)
STALE=$(echo "$REJECTS" | head -n 1 | cut -d' ' -f1)
[ "$(echo "$REJECTS" | head -n 1 | cut -d' ' -f2)" = 0 ] || fail "the gateway rejected shares from the miner:
$(echo "$REJECTS" | tail -n +2)"
[ "$PBLK" -ge "$BLOCKS" ] || fail "pool saw $PBLK blocks, expected at least $BLOCKS"
[ "$NBLK" -eq "$PBLK" ] || fail "node accepted $NBLK blocks but the pool was told of $PBLK"
[ "$(pool_state 'sorted(s["users"]) == sorted('"$USERS"') and sum(s["users"].values())')" = "$ACC" ] || fail "pool did not credit every share to $USERS: $(pool_state 's["users"]')"
# each channel's work carries its own extranonce prefix, which no other
# channel's shares do
PREFIXES=$(pool_state '" ".join(sorted(set(x["user"] + "=" + x["extranonce1"] for x in '"$ACCEPTED"')))')
[ "$(pool_state 'len(set(x["user"] for x in '"$ACCEPTED"')) == len(set(x["extranonce1"] for x in '"$ACCEPTED"')) == len(set((x["user"], x["extranonce1"]) for x in '"$ACCEPTED"'))')" = True ] || fail "extranonce prefixes and channels do not match one to one: $PREFIXES"
[ "$(pool_state 'sum(1 for x in s["shares"] if x["verdict"] == "accepted" and x["payouts"] > 0)')" -ge 1 ] || fail "no share carried the pool's coinbaser payouts"
[ "$(pool_state 's["jobs_validated"]')" -ge 1 ] || fail "the pool validated no template"
[ "$(pool_state 's["validation_failures"]')" -eq 0 ] || fail "a template did not match its job"
GW_ACC=$(curl -s "http://127.0.0.1:$API/v1/decentralized_client_stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["acceptedShares"])')
[ "$GW_ACC" -eq "$ACC" ] || fail "gateway counts $GW_ACC pool-accepted shares, the pool accepted $ACC"
echo "datum pooled end-to-end: $ACC SV2 shares accepted by the DATUM pool ($PBLK blocks, coinbase types $(pool_state 's["coinbase_ids"]')), $(pool_state 's["jobs_validated"]') templates validated, $CHANNELS channel(s) on one connection: $(pool_state 's["users"]')"
[ "$STALE" -eq 0 ] || echo "  $STALE share(s) sent as a block moved the chain on, answered stale-share as they should be"
