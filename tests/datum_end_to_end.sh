#!/bin/sh
# Full chain: fake bitcoind -> DATUM Gateway (patched) -> SV2 -> sv2_miner_sim.
#
# The fake node hands out regtest-difficulty templates, so the first share
# DATUM accepts at difficulty 1 is a block: DATUM must submit it, the node
# must accept it, and DATUM must move every SV2 channel to the new tip.
#
# Two miners: one channel on its connection, as a Bitaxe mines, then
# CHANNELS (3) channels on a single connection, as a proxy opens one per
# miner, extended and standard in turn.  Each of those mines a share, which
# is a block here, so every block moves the other channels of the same
# connection to the new tip; then one channel is closed, a share on it must
# be refused, and a replacement opened on the same connection mines one
# more.  Every channel has its own channel id and extranonce prefix.
#
# A miner that asks for harder work than it was given sends UpdateChannel
# with the max_target of difficulty UPDATE_DIFF (2), below its channel's
# difficulty 1 target: the gateway must accept it and send a SetTarget at
# or below it (spec 5.3.7), and the share that follows, one more block, is
# credited at difficulty 2.
#
# A miner whose tip is older than two hours, LATE (7300) seconds, mines
# on a job sent after the node's clock moved on (setmocktime), with no
# SetNewPrevHash for the same tip in between: the job carries its own
# min_ntime, which the SRI build takes the job's shares from (#23).  The
# clock stays there for the rest of the test.
#
# Last, MANY (200) channels on one connection that only take work: the
# answers to their opening burst, and every round of jobs for them, are
# larger than a connection's write buffer, so the gateway has to hold jobs
# back and send them once the buffer drains.  The miner sends the burst
# with a receive buffer too small for the answers and reads none of them
# for a while (--hold-answers), so the buffer fills however many reads the
# kernel splits the burst into.  Each channel must get its
# first job and then, after the test changes nbits on the same tip, a
# SetNewPrevHash.  One channel more than stratum_v2.max_channels_per_connection
# is refused with channel-limit-reached.
#
# Finding a difficulty-1 share is 2^32 hashes of CPU work; with the SHA
# extensions and four cores that is a few minutes.  Use a release build of
# sv2_miner_sim: a sanitizer build hashes six times slower.
#
#   tests/datum_end_to_end.sh <datum_gateway> <sv2_miner_sim> [blocks]
#
# CHANNELS=0 skips the proxy-shaped miner, UPDATE_DIFF=0 the UpdateChannel
# one, LATE=0 the late job's, MANY=0 the jobs-only one.
set -eu
DATUM="$1"
# the gateway runs from its work directory, so a relative path must be resolved first
case "$DATUM" in /*) ;; *) DATUM="$PWD/$DATUM" ;; esac
MINER="$2"
BLOCKS="${3:-1}"
CHANNELS=${CHANNELS:-3}
UPDATE_DIFF=${UPDATE_DIFF:-2}
LATE=${LATE:-7300}
MANY=${MANY:-200}
LIMIT=$MANY; [ "$LIMIT" -gt 0 ] || LIMIT=64
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/dev_credentials.sh"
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
	"stratum_v2": { "listen_addr": "127.0.0.1", "listen_port": $V2, $SV2_DEV_KEYS, "max_threads": 1, "max_clients_per_thread": 256, "max_clients": 256, "max_channels_per_connection": $LIMIT, "require_address_usernames": true },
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

# UpdateChannel with a max_target below the channel's target
if [ "$UPDATE_DIFF" -gt 0 ]; then
	"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.update --update-max-target "$UPDATE_DIFF" --shares 1 > "$W/update.log" 2>&1 || MINER_RC=$?
	grep -E "UpdateChannel|SetTarget|found share|SubmitShares|done:" "$W/update.log" | sed 's/^/  update | /'
	[ "$MINER_RC" -eq 0 ] || { echo "the UpdateChannel miner exited with $MINER_RC"; tail -20 "$W/update.log"; exit 1; }
	grep -q "SetTarget at or below the new max_target" "$W/update.log" || { echo "UpdateChannel did not lower the channel's target"; exit 1; }
	grep -q "SubmitSharesSuccess .* sum=$UPDATE_DIFF " "$W/update.log" || { echo "the share after UpdateChannel was not credited at difficulty $UPDATE_DIFF"; exit 1; }
	BLOCKS=$((BLOCKS + 1))
fi

# A job more than two hours past its tip: once the miner's tip is the
# node's (not the block before, which the gateway may still be leaving),
# the node's clock moves on and the gateway fetches a template at once.
# The clock stands still from there, so a SetNewPrevHash for the same tip
# would leave the miner without a late job.
if [ "$LATE" -gt 0 ]; then
	"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.late --late-job "$LATE" --shares 1 > "$W/late.log" 2>&1 &
	LATE_PID=$!
	# the node's tip in the header's byte order, as the miner logs it
	tip() { python3 -c 'import json, sys; print(bytes.fromhex(json.load(open(sys.argv[1]))["tip"])[::-1].hex())' "$W/state.json"; }
	i=0; while ! grep "SetNewPrevHash activates job" "$W/late.log" | tail -n 1 | grep -q " on $(tip)$"; do
		kill -0 $LATE_PID 2>/dev/null || { echo "the late-job miner exited before its tip"; tail -20 "$W/late.log"; exit 1; }
		i=$((i+1)); [ $i -lt 600 ] || { echo "the late-job miner never got the node's tip"; tail -20 "$W/late.log"; exit 1; }; sleep 0.1
	done
	curl -s -o /dev/null --data-binary "{\"method\":\"setmocktime\",\"params\":[$(($(date +%s) + LATE + 60))],\"id\":1}" "http://127.0.0.1:$RPC/"
	curl -s -o /dev/null "http://127.0.0.1:$API/NOTIFY"
	LATE_RC=0; wait $LATE_PID || LATE_RC=$?
	grep -E "after its tip|found share|SubmitShares|done:|no job" "$W/late.log" | head -n 6 | sed 's/^/  late | /'
	[ "$LATE_RC" -eq 0 ] || { echo "the late-job miner exited with $LATE_RC"; tail -20 "$W/late.log"; exit 1; }
	# The clock stays ahead for the rest: the gateway may already have the
	# next block's template at the late time, and going back two hours from
	# there would leave the miners' ntime past what later templates allow.
	BLOCKS=$((BLOCKS + 1))
fi

# with stratum_v2.require_address_usernames a channel needs an address for
# its username; every other miner here has one, with a worker name
"$MINER" --port $V2 --authority "$AUTH" --user bitaxe1 --jobs 1 > "$W/username.log" 2>&1 && { echo "a channel for the username bitaxe1 was accepted"; exit 1; }
grep -q "channel open rejected: unknown-user" "$W/username.log" || { echo "the username bitaxe1 was not refused with unknown-user"; tail -5 "$W/username.log"; exit 1; }
echo "  username | bitaxe1 refused: unknown-user"

# The proxy-shaped miner: its own share on every channel, the replacement's
# too, so CHANNELS + 1 more blocks
if [ "$CHANNELS" -gt 0 ]; then
	"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.proxy --channels "$CHANNELS" --mixed --churn --shares 1 > "$W/channels.log" 2>&1 || MINER_RC=$?
	grep -E "OpenExtendedMiningChannelSuccess|OpenStandardMiningChannelSuccess|channels open|found share|SubmitShares|CloseChannel|closed channel|replacement|channel [0-9a-f]{8} \(|done:" "$W/channels.log" | sed 's/^/  channels | /'
	[ "$MINER_RC" -eq 0 ] || { echo "the many-channel miner exited with $MINER_RC"; tail -20 "$W/channels.log"; exit 1; }
	IDS=$(grep -oE "Open(Extended|Standard)MiningChannelSuccess channel=[0-9]+" "$W/channels.log" | sort -u | wc -l)
	[ "$IDS" -eq $((CHANNELS + 1)) ] || { echo "expected $((CHANNELS + 1)) different channel ids on the connection, got $IDS"; exit 1; }
	BLOCKS=$((BLOCKS + CHANNELS + 1))
fi

if [ "$MANY" -gt 0 ]; then
	"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.many --channels "$MANY" --jobs 2 --hold-answers 500 > "$W/many.log" 2>&1 &
	MANY_PID=$!
	i=0; while ! grep -q "channels open on one connection" "$W/many.log"; do
		kill -0 $MANY_PID 2>/dev/null || { echo "the $MANY-channel miner exited before its channels were open"; tail -20 "$W/many.log"; exit 1; }
		i=$((i+1)); [ $i -lt 600 ] || { echo "the $MANY channels never opened"; tail -20 "$W/many.log"; exit 1; }; sleep 0.1
	done
	# every channel has its first job; now the same tip with other nbits
	curl -s -o /dev/null --data-binary '{"method":"setnbits","params":["207ffff0"],"id":1}' "http://127.0.0.1:$RPC/"
	curl -s -o /dev/null "http://127.0.0.1:$API/NOTIFY"
	MANY_RC=0; wait $MANY_PID || MANY_RC=$?
	ACT=$(grep -c "SetNewPrevHash activates job" "$W/many.log" || true)
	[ "$MANY_RC" -eq 0 ] || { echo "the $MANY-channel miner exited with $MANY_RC after $ACT activations"; tail -20 "$W/many.log"; exit 1; }
	HELD=$(grep -c "a job did not fit in the write buffer" "$W/datum.log" || true)
	PAUSED=$(grep -c "write buffer nearly full" "$W/datum.log" || true)
	[ "$HELD" -ge 1 ] && [ "$PAUSED" -ge 1 ] || { echo "the gateway never had to hold jobs ($HELD) or requests ($PAUSED) back for $MANY channels"; exit 1; }
	echo "  many | $MANY channels on one connection, $ACT SetNewPrevHash received (first jobs, then the nbits change); for a full write buffer jobs were held back $HELD and requests $PAUSED times"
	"$MINER" --port $V2 --authority "$AUTH" --user bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.many --channels $((MANY + 1)) --jobs 1 > "$W/over.log" 2>&1 && { echo "$((MANY + 1)) channels on one connection were all accepted"; exit 1; }
	grep -q "channel open rejected: channel-limit-reached" "$W/over.log" || { echo "channel $((MANY + 1)) was not refused with channel-limit-reached"; tail -5 "$W/over.log"; exit 1; }
	[ "$(grep -c "MiningChannelSuccess" "$W/over.log")" -eq "$MANY" ] || { echo "expected $MANY channels before the refusal"; exit 1; }
	echo "  many | channel $((MANY + 1)) refused: channel-limit-reached"
fi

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
SUMMARY="$BLOCKS blocks mined over SV2"
[ "$UPDATE_DIFF" -eq 0 ] || SUMMARY="$SUMMARY, one after UpdateChannel raised the difficulty to $UPDATE_DIFF"
[ "$CHANNELS" -eq 0 ] || SUMMARY="$SUMMARY, $((CHANNELS + 1)) of them on $CHANNELS channels of one connection and a replacement"
[ "$MANY" -eq 0 ] || SUMMARY="$SUMMARY; $MANY channels on one connection kept up with their jobs"
echo "datum end-to-end: $SUMMARY; chain height $H"
