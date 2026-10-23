#!/bin/sh
# SRI's message generator (stratum-message-generator) against the gateway:
# scripted connections whose replies are checked frame by frame; see
# tests/sri/mg_tests.py for what each one sends and expects.
#
#   tests/sri/mg.sh <datum_gateway>     (SRI_BIN: where message_generator_sv2 is)
set -eu
SUITE=mg
. "$(dirname "$0")/lib.sh"
sri_init "$@"
need message_generator_sv2
sri_start

python3 -I "$SRI_HERE/mg_tests.py" "$W/mg" 127.0.0.1 $V2 "$AUTH" > "$W/mg.list"
for t in $(cat "$W/mg.list"); do
	DOC=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['doc'][0])" "$W/mg/$t.json")
	RC=0
	# MG waits forever for a frame that never comes; 60 s is plenty
	RUST_LOG=info timeout 60 "$SRI_BIN/message_generator_sv2" "$W/mg/$t.json" > "$W/$t.log" 2>&1 || RC=$?
	if [ "$RC" -eq 0 ] && plain "$W/$t.log" | grep -q "TEST OK"; then
		result PASS "$t" "$DOC"
	else
		plain "$W/$t.log" | grep -E "Working on|MATCHED|panicked|error" | tail -6
		result FAIL "$t" "exit $RC: $DOC"
	fi
done
sri_finish
