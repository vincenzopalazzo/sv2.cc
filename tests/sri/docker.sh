#!/bin/sh
# The SRI interop suite in Docker, for hosts where the gateway does not
# build (it needs Linux):
#
#   tests/sri/docker.sh [datum_gateway] [suite...]
#
# Builds the image from tests/sri/Dockerfile (SRI_IMAGE, default
# sv2cc-sri-interop; the first build compiles the SRI tools and takes a
# while), mounts this repository at /src and runs tests/datum_sri_interop.sh.
# With no datum_gateway, or "", it builds the patched gateway from the
# repository inside the container; otherwise datum_gateway is a Linux
# binary somewhere inside the repository.  SRI_RESULTS=<file> (relative to
# the repository) keeps the summary.
set -eu
HERE=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${SRI_IMAGE:-sv2cc-sri-interop}
docker build -q -t "$IMAGE" -f "$HERE/tests/sri/Dockerfile" "$HERE" > /dev/null
GW=${1:-}
[ $# -eq 0 ] || shift
if [ -n "$GW" ]; then
	case "$GW" in /*) ;; *) GW="$PWD/$GW" ;; esac
	case "$GW" in
		"$HERE"/*) GW="/src/${GW#"$HERE"/}" ;;
		*) echo "the gateway binary must be inside $HERE"; exit 2 ;;
	esac
	CMD="tests/datum_sri_interop.sh $GW $*"
else
	CMD="datum/build.sh /tmp/datum > /dev/null && tests/datum_sri_interop.sh /tmp/datum/build/datum_gateway $*"
fi
exec docker run --rm -v "$HERE:/src" -w /src ${SRI_RESULTS:+-e SRI_RESULTS=/src/$SRI_RESULTS} "$IMAGE" sh -c "$CMD"
