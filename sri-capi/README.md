# sri-capi

A C API over the Stratum V2 Reference Implementation crates
(stratum-mining/stratum), laid out as SRI's own bindings (sv2-uniffi) are:
`src/codec.rs` is the Noise handshake and the encrypted transport through
`codec_sv2`, `src/messages.rs` the common and mining messages as plain
records with one decoder and one encoder through `parsers_sv2`, which
decides what a frame holds, and `src/channels/` the server-side mining
channels of `channels_sv2`, which take their jobs as the bytes the server
sends and validate the shares. A static library with a cbindgen header.
`shim/` puts sv2.cc's own protocol interface on top of the first two and
DATUM Gateway's channel-layer interface on top of the third, so the
gateway's SV2 server builds against either implementation.

    sri-capi/build.sh [prefix]                 # lib, header, pkg-config file
    SANITIZE=1 sri-capi/test.sh [prefix]       # cargo test, then tests/capi_test.c
    SV2_BACKEND=sri datum/build.sh [build-dir] # the gateway on this backend

No panic crosses the C boundary: every exported function catches one and
returns `SV2_SRI_ERR_INTERNAL` (NULL from a constructor), so a server drops
the connection that hit it and keeps the others.  `tests/capi_test.c` is a
C program that links only the library, and `fuzz/` has cargo-fuzz targets
on the decoder, the Noise transport, the certificates and the channels:

    cd sri-capi && cargo +nightly fuzz run message_decode -- -max_total_time=60

See [`doc/SRI_BACKEND.md`](../doc/SRI_BACKEND.md) for the API, the build,
the differences from sv2.cc's own layer and benchmark results.
