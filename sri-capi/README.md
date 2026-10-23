# sri-capi

A C API over the Stratum V2 Reference Implementation crates
(stratum-mining/stratum): the Noise handshake and transport, framing, and
the common and mining messages, as a static library with a cbindgen header.
`shim/` puts sv2.cc's own protocol interface on top of it, so DATUM
Gateway's SV2 server builds against either implementation.

    sri-capi/build.sh [prefix]                 # lib, header, pkg-config file
    SV2_BACKEND=sri datum/build.sh [build-dir] # the gateway on this backend

See [`doc/SRI_BACKEND.md`](../doc/SRI_BACKEND.md) for the API, the build,
the differences from sv2.cc's own layer and benchmark results.
