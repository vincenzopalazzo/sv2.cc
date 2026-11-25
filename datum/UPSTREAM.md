# Upstreaming to OCEAN-xyz/datum_gateway

What a pull request against DATUM Gateway would contain, and what a
reviewer there will want to know.

## Files

New, dropped into `src/`:

- `datum_sv2.c`, `datum_sv2.h`: the Stratum V2 server (from `datum/`).
- `datum_sv2_channel.c`, `datum_sv2_channel.h`: the channel layer the
  server asks about every channel's prefix, jobs and shares (from
  `datum/`; `doc/SRI_BACKEND.md` describes the seam).
- `datum_sv2_tests.c`: `--test` coverage for job id packing, session ids
  and the max_target to difficulty conversion (in the patch), and the
  channel layer's own tests: which job ids a channel takes and the
  difficulty a share comes back with.
- `sv2_codec.[ch]`, `sv2_frame.[ch]`, `sv2_msg_common.[ch]`,
  `sv2_msg_mining.[ch]`, `sv2_noise.[ch]`, `sv2_crypto.h`,
  `sv2_crypto_sodium.c`: the protocol core (from `src/`).
- `sv2_base58.[ch]`, `sv2_keyfile.[ch]`: the static key and certificate
  the server presents, in the key file format of SRI's sv2-apps (from
  `src/`, the same on both protocol backends).

Changed (all in `datum/patches/0001-stratum-v2-server.patch`, made against
upstream `master` at `9e80dac`, the submodule pin in `third_party/`):

| File | Change |
|------|--------|
| `src/datum_sockets.[ch]` | `client_data_func` callback for binary protocols; `listen_addr` per socket app |
| `src/datum_stratum.[ch]` | V1 server fills its `listen_addr`; three existing functions get prototypes; `stratum_update_miner_stats_accepted()` takes the miner data rather than the client, so an SV2 channel can use it |
| `src/datum_conf.[ch]` | `stratum_v2` config section and validation |
| `src/datum_gateway.c` | key setup, server thread, stats line, pooled-only shutdown, `--test` hook |
| `src/datum_api.[ch]`, `www/home.html` | SV2 status and authority key on the dashboard, SV2 rows on the clients and threads pages, kick/empty commands with a `v2` flag |
| `src/datum_json_api.[ch]`, `doc/json_api.md` | `/v1/stratum_v2_server_info`, `/v1/stratum_v2_thread_stats`, `/v1/stratum_v2_client_list`; the V1 thread and client endpoints become thin wrappers over a per-server helper |
| `CMakeLists.txt` | sources and `libsecp256k1 >= 0.4.0` |
| `doc/example_datum_gateway_config.json` | regenerated |

A second patch, `datum/patches/0002-jsonrpc-rewind-request.patch`, is not
part of the Stratum V2 work and belongs in a pull request of its own: it
fixes DATUM's JSON-RPC client.

| File | Change |
|------|--------|
| `src/datum_jsonrpc.[ch]` | `json_rpc_call_full` gives curl a seek callback for the request body, so curl can send a request again on a new connection |

DATUM keeps its connections to the node alive. When the node closed one
while the path between them was down, the gateway's next request on it
gets a reset, and curl sends the request again on a new connection. To do
that it rewinds the request body, which DATUM uploads through a read
callback with no seek callback, so the request fails with "necessary data
rewind was not possible". With libcurl 8.14 every later request on the same
handle failed the same way: on the live gateway the template thread got no
template for three minutes, until a restart. `tests/datum_rpc_reset.sh`
fails without the patch and passes with it, on libcurl 8.5 and 8.14. Upstream
`master` (`85a19fd`) has the same code.

## Dependencies

libsecp256k1 0.4 or newer with the `ellswift`, `schnorrsig` and
`extrakeys` modules. Debian and Ubuntu packages are older; the CI
workflow in this repository shows the from-source build. libsodium was
already a dependency and provides the AEAD, hashing and randomness.

## Behaviour a reviewer should check

- Nothing changes for V1 miners. The only V1-visible edits are the listen
  address moving from a global to the socket app and the relaxed "no
  callback" fatal check in the thread pool. The V1 JSON client list's
  per-miner fields moved into a helper shared with the SV2 list; its output
  is unchanged.
- SV2 shares take the same path as `mining.submit`: same checks in the
  same order, same coinbase assembly, same `datum_protocol_pow_submit`
  call. `datum/README.md` lists the mapping.
- The extranonce layout is unchanged (session id prefix plus eight
  rollable bytes), so the DATUM server sees SV2 shares exactly as V1
  shares.
- A connection may open up to `stratum_v2.max_channels_per_connection`
  channels. Each is a miner of its own with its own session id: V1's
  construction with the channel's slot in bits 12 to 21, which V1 never
  sets, so no session id can repeat across channels, connections or the
  two servers (`datum_sv2_tests.c` checks it). Every channel counts against
  `stratum_v2.max_clients`. `datum/README.md` has the design.
- The authority key file is created with mode 0600 next to the config on
  first start; its public key is logged and shown on the dashboard.

## Licensing

DATUM Gateway is MIT. The files in this repository are Apache-2.0. The
author will relicense the files that go upstream under MIT as part of the
pull request; nothing in them was derived from code under another license.

## Verification done here

- Unit tests and simulator end-to-end tests, under ASan and UBSan, with
  gcc and clang.
- Interoperability with the SRI reference crates (pinned at `31f8074`) in
  both roles and both channel types.
- Blocks mined through the patched gateway over SV2 against a regtest
  stand-in, including the new-block transition, on normal and sanitizer
  builds.
- ESP-Miner's own SV2 client code (`tests/bitaxe/`) against the gateway and
  a real Bitcoin Core regtest node: certificate check with the pinned key,
  extended channel, version rolling, blocks with and without mempool
  transactions accepted by the node across several block changes.
- Pooled mining over the DATUM protocol: `tests/datum_pooled_end_to_end.sh`
  against a stand-in DATUM pool that rebuilds and checks every share, with
  `sv2_miner_sim` and with ESP-Miner's SV2 client code. Pool shares, blocks
  reported to both the node and the pool, coinbases carrying the pool's
  payouts, templates validated against each job's merkle path, and the
  pool's minimum difficulty applied to SV2 channels.
- A live DATUM handshake with OCEAN (`datum-beta1.mine.ocean.xyz`, DATUM
  Prime v0.3.2) from the patched gateway: the gateway took OCEAN's signed
  configuration (payout script, coinbase tag, prime id, minimum difficulty
  131072) with its SV2 server running. No work was submitted.
- An independent line-by-line review of the server against the V1 code.

Not yet done: a real Bitaxe on the bench, and shares submitted to OCEAN
itself, which needs a synced mainnet node and real hashrate.
