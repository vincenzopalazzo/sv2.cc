# DATUM Gateway integration

This directory turns [DATUM Gateway](https://github.com/OCEAN-xyz/datum_gateway)
into a Stratum V2 pool-side endpoint. The gateway keeps everything it does
today (templates from the operator's node, the DATUM protocol to the pool,
the Stratum V1 server) and gains a second listener that speaks SV2 over
Noise to miners such as a Bitaxe.

## Layout

| Path | Purpose |
|------|---------|
| `datum_sv2.c`, `datum_sv2.h` | The SV2 server, written as a DATUM socket app. Goes into `datum_gateway/src/` unchanged. |
| `patches/0001-stratum-v2-server.patch` | The edits DATUM itself needs: a binary-mode receive callback and a per-app listen address in `datum_sockets`, `stratum_v2` config options, startup wiring in `datum_gateway.c`, the CMake source list, and the regenerated example config. |
| `build.sh` | Copies the pinned submodule in `third_party/datum_gateway`, applies the patch, drops in the sv2 core from `src/` and builds. |

The submodule is never modified; `build.sh` works on a copy under
`build/datum/`. To work on the patch, apply it inside the submodule, edit,
run `git diff > datum/patches/0001-stratum-v2-server.patch` and reset the
submodule.

## What the server does

- **Transport.** Each connection runs the Noise NX handshake as responder.
  The authority key lives in `stratum_v2.authority_key_file` (created on
  first start, mode 0600). Its public key is printed at startup in the
  base58 form the Bitaxe UI expects. Every thread holds its own static key
  and certificate, renewed at half of `certificate_validity_hours`.
- **Channels.** One mining channel per connection. Extended channels get a
  4-byte `extranonce_prefix` (the session id, exactly V1's extranonce1) and
  8 rollable bytes, so the coinbase parts and the DATUM share submission
  path are byte-for-byte what V1 produces. Standard channels get the full
  12-byte extranonce fixed and the gateway computes the merkle root.
- **Jobs.** The V1 thread loop is mirrored: on a new block every channel
  receives the subsidy-only job as a future job followed by
  `SetNewPrevHash`; the full job follows when the coinbaser is ready;
  routine updates are paced over the work update interval. A job whose
  previous block hash or nbits differs from the channel's goes out with
  `SetNewPrevHash`, since SV2 carries both only there; nbits alone changes
  on testnet when the minimum-difficulty rule kicks in. The SV2 job id
  packs the DATUM job index, the coinbase index and the quick-diff/empty
  flags, mirroring the V1 job id string.
- **Shares.** `SubmitShares{Extended,Standard}` go through the same checks
  as `mining.submit`, in the same order, with the same helpers: version
  rolling mask, coinbase assembly with the PoT difficulty byte, merkle
  root, H-not-zero, block detection with `assembleBlockAndSubmit`, stale
  and time checks, per-job target, duplicate detection, DATUM pool
  submission. Vardiff is the V1 policy; a quick difficulty bump sends
  `SetTarget` plus a new job.
- **Policy.** Difficulty, idle timeouts and fingerprinting reuse the
  `stratum` (V1) settings. `stratum_v2` only adds the listener, thread
  limits, the key file and certificate validity.

## Configuration

```json
"stratum_v2": {
	"listen_addr": "",
	"listen_port": 23335,
	"max_clients_per_thread": 128,
	"max_threads": 4,
	"max_clients": 512,
	"authority_key_file": "datum_sv2_authority.key",
	"certificate_validity_hours": 24
}
```

`listen_port` 0 disables the server. On a Bitaxe: protocol SV2, URL the
gateway's address, port 23335, channel type extended, authority key as
printed by the gateway. `doc/BITAXE.md` at the repository root has the
step-by-step guide, the API equivalent and the troubleshooting table;
`doc/RUNNING.md` has the whole operator path from the node to the miners.

## Testing

`tests/datum_end_to_end.sh` runs `tests/fake_bitcoind.py` (a JSON-RPC
stand-in with regtest difficulty), the patched gateway and `sv2_miner_sim`.
The miner opens an extended channel, receives the gateway's job, finds a
difficulty-1 share (2^32 hashes, a few minutes on four cores with the SHA
extensions), the gateway recognises it as a block, submits it, the fake node
accepts it and the chain advances.

`tests/datum_pooled_end_to_end.sh` runs the gateway pooled-only against
`tests/fake_datum_pool.py`, a stand-in for OCEAN's side of the DATUM
protocol: handshake, encrypted channel, client configuration, coinbasers
with payout outputs, template validation and share responses. The pool
rebuilds each share from the job data the gateway sends and checks the
hash against the claimed difficulty and the coinbase against the payouts it
handed out. The miner mines pool shares on a hard target, then blocks once
the test lowers it, and must reach the tip its own block created. With
`POOL_MIN_DIFF=131072` the test instead checks that the pool's minimum
difficulty reaches the SV2 channel.

## Dashboard and API

The status page gets a "Stratum V2 Server Info" table with the listen
status, the authority key miners must pin, thread and connection counts
and the hashrate estimate. The clients and threads pages list SV2
clients and threads with a `v2` prefix; kick and disconnect-all work for
them through the same commands with a `v2` flag (JSON) or a `v` prefix on
the form value. The JSON API gets three endpoints that mirror the V1 ones:
`/v1/stratum_v2_server_info`, `/v1/stratum_v2_thread_stats` and
`/v1/stratum_v2_client_list`, documented in the patched `doc/json_api.md`.
`datum_gateway --test` runs the SV2 self-tests alongside upstream's.

## Not yet done

- Group channels and `SetExtranoncePrefix` rotation.
- Pre-staging the next height's empty job before the block arrives.
- A real Bitaxe on the bench. The firmware's SV2 code itself has been run
  against the gateway and a real regtest node (`tests/bitaxe/`); what is
  left is the hardware, the network and the device's real hashrate. The
  Bitaxe firmware reads SV2 frames into an 8 KB buffer, so its channels get
  the 2.25 KB coinbase.
