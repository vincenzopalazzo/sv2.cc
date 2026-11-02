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
| `patches-sri/0001-sri-protocol-backend.patch` | Only for `SV2_BACKEND=sri`: links the SRI protocol layer instead of `src/sv2_*.c` and libsecp256k1. |

The submodule is never modified; `build.sh` works on a copy under
`build/datum/`. To work on the patch, apply it inside the submodule, edit,
run `git diff > datum/patches/0001-stratum-v2-server.patch` and reset the
submodule.

## What the server does

- **Transport.** Each connection runs the Noise NX handshake as responder.
  The authority key lives in `stratum_v2.authority_key_file` (created on
  first start, mode 0600). Its public key is printed at startup in the
  base58 form the Bitaxe UI expects. Every thread holds its own static key
  and certificate, renewed at half of `certificate_validity_hours`. With
  `stratum_v2.certificate_file` the authority secret is not on the gateway
  at all; see "Keeping the authority key off the gateway" below.
- **Channels.** Up to `stratum_v2.max_channels_per_connection` (64)
  mining channels per connection, extended or standard in any mix; a
  proxy without channel aggregation opens one per miner. Each channel is a
  miner of its own to DATUM: its own session id, which is its channel id
  and its extranonce prefix, its own target and vardiff, job table, share
  counts and user identity. Extended channels get a 4-byte
  `extranonce_prefix` (the session id, exactly V1's extranonce1) and 8
  rollable bytes, so the coinbase parts and the DATUM share submission
  path are byte-for-byte what V1 produces. Standard channels get the full
  12-byte extranonce fixed and the gateway computes the merkle root.
  Shares, `UpdateChannel` and `CloseChannel` are routed by channel id;
  closing a channel leaves the connection and its other channels alone.
  [Several channels per connection](#several-channels-per-connection) has
  the extranonce design and the limits.
- **Jobs.** The V1 thread loop is mirrored: on a new block every channel
  receives the subsidy-only job as a future job followed by
  `SetNewPrevHash`; the full job follows when the coinbaser is ready;
  routine updates are paced over the work update interval, one channel at a
  time where V1 paces one connection at a time. A job whose
  previous block hash or nbits differs from the channel's goes out with
  `SetNewPrevHash`, since SV2 carries both only there; nbits alone changes
  on testnet when the minimum-difficulty rule kicks in. The SV2 job id
  packs the DATUM job index, the coinbase index and the quick-diff/empty
  flags, mirroring the V1 job id string.
- **Shares.** `SubmitShares{Extended,Standard}` go through the same checks
  as `mining.submit`, in the same order, with the same helpers, on a job id
  the channel was sent (its index and that exact coinbase and flags): version
  rolling mask, coinbase assembly with the PoT difficulty byte, merkle
  root, H-not-zero, block detection with `assembleBlockAndSubmit`, stale
  and time checks, per-job target, duplicate detection, DATUM pool
  submission. Vardiff is the V1 policy; a quick difficulty bump sends
  `SetTarget` plus a new job.
- **Policy.** Difficulty, idle timeouts and fingerprinting reuse the
  `stratum` (V1) settings, applied per channel; the fingerprint comes from
  the connection's `SetupConnection` and holds for all its channels.
  `stratum_v2` only adds the listener, thread and channel limits, the key
  file and certificate validity.

## Configuration

```json
"stratum_v2": {
	"listen_addr": "",
	"listen_port": 23335,
	"max_clients_per_thread": 128,
	"max_threads": 4,
	"max_clients": 512,
	"max_channels_per_connection": 64,
	"authority_key_file": "datum_sv2_authority.key",
	"certificate_validity_hours": 24
}
```

`listen_port` 0 disables the server. `max_clients` bounds the open
channels as well as the connections, since every channel is a miner;
`max_channels_per_connection` can be 1 to 1024. On a Bitaxe: protocol SV2, URL the
gateway's address, port 23335, channel type extended, authority key as
printed by the gateway. `doc/BITAXE.md` at the repository root has the
step-by-step guide, the API equivalent and the troubleshooting table;
`doc/RUNNING.md` has the whole operator path from the node to the miners.

### Keeping the authority key off the gateway

`doc/HOSTED_ENDPOINT.md` puts this together for a public endpoint serving
many miners, as OCEAN hosts DATUM Gateways for its Stratum V1 endpoints.

The authority key is what miners trust: whoever holds its secret can pose
as the gateway to every miner that pins its public key. sv2-spec#234
(section 4.8) asks that it stay off the internet-facing server, which
should hold only its own static key and a certificate the authority signed
elsewhere. `sv2_cert`, built with the sv2.cc tools, does the signing on the
machine that keeps the authority key:

    sv2_cert keygen authority.key          # or use an existing authority_key_file
    sv2_cert issue -a authority.key -o gateway.bundle -d 30

Copy `gateway.bundle` (0600) to the gateway and set

```json
"stratum_v2": {
	"certificate_file": "gateway.bundle"
}
```

The gateway then never reads or creates `authority_key_file`, warns if
that file is still on its host, and refuses to start on a bundle that does
not verify, has expired or is not valid yet. Nothing changes for the
miners: they keep the public key they pin.

A certificate cannot be renewed on the gateway. Issue a new bundle (a new
static key, as the spec has it) and replace the file, in one rename:

    sv2_cert issue -a authority.key -o next.bundle -d 30
    scp next.bundle gateway:datum/next.bundle && ssh gateway mv datum/next.bundle datum/gateway.bundle

The gateway reads the file every minute and serves a changed bundle that
passes the startup checks to the next handshakes, with no restart;
connected miners keep their sessions. A bundle that does not pass is
refused, with the reason in the log, and the one in use stays. A bundle
from another authority is taken as well, with a warning, since miners that
pin only the old public key will refuse the gateway from then on. Until a
new bundle comes the gateway logs a warning every hour once less than a
quarter of the validity is left, and an error after it has expired.
`sv2_cert show gateway.bundle` prints the validity.

Changing the authority key itself is a flag day only for clients that pin
one key. sv2.cc's initiator can trust several
(`sv2_noise_init_initiator_keys()`, `sv2_miner_sim --authority A
--authority B`), as the spec allows: give such clients the old and the new
public key, switch the gateway to a bundle issued by the new authority,
then drop the old key from the clients. A Bitaxe has one authority key
field per pool, so it needs its key changed when the gateway switches.

The SRI build cannot serve a pre-issued certificate: SRI's `noise_sv2`
builds its responder from the authority key and signs a certificate per
handshake, until stratum#2437. It refuses to start with `certificate_file`
and says so.

## Several channels per connection

**What has to hold.** DATUM's extranonce is 12 bytes: a 4-byte
extranonce1, which V1 sets to the client's session id, and 8 bytes the
miner rolls. The gateway sends the DATUM pool those 12 bytes with every
share, and the pool rebuilds the coinbase as coinb1, the 12 bytes, coinb2,
from the job data the gateway sent; it never sees a session id or a
channel. The gateway's duplicate check compares all 12 bytes too. So the
pool accepts any 12 bytes, and what matters is that no two miners on the
gateway, V1 or SV2, ever get the same 4-byte prefix: two channels sharing
one would hash the same coinbases, and their shares would be duplicates of
each other.

**The prefix.** Every channel gets a session id of its own, built the way
V1's `get_new_session_id()` builds one, XORed with the same constant:

| Bits | V1 | SV2 channel |
|------|----|-------------|
| 0 to 11 | client slot (below `MAX_CLIENTS_THREAD`, 4096) | client slot |
| 12 to 21 | always 0 | the channel's slot on its connection, 0 to 1023 |
| 22 to 31 | thread id (below `MAX_THREADS`, 64) | thread id + 512 |

The session id is the channel id and, in V1's byte order, the 4-byte
extranonce prefix, so routing a share is a table lookup by the slot bits
followed by a full compare. No channel's id can equal a V1 session id (the
thread bits differ) or another channel's (client, thread or channel slot
differ). The construction refuses to compile if `MAX_CLIENTS_THREAD` ever
grows past 12 bits.

Why this and not something else:

- Slot 0 gives exactly the id a connection always had. A one-channel
  client, a Bitaxe, sees the channel id, prefix, jobs and coinbases it saw
  before.
- The miner keeps all 8 rollable bytes. Carving a channel index out of
  them (a 5-byte prefix and 7 rollable) would make multi-channel
  connections differ from one-channel ones, take room from tProxy's
  per-miner index in aggregated mode, and give the rolling space a limit
  that depends on how many channels a connection has.
- Nothing changes in the DATUM protocol or for the pool: a different
  prefix is just a different coinbase.

Slots are handed out round robin, from the one after the last slot used,
so a closed channel's id and prefix come back only after every other slot
of the connection has been used, long after its work went stale. A
standard channel's other 8 bytes are random, as before.

**Limits.** `max_channels_per_connection` is at most 1024, the 10 slot
bits. Every open channel counts against `stratum_v2.max_clients`, the
server's miner count, next to the connection count the socket layer keeps
under the same limit; a channel over it is refused with
`channel-limit-reached`. `max_clients_per_thread` still counts
connections, since the listener places connections, not channels, on
threads, and all of a connection's channels live on its thread.

**What else changed.**

- Jobs for many channels can outgrow a connection's write buffer (about 50
  KB, flushed between thread loop passes); a full round for 64 channels
  with the default 755-byte coinbase is roughly 80 to 110 KB, depending on
  the merkle path. A job that does not fit is not queued and the client is
  not dropped: the channel is marked and gets whatever job is current on a
  later pass, once the buffer has drained. Jobs leave 4 KB of the buffer
  free for share replies, and when even that runs low (a proxy opening
  dozens of channels in one burst) the gateway stops consuming the
  connection's requests, which wait in its read buffer, and carries on
  with them once its answers have been flushed, rather than drop a reply. The end-to-end test opens 200
  channels in one burst to go through both, with the simulator's receive
  buffer too small for the answers and a pause before it reads them, so
  the write buffer fills however the kernel splits the burst into reads.
- `CloseChannel` closes that channel only. A connection that does not
  finish `SetupConnection` is dropped after `idle_timeout_no_subscribe`;
  one that has but holds no channel (a proxy waiting for its first miner,
  or whose miners have left) is dropped after `idle_timeout_no_shares`
  from its connect or last close, like a subscribed V1 miner that sends
  nothing.
- On a new block the template thread holds the full job until every
  thread, V1's and SV2's, has sent the empty one, so no SV2 channel is
  left on the old tip while the full job waits for the coinbaser.
- The V1 idle rules run per channel: a channel V1 would kick gets a
  `CloseChannel` from the gateway, and a connection whose every channel
  would be kicked is dropped, which for one channel is what V1 does.
- `UpdateChannel` and shares for a channel the connection does not have
  get `UpdateChannel.Error` / `SubmitShares.Error` with
  `invalid-channel-id`, naming the channel id they were sent for.
- Memory: a connection's first channel lives in its client slot as
  before; further channels (about 13 KB each, mostly DATUM's per-job target
  table) come from a pool of `max_clients` channels shared by the threads,
  allocated at startup like the client slots, so nothing is allocated
  while miners are served (6.6 MB with the defaults). Pool memory is reused
  but never freed, because the API reads client data from its own threads
  without locks, as it does for V1. The channel tables take `max_threads *
  max_clients_per_thread * max_channels_per_connection` pointers, 256 KB
  with the defaults.

**The channel layer.** What the protocol keeps per channel and decides
about it, the prefix, the job ids, the target each job was sent at and the
checks on a share, sits behind `datum_sv2_channel.h`, a seam like the
transport's. The default build's implementation
(`datum_sv2_channel.c`) is what is described above. The SRI build's
(`sri-capi/shim/datum_sv2_channel_sri.c`) is `channels_sv2`'s server
channels: the prefix comes from the crate's allocator, one per server
thread, as a 2-byte thread tag (the start of the session id the default
build would give that thread, so the layout and the uniqueness above
hold) followed by 2 bytes of index, and the channel id stays the session
id. [`doc/SRI_BACKEND.md`](../doc/SRI_BACKEND.md), "The channel layer",
has the rest.

## Testing

`tests/datum_end_to_end.sh` runs `tests/fake_bitcoind.py` (a JSON-RPC
stand-in with regtest difficulty), the patched gateway and `sv2_miner_sim`.
The miner opens an extended channel, receives the gateway's job, finds a
difficulty-1 share (2^32 hashes, a few minutes on four cores with the SHA
extensions), the gateway recognises it as a block, submits it, the fake node
accepts it and the chain advances. A second miner then opens three
channels on one connection, extended and standard in turn, and mines a
block on each, so every block moves the connection's other channels to the
new tip; it closes one, checks that a share on it is refused with
`invalid-channel-id`, and mines a block on a replacement opened on the same
connection, which must get a channel id the connection has not had.

`tests/datum_pooled_end_to_end.sh` runs the gateway pooled-only against
`tests/fake_datum_pool.py`, a stand-in for OCEAN's side of the DATUM
protocol: handshake, encrypted channel, client configuration, coinbasers
with payout outputs, template validation and share responses. The pool
rebuilds each share from the job data the gateway sends and checks the
hash against the claimed difficulty and the coinbase against the payouts it
handed out. The miner mines pool shares on a hard target, then blocks once
the test lowers it, and must reach the tip its own block created. With
`sv2_miner_sim` the miner has three channels on its connection, extended
and standard, each with its own worker name: the pool must credit shares to
every one of them, each worker's shares must carry one extranonce prefix
that no other worker's do, and the JSON API must list the three channels.
With `POOL_MIN_DIFF=131072` the test instead checks that the pool's minimum
difficulty reaches every SV2 channel.

`tests/datum_rpc_reset.sh` puts `tests/rpc_reset_proxy.py` between the
gateway and the fake node. The proxy keeps connections alive and resets
each one on its second request, as a node does that closed an idle
connection whose FIN never arrived. Templates come every 5 s for 30 s, and
not one fetch may fail (`datum/patches/0002-jsonrpc-rewind-request.patch`).

`tests/datum_sri_interop.sh` is the SRI interoperability suite: SRI's
protocol crates (through `interop/`'s `sri_peer`), the Mining Protocol
Server scenarios of interoperability-tests-sv2, SRI's message generator,
SRI's CPU mining device and the SRI Translator Proxy with several Stratum
V1 CPU miners, each against its own gateway instance. It takes the gateway
binary as its argument and relies only on its configuration, so it runs
unchanged against another build. `tests/sri/README.md` describes the
suites, the pinned SRI revisions and how to run it, natively, in Docker
(`tests/sri/docker.sh`) or in CI:

    tests/sri/build.sh build/sri
    tests/datum_sri_interop.sh build/datum/build/datum_gateway

`tests/datum_certificate_file.sh` issues a bundle with `sv2_cert` from an
authority key kept in another directory and starts the gateway on it: a
miner pinning the authority key takes a job, one pinning another key is
refused, no authority key file appears. Bundles dropped in while it runs:
a bad one is refused and the certificate in use stays, a good one from
another authority serves the next handshakes within a minute with no
restart, and a miner connected before keeps its session and gets the next
tip. The gateway refuses to start on a certificate over another key and on
a short bundle, and warns about an authority key file left next to it. With `SRI=1` it checks that the SRI
build refuses to start and says why.

## SRI interoperability

What OCEAN's integration plan names, run against this gateway (2026-10-23):

| SRI piece | Result |
|-----------|--------|
| Protocol crates (`noise_sv2`, `codec_sv2`, `mining_sv2`, `common_messages_sv2` at d17d24b9) | Handshake with certificate check, `SetupConnection`, standard and extended channels, jobs, `SubmitShares.Success`, blocks submitted. A wrong authority key fails SRI's `step_2` with `InvalidCertificate`. |
| interoperability-tests-sv2 scenarios, run by `sri_peer conformance` | 46 checks pass over 46 scenario IDs, M-OSMCS-2 and M-OEMCS-2 (a second channel on the connection gets its own id) among them; C-SCE-3 cannot be exercised (`REQUIRES_STANDARD_JOBS` is accepted). C-SCE-1 failed before `SetupConnection.Error` carried the unsupported flags. |
| Message generator (934ac1fc) | 6 of 6 scripted connections pass. |
| Mining device (sv2-apps b2100d9a) | Standard channel with `REQUIRES_STANDARD_JOBS`, share accepted, block submitted. It opens no extended channels. |
| Translator Proxy (sv2-apps b2100d9a), `aggregate_channels = true` (the plan's setup) | Works. V1 shares from several miners accepted through one extended channel; each found block submitted and accepted by the node. |
| Translator Proxy, `downstream_extranonce2_size` 7 or more | Refused: the channel needs more than the gateway's 8 rollable bytes. |
| Translator Proxy, `aggregate_channels = false` | Works. Three V1 miners, three extended channels on tProxy's one upstream connection, each with its own channel id and extranonce prefix; blocks from two of them submitted and accepted by the node, nothing refused. |

**Extranonce.** DATUM's extranonce is 12 bytes: the gateway's 4-byte prefix
and 8 bytes the miner rolls. In aggregated mode tProxy asks for
`downstream_extranonce2_size + 2` bytes, the 2 holding its index for each
V1 miner; without aggregation it asks for `downstream_extranonce2_size`
on each miner's channel. So in aggregated mode `downstream_extranonce2_size`
can be 2 to 6, and tProxy's default of 4 asks for 6; without aggregation
the gateway grants anything up to 8 (the suite runs 4). Each V1 miner then gets an 8-byte
extranonce1 (the gateway's prefix, 2 bytes of zero padding, its 2-byte
index) and rolls 4 bytes of extranonce2, and its coinbase is the one the
gateway rebuilds.

The exchange with the default configuration:

    tProxy  -> gateway  SetupConnection(mining, version 2..2, flags 0x4 REQUIRES_VERSION_ROLLING,
                                        vendor "SRI", hardware "Translator Proxy")
    gateway -> tProxy   SetupConnection.Success(used_version 2, flags 0)
    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 1, user_identity "bc1q….translator-proxy",
                                                  nominal_hash_rate 5e7, min_extranonce_size 6)
    gateway -> tProxy   OpenExtendedMiningChannel.Success(channel_id 0x310cf00d, target difficulty 1,
                                                          extranonce_size 8, extranonce_prefix 310cf00d)
    gateway -> tProxy   NewExtendedMiningJob (future job), SetNewPrevHash
    tProxy  -> V1 miner mining.notify; extranonce1 310cf00d0000000N, extranonce2_size 4
    tProxy  -> gateway  SubmitSharesExtended(extranonce = 0000000N + the miner's 4 bytes)
    gateway -> tProxy   SubmitShares.Success

With `downstream_extranonce2_size = 7`:

    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 1, …, min_extranonce_size 9)
    gateway -> tProxy   OpenMiningChannel.Error(request_id 1, "extranonce-size-unsupported")

With `aggregate_channels = false` and three miners, all on the one
connection, tProxy sending the three requests before the first answer:

    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 1, "<user_identity>.miner1", min_extranonce_size 4)
    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 2, "<user_identity>.miner2", min_extranonce_size 4)
    tProxy  -> gateway  OpenExtendedMiningChannel(request_id 3, "<user_identity>.miner3", min_extranonce_size 4)
    gateway -> tProxy   OpenExtendedMiningChannel.Success(request_id 1, channel_id 0x310cf00d,
                                                          extranonce_size 8, extranonce_prefix 310cf00d)
    gateway -> tProxy   NewExtendedMiningJob, SetNewPrevHash for channel 0x310cf00d
    gateway -> tProxy   OpenExtendedMiningChannel.Success(request_id 2, channel_id 0x310ce00d, …, 310ce00d)
    gateway -> tProxy   …  and request 3: channel 0x310cd00d, prefix 310cd00d
    tProxy  -> V1 miner mining.notify; extranonce1 310ce00d00000000, extranonce2_size 4 (miner2)
    tProxy  -> gateway  SubmitSharesExtended(channel_id 0x310ce00d, extranonce = 00000000 + the miner's 4 bytes)
    gateway -> tProxy   SubmitShares.Success(channel_id 0x310ce00d)

Each miner is a worker of its own, `<user_identity>.<its V1 username>`,
which the gateway passes to the pool with `pool_pass_workers` or
`pool_pass_full_users`. Past `stratum_v2.max_channels_per_connection`
miners, or `stratum_v2.max_clients` channels on the server, the next
channel is refused with `channel-limit-reached`.

On a refused channel (that, or `extranonce-size-unsupported`) tProxy falls
back, finds no other upstream ("All upstreams failed after 3 retries each")
and exits, disconnecting its V1 miners. The gateway logs a warning naming
the setting to change.

**User identity.** In aggregated mode tProxy sends the part of its
`user_identity` before the first `.` followed by `.translator-proxy`
(identities starting with `sri/` pass unchanged). With a Bitcoin address as
`user_identity`, the address is what the gateway pays or the pool credits,
and all the V1 miners appear as one worker, `translator-proxy`. Without
aggregation each V1 miner is its own worker, as above.

**Below difficulty 1.** tProxy forwards every share that meets the network
target as a block candidate, before it looks at the channel target. The
gateway, like DATUM's V1 server, rejects any share whose hash does not
start with 32 zero bits before it checks for a block. On a network whose
target is easier than difficulty 1 (regtest, or a signet at its minimum)
most of what tProxy forwards therefore comes back
`SubmitShares.Error(difficulty-too-low)`: 93 of 98 shares in a one-minute
regtest run with one CPU miner. Nothing is lost that the gateway's own V1
port would have found, since its minimum share difficulty is 1, and on
mainnet and testnet4, whose easiest target is difficulty 1, this does not
happen. The tProxy test runs its fake node at nbits `1d00ffff` for that
reason.

## The SRI protocol backend

    SV2_BACKEND=sri datum/build.sh build/datum-sri

builds the same gateway with its protocol layer (Noise, framing, message
encoding) and its channel layer (extranonce prefixes, job ids, share
checks) from the Stratum V2 Reference Implementation's Rust crates
instead of `src/` and `datum_sv2_channel.c`. `sri-capi/` wraps the crates
in a static library with a C header, and two shims implement sv2.cc's
protocol functions and the gateway's channel-layer interface on top of
it, so `datum_sv2.c` compiles unchanged; only the backend differs. The default
build is not affected: without `SV2_BACKEND` the script produces the same
binary as before. The SRI build needs cargo and, the first time, network
access for the pinned crates; it does not need libsecp256k1. Both pass
`--test`, `tests/datum_end_to_end.sh`, both modes of
`tests/datum_pooled_end_to_end.sh`, `tests/bitaxe/run.sh` and
`tests/datum_sri_interop.sh`; CI runs all but the last two on the SRI
build in its `datum-sri` job.
[`doc/SRI_BACKEND.md`](../doc/SRI_BACKEND.md) has the API, the build on a
host without root, the behaviour differences between the two gateways and
benchmark results.

## Dashboard and API

The status page gets a "Stratum V2 Server Info" table with the listen
status, the authority key miners must pin, thread, connection and channel
counts and the hashrate estimate. The clients page lists SV2 clients with
a `v2` prefix, one row per open channel (the session id column tells a
connection's channels apart); the threads page counts each channel as a
subscription; kick and disconnect-all work for
them through the same commands with a `v2` flag (JSON) or a `v` prefix on
the form value, and a kick drops the connection with all its channels.
The JSON API gets three endpoints that mirror the V1 ones:
`/v1/stratum_v2_server_info`, `/v1/stratum_v2_thread_stats` and
`/v1/stratum_v2_client_list`, documented in the patched `doc/json_api.md`;
the client list gives each connection its first channel's fields, as V1
does, and a `channels` list with every open channel.
`datum_gateway --test` runs the SV2 self-tests alongside upstream's.

## Not yet done

- Group channels and `SetExtranoncePrefix` rotation. A connection's
  channels each get their own jobs; a group channel would let a proxy with
  many extended channels receive one job for all of them.
- Pre-staging the next height's empty job before the block arrives.
- A real Bitaxe on the bench. The firmware's SV2 code itself has been run
  against the gateway and a real regtest node (`tests/bitaxe/`, pinned to
  an ESP-Miner commit with an 8 KB receive buffer). A Bitaxe Ultra on
  AxeOS 2.14.2, whose buffer is 2 KB, mined on OCEAN through the gateway
  and found that limit: its channels now get DATUM's 500 byte coinbase,
  whose extranonce ends the scriptSig, where AxeOS looks for it.
