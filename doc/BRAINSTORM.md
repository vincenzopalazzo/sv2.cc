# sv2.cc — Stratum V2 in C for DATUM and the Bitaxe

Brainstorm / design notes, 2026-09-18. Nothing here is final; it is the
starting point for deciding scope and layout.

## 1. What already exists (the surprising part)

Before writing anything, three facts change the shape of this project:

1. **The Bitaxe already speaks SV2.** ESP-Miner ships
   `components/stratum_v2/` (`sv2_noise.c` ~650 lines, `sv2_protocol.c`
   ~550 lines) plus `main/tasks/stratum_v2_client.c` (~980 lines). It does
   the full Noise NX handshake (ElligatorSwift + secp256k1 ECDH via
   libsecp256k1, ChaCha20-Poly1305 via mbedTLS, Schnorr certificate check
   against a base58 authority key), and both **standard** and **extended**
   mining channels. Default channel type is *extended*. AxeOS already has
   the config fields (`stratumProtocol: "SV2"`, `stratumV2ChannelType`,
   `stratumV2AuthorityPubkey`).

2. **DATUM Gateway only talks Stratum V1 to miners.** `datum_stratum.c`
   is a V1 server on top of the generic epoll thread pool in
   `datum_sockets.c`. Upstream, it talks the DATUM protocol to OCEAN.
   There is no SV2 anywhere in `datum_gateway/src`.

3. **OCEAN already exposes an SV2 endpoint** (`v2.srtm.ocean.xyz`, quoted
   in the ESP-Miner README). That is presumably a pool-side translator,
   which means a Bitaxe on SV2 today gets *pool* templates, not templates
   from the user's own node.

So the gap is not "SV2 for the Bitaxe". The gap is **an SV2 mining-protocol
server inside DATUM Gateway**, so a Bitaxe on SV2 mines against templates
built by the user's own Bitcoin Core node, with DATUM's non-custodial
coinbase, TIDES tagging and per-user vardiff intact.

## 2. Goal statement

> A production-quality SV2 (mining protocol, pool-side role) listener in
> DATUM Gateway, written in DATUM's C style, that a stock Bitaxe running
> ESP-Miner can point at and mine through DATUM.

Explicit non-goals for v1:

- Job Declaration Protocol / Template Distribution Protocol. DATUM already
  solves "miner-chosen templates" its own way (GBT from the local node +
  DATUM protocol to the pool). JDP would be a second, competing path.
- Rewriting the Bitaxe client. It exists and works; we target it as the
  primary interop peer and fix it upstream only where it is wrong.
- SV2 upstream (gateway → pool). Upstream stays the DATUM protocol.

## 3. Why SV2 is a genuinely better fit for DATUM than V1

Not just "because it is the new thing":

- **Future jobs + `SetNewPrevHash`.** DATUM's two-phase job flow (blast an
  "empty" subsidy-only job on a new block, then the full job once the
  coinbaser is ready) maps directly onto SV2 semantics: send
  `NewExtendedMiningJob` with `min_ntime` unset (a *future* job), then
  activate it with a ~50-byte `SetNewPrevHash`. The empty job for height
  h+1 is knowable before the block arrives (height and subsidy are known,
  fees are zero), so the gateway can pre-stage it and on a new block send
  only `SetNewPrevHash`. That is a real latency win over V1's
  `mining.notify` with `clean_jobs=true`.
- **Binary, fixed-size share submits.** `SubmitSharesExtended` is a few
  dozen bytes instead of a JSON line; no jansson on the hot path.
- **Encryption and server authentication for free.** A Bitaxe on someone
  else's LAN or across the internet gets an authenticated, encrypted link
  to the gateway. V1 has nothing.
- **Explicit extranonce negotiation.** DATUM's 12-byte extranonce
  (4-byte session id + 8-byte rollable) becomes
  `extranonce_prefix` (4 bytes) + `extranonce_size` (8). Both peers agree
  up front instead of relying on V1 conventions.
- **Version rolling is a channel flag**, not an ad-hoc
  `mining.configure` extension. The Bitaxe *requires* version rolling and
  refuses pools that set `REQUIRES_FIXED_VERSION`; DATUM already has a
  version mask.

## 4. Mapping DATUM's job model onto SV2 (extended channel)

| DATUM (`T_DATUM_STRATUM_JOB`)              | SV2 `NewExtendedMiningJob` / `SetNewPrevHash` |
|--------------------------------------------|-----------------------------------------------|
| `coinbase[type].coinb1_bin`                | `coinbase_tx_prefix` (B0_64K)                 |
| `coinbase[type].coinb2_bin`                | `coinbase_tx_suffix` (B0_64K)                 |
| `merklebranches_bin[n][32]`                | `merkle_path` (SEQ0_255[U256])                |
| `version_uint` + version mask              | `version` + `version_rolling_allowed`         |
| `prevhash_bin`, `ntime`, `nbits_bin`       | `SetNewPrevHash{prev_hash, min_ntime, nbits}` |
| `global_index` (0..255)                    | `job_id` (u32)                                |
| per-client sid (4 bytes)                   | `extranonce_prefix`                           |
| extranonce2 (8 bytes)                      | `extranonce_size = 8`                         |
| `stratum_update_vardiff()` → diff          | `SetTarget{max_target}` (U256, little-endian) |
| `client_mining_submit()` validation core   | `SubmitSharesExtended` handler                |
| per-share `result: true/false` reply       | `SubmitSharesSuccess` / `SubmitSharesError`   |
| username (`bc1q...` + `.worker`)           | `user_identity` in `OpenExtendedMiningChannel`|

Coinbase type selection: the Bitaxe is fingerprinted as `COINBASE_TYPE_YUGE`
(16 KB) in V1. The extended channel carries prefix/suffix as B0_64K, so the
same coinbase types work unchanged. Keep the per-client
`coinbase_selection` logic; select by the `vendor`/`firmware` strings in
`SetupConnection` instead of the V1 user agent.

Standard channels (gateway computes the merkle root per channel) are a v2
item. The Bitaxe defaults to extended, and standard channels force the
gateway to fix the extranonce per channel and hash a coinbase per channel
per job, which fights DATUM's "one job, many miners" broadcast model.

## 5. Crypto dependencies

The Noise handshake is `Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256`
with a Schnorr-signed certificate. DATUM already links **libsodium**,
which covers:

- ChaCha20-Poly1305 IETF AEAD (`crypto_aead_chacha20poly1305_ietf_*`)
- SHA-256, HMAC-SHA256 (HKDF is two HMAC calls)
- CSPRNG (`randombytes_buf`)

libsodium has no secp256k1. One new dependency is unavoidable:
**libsecp256k1** built with `ellswift`, `schnorrsig` and `extrakeys`
modules (exactly the set ESP-Miner enables). Bitcoin Core users already
have it; Debian/Fedora package it.

Pluggable backend from day one, so the same Noise state machine compiles
against libsodium on Linux and mbedTLS on ESP-IDF:

```
sv2_crypto.h        // sha256, hmac_sha256, aead_encrypt/decrypt, random
sv2_crypto_sodium.c // Linux / DATUM
sv2_crypto_mbedtls.c// ESP-IDF (later)
```

secp256k1 calls go through libsecp256k1 directly on both platforms.

## 6. Repository layout (proposal)

Two constraints pull in opposite directions: "DATUM code style" means a
flat `src/datum_*.c` tree with no library boundaries, while "shareable with
the Bitaxe" wants a portable core with no epoll, pthreads or jansson.

Proposed compromise, all in `sv2.cc`:

```
src/
  sv2_frame.c/.h        6-byte SV2 header, 2-byte Noise frame, chunking
  sv2_codec.c/.h        binary-sv2 primitives: U8..U64, U24, U256, STR0_255,
                        B0_32/B0_255/B0_64K/B0_16M, SEQ0_255 — bounded,
                        no malloc, every read checked
  sv2_msg_common.c/.h   SetupConnection{,Success,Error}, Reconnect
  sv2_msg_mining.c/.h   OpenExtendedMiningChannel{,Success,Error},
                        NewExtendedMiningJob, SetNewPrevHash, SetTarget,
                        SubmitSharesExtended{,Success,Error},
                        SetExtranoncePrefix, UpdateChannel, CloseChannel
  sv2_noise.c/.h        NX handshake (initiator + responder), transport
                        cipher state, certificate sign/verify, rekey
  sv2_crypto.h + backends
  sv2_tests.c           self-tests in DATUM `--test` style, spec vectors

  datum_sv2.c/.h        DATUM-side glue: socket app callbacks, channel
                        table, job broadcast, share handling, vardiff
  datum_sv2_conf.c      config items (listen addr/port, authority key,
                        max clients, cert validity)
```

The `sv2_*` files are freestanding C11 (fixed-size structs, no
allocation, no OS calls) so they can later be dropped into ESP-Miner as
a component replacing its hand-rolled parser. The `datum_sv2*` files are
written to be moved into `datum_gateway/src/` for an upstream PR.

Alternative considered: fork `datum_gateway` and develop in-tree. Cleaner
for the PR, but it buries the reusable core inside DATUM. Doing it in
`sv2.cc` with a `cmake` option that builds a `datum_gateway` tree via a
submodule keeps both doors open. Decision needed.

## 7. The one structural change DATUM needs

`datum_sockets.c` is line-oriented: the thread pool `recv()`s into a
per-client buffer, splits on `\n`, and hands each line to
`client_cmd_func(client, char *line)`. SV2 is binary and, after the
handshake, every byte on the wire is an encrypted Noise frame with a
2-byte length prefix.

Options:

- **(A) Add a binary mode to the socket app.** New optional callback
  `client_data_func(client, const uint8_t *buf, int len) -> consumed` on
  `T_DATUM_SOCKET_APP`; when set, the threadpool calls it instead of
  splitting lines. ~40 lines in `datum_sockets.c`, zero behaviour change
  for V1. Recommended.
- (B) A separate accept/epoll loop for SV2. Duplicates the thread pool
  and per-thread job-broadcast machinery.
- (C) Run SV2 as a sidecar process translating to V1 on localhost. Fast
  to ship, but throws away the future-job latency win and the
  end-to-end share path; also not "integrated with DATUM".

Everything else (per-thread job tracking, the empty→full job wave,
vardiff, dupe checks, block assembly and `datum_protocol_pow_submit`)
is reusable as-is once `client_mining_submit()` is split into
"parse JSON" and "validate + account + submit" halves.

## 8. Per-client state (fixed-size, DATUM style)

```c
typedef struct {
	// handshake / transport
	uint8_t  hs_state;                 // NONE, E_RECEIVED, DONE
	uint8_t  ck[32], h[32];
	uint8_t  e_sk[32], e_pub_ellswift[64];
	uint8_t  k_send[32], k_recv[32];
	uint64_t n_send, n_recv;
	// reassembly
	uint8_t  rx[SV2_MAX_NOISE_FRAME + 2];
	uint32_t rx_len;
	uint8_t  msg[SV2_MAX_MSG];         // decrypted SV2 message being assembled
	uint32_t msg_len, msg_expected;
	// protocol
	bool     setup_done;
	uint32_t setup_flags;
	char     vendor[64], firmware[64], device_id[64];
	uint32_t channel_id;               // 0 = none; one channel per connection in v1
	char     user_identity[192];       // same limits as last_auth_username
	uint8_t  extranonce_prefix[4];
	uint32_t seq_expected;             // SubmitShares sequence tracking
	uint32_t last_job_id_sent;
	// reuse: T_DATUM_MINER_DATA vardiff/stats/targets
} T_DATUM_SV2_CLIENT;
```

One channel per TCP connection in v1. The Bitaxe opens exactly one.
Group channels and multi-channel proxies are a later concern.

## 9. Production-readiness checklist

Ordered by what bites first on a real network:

- **Bounded parsing.** Every `B0_*`/`SEQ0_*` read validates length
  against the remaining payload *and* against our fixed buffer. A
  malformed frame sets `kill_request`, never `panic_from_thread()`.
- **Handshake cost control.** ECDH + Schnorr is ~1 ms on x86, more on a
  Pi. Rate-limit handshakes per source IP and time out unfinished
  handshakes (5 s). Reuse `datum_socket_setoptions()` TCP settings.
- **Nonce discipline.** Noise nonces are u64 counters; refuse to send at
  2^64-1, and honour the spec's rekey guidance for long-lived Bitaxe
  connections (weeks of uptime are normal).
- **Frame limits.** Cap `msg_length` at what DATUM can produce
  (`coinb1 + coinb2 ≤ 32 KB`, 24 merkle branches) and chunk SV2 messages
  across 65519-byte Noise frames; ESP-Miner caps at 20 branches and a
  32-byte extranonce, both of which must be honoured on the send side.
- **Share accounting.** Sequence numbers must be strictly increasing per
  channel; batch `SubmitSharesSuccess` is allowed but per-share replies
  are simpler and what the Bitaxe already handles (it clamps
  `accepted_count`).
- **Stale and future-job rules.** Shares against a future job before its
  `SetNewPrevHash` are invalid; shares against the previous prevhash after
  a new one are `stale-share`. Map to DATUM's existing rejection codes.
- **Config parity.** Mirror `stratum_v1_*` knobs as `stratum_v2_*`
  entries in the config table, plus `sv2_authority_key_path`,
  `sv2_certificate_validity_days`. Generate the authority key on first
  run and print the base58 pubkey the Bitaxe UI expects.
- **Observability.** Expose SV2 clients in the existing `/clients` API
  page and `datum_api.c` JSON with protocol, channel id, handshake time.
- **Tests.**
  - Spec vectors for the hashed protocol name, HKDF, and a recorded NX
    handshake (SRI's `noise-sv2/src/test.rs` has them).
  - Codec round-trips for every message, in `--test`.
  - Fuzz the decoders (libFuzzer/AFL on `sv2_codec` and `sv2_frame`);
    SRI keeps a `fuzz/` dir worth mirroring.
  - Interop matrix: (1) ESP-Miner firmware under its own QEMU harness
    (`tools/run_qemu_tests.sh`) against our server, (2) SRI's Rust
    `mining-device` and `translator` from `sv2-apps`, (3) a real Bitaxe
    on regtest.
  - ASan/UBSan/TSan builds in CI; DATUM's thread pool is exactly where
    data races would hide.

## 10. Phasing

1. **Core library**: frame, codec, common + mining messages, Noise
   responder, self-tests, spec vectors. No DATUM code yet. Deliverable: a
   tiny `sv2_echo_server` that completes a handshake with ESP-Miner under
   QEMU and with SRI's mining-device.
2. **DATUM integration, extended channel only**: socket-app binary mode,
   `datum_sv2.c`, job broadcast, share submit, vardiff, config, API.
   Deliverable: Bitaxe mines on regtest through DATUM over SV2, blocks
   found are submitted by DATUM.
3. **Pre-staged future jobs** for the next height, `Reconnect` support,
   standard channels, group channels.
4. **Upstream**: PR to `OCEAN-xyz/datum_gateway`; offer the `sv2_*` core
   to ESP-Miner as a replacement component.

## 11. Open questions

- Repo strategy: `sv2.cc` as library + glue (proposal above) vs. a
  straight fork of `datum_gateway`? Affects how the upstream PR looks.
- License: DATUM is MIT. Matching MIT makes the upstream PR trivial;
  Apache-2.0 is the usual preference for new projects. Mixed licensing
  (core Apache-2.0, `datum_sv2*` MIT) is possible but awkward.
- Is OCEAN's `v2.srtm.ocean.xyz` a translator or native? If native, the
  DATUM protocol upstream could eventually be replaced by SV2 too, but
  that is a separate project.
- Certificate handling: static authority key per gateway (simple, what
  the Bitaxe UI expects) vs. short-lived certs signed by a long-term key
  (what SRI does). Start with the former.
