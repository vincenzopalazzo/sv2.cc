# Live testing sv2.cc against the SRI pool and CKpool

Brainstorm, 2026-10-29. Line numbers refer to `tools/sv2_miner_sim.c` at
1661c45, the single-channel simulator these runs used.

## The two endpoints

| | SRI pool | CKpool solo |
|-|----------|-------------|
| Address | `75.119.150.111:3333` | `stratum.ckpool.org:3336` (`:4336` rental-only, high diff) |
| Authority key | `9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72` | `9anrRNhBh7869XtNnFcCuGBRZP51E635qGbu457J5kHdszhfRc3` |
| Network | mainnet: its prev hash was block 973678, nbits 17020093 | mainnet, 2% fee |
| Starting difficulty | 0.00232827 | minimum 10,000 |
| User identity | not checked | Bitcoin address, optional `.worker` |

The SRI key is the example key from SRI's documentation (`src/sv2_tests.c:529`
already tests it), so its private key is public. The handshake there proves
interoperability, not the pool's identity. CKpool's key is its own. Its page
also lists experimental Job Declaration on `:3337`. The key printed for it
there is one character shorter than the mining key, so don't trust it as
shown.

## What the live probe already showed

`build/sv2_miner_sim` from this branch (Release, `sv2cc-dev` image):

| Step | SRI, extended | SRI, standard | CKpool, extended | CKpool, standard |
|------|---------------|---------------|------------------|------------------|
| Noise handshake, responder authenticated | ok | ok | ok | ok |
| SetupConnectionSuccess | v2, flags 0 | v2, flags 0 | v2, flags 0 | v2, flags 0 |
| Open channel | ok: extranonce 16 + prefix 4, diff 0.0023 | ok: diff 0.0023 | ok: extranonce 8 + prefix 4, diff 10000 | ok: diff 10000 |
| First job + SetNewPrevHash | ok, merkle path 13 | ok | ok, merkle path 10 | ok |
| Later jobs | - | - | non-future, every 30 s | non-future, every 30 s |
| Share found and submitted | after 1 s | after 2 s | - (CPU) | - (CPU) |
| SubmitShares.Success / Error | none in 90 s | none in 90 s | - | - |
| SetTarget | diff 0.0003 after ~77 s | none in 90 s | diff 10000 at open | diff 10000 at open |

The CKpool columns use the operator's own Bitcoin address, with a `.sv2cc-sim` worker.
With `sv2cc-probe` as the user, CKpool refused both channel types with
OpenMiningChannelError, so it needs a Bitcoin address as the user identity.

Client gaps, all in `tools/sv2_miner_sim.c`:

1. **Batched acks.** The sim waits for a verdict after each share before
   mining the next (`:599`). SRI's pool appears to acknowledge in batches;
   `SubmitShares.Success` has `last_sequence_number` and
   `new_submits_accepted_count` for that. The sim stalls after one share, and
   the pool's vardiff sees one share a minute and lowers the target.
2. **Unlogged error codes.** On a refused channel the sim logs only the
   message type (`:582`), not `error_code`. With a Bitcoin address as the user
   identity, CKpool opened both channel types, so the user identity was the
   cause.
3. **`--jobs` counts only SetNewPrevHash.** CKpool sends a non-future job every
   30 s and a SetNewPrevHash only on a new block. The sim does swap the
   non-future jobs in (`:149`), but `--jobs 2` waits ~10 min for a new block.
   The live check should count NewMiningJob too.
4. **Group channels ignored.** SRI's pool puts the extended channel (id 2) in
   group channel 1. It sends one job and one SetNewPrevHash to channel 2 at
   open, then a NewExtendedMiningJob to channel 1 about every 6 s, and its
   SetNewPrevHash messages go there too. The sim keeps only `channel_id`
   (`:569`), not `group_channel_id`, and drops every message for another
   channel (`:134`). Over 29 min it saw 1 job while mainnet found 5 blocks.
   The library is fine: `src/` decodes `group_channel_id` and decoded every
   group job; the drop happens after decoding. Found with a scratchpad build
   that logs every frame.

Aside: the build reported `hashing with portable`, so the ARMv8 SHA backend
was not used in the container.

## One-hour run, 2026-10-29 09:38-10:39 UTC

the Bitaxe mined on CKpool over SV2 (extended channel). Three
`sv2_miner_sim` instances ran alongside it: CKpool extended and standard
(jobs only), and SRI extended (mining).

| | Result |
|-|--------|
| Bitaxe on CKpool | 169 accepted, 0 rejected, never on fallback, ~440 GH/s, diff 2328 (below the 10,000 the page states), best share 516,314 |
| CKpool share acks | 148 acks for 1 share, 7 for 2; 1.44 s average response (OCEAN V1: ~140 ms) |
| Bitaxe log | 0 errors, 0 warnings; 122 jobs, 9 new prev hashes |
| sim, CKpool extended / standard | 123 jobs and 10 prev hashes each (open + 9 blocks), same seconds as the Bitaxe; 0 decode errors |
| sim, SRI extended | 1 job, 1 prev hash, 55 SetTarget: the group-channel drop (gap 4) |
| solo.ckpool.org/users/&lt;address&gt; | 404 throughout |
| Restore | back on OCEAN V1 at 10:39:27, hashing 446 GH/s |

No library (`src/`) bug showed up. All four gaps are in `tools/sv2_miner_sim.c`.
CKpool also acks some shares in pairs, so batched acks are not SRI-only.

## Outcome of approach A

Implemented the same day on 1661c45, then ported on 2026-11-02 to the
multi-channel simulator on main. Messages for a group channel go to every
channel in it. The next share goes to the channel that has submitted the
fewest, so channels still take turns without waiting for verdicts. Gap 3
became a new `--new-jobs N`: `--jobs` keeps counting SetNewPrevHash, because
`tests/datum_end_to_end.sh` relies on it to see the one sent after an nbits
change. The refused-channel code (gap 2) was already logged on main.

`tests/live_pool.sh` passed all four cases on 1661c45:

- SRI, extended: group jobs 2-4 activated; 10 shares acknowledged in one
  `SubmitShares.Success` (`last_seq=9 accepted=10`). So SRI's pool acks in
  batches of 10.
- SRI, standard: the last two shares used a group extended job, with the
  merkle root built from the channel's 20-byte extranonce prefix; all 10
  accepted.
- CKpool, extended and standard: first job plus the 30 s replacement.

Along the way, standard channels now roll ntime per job, so a second share on
the same job is no longer a duplicate of the first.

## Clarified problem statement

**Goal:** prove sv2.cc's client code works against two independent,
production SV2 pools, SRI's and CKpool's, and turn that into a repeatable
check.

**Constraints:**

- Nothing in `src/` gains OS or allocation dependencies; fixes go in `tools/`.
- Live tests are opt-in (network, third-party uptime), never part of `ctest`.
- CKpool is mainnet at difficulty 10,000. A CPU never finds a share there
  (~4.3e13 hashes each), so the sim only checks handshake, channel and jobs.
  Real shares need real hashrate.
- CKpool's user identity is the operator's own Bitcoin address: on a solo
  pool a found block pays it.
- the Bitaxe is touched only with explicit approval and restored to OCEAN
  V1 afterwards.

**Non-goals:**

- Adding SV2 to ckpool: it already has it.
- Job Declaration against either pool's JDS.
- Any fake or replayed work sent to CKpool.

**Success criteria:**

- SRI: the sim gets N shares acknowledged on both channel types, counted from
  batched `SubmitShares.Success`.
- CKpool: the sim opens extended and standard channels with the payout
  address and sees the first job plus at least one replacement job. Any
  refusal is logged with its `error_code`.
- Every rejection (channel or share) shows up as a logged error code, never a
  hang.

## Approaches considered

### Approach A: sim fixes + opt-in live script for both pools

- Sketch: keep mining while shares are unacknowledged, count acks from
  `new_submits_accepted_count`, apply SetTarget and new jobs mid-scan, log
  `error_code` for OpenMiningChannelError and SubmitShares.Error, let
  `--jobs` count NewMiningJob as well as SetNewPrevHash, and accept jobs and
  prev hashes sent to the channel's `group_channel_id`. Wrap it in
  `tests/live_pool.sh`. It runs a shares mode against SRI and a jobs-only mode
  against CKpool, with the payout address as an argument.
- Affected files: `tools/sv2_miner_sim.c`, new `tests/live_pool.sh`,
  `README.md` (Testing), `doc/RUNNING.md`.
- Tradeoffs: small; covers both pools and both channel types. Real shares only
  on SRI; on CKpool it proves handshake, channel and job parsing but no share
  path.
- Effort: S

### Approach B: the Bitaxe on CKpool SV2 as the hashrate reference

- Sketch: with approval, point the Bitaxe at `stratum.ckpool.org:3336` for
  about an hour. At the 425 GH/s it reported on 2026-10-29, it finds a
  diff-10,000 share about every 100 s, ~35 an hour. A second Bitaxe could
  take this role so the first stays on OCEAN, but the one available answered
  ping and refused HTTP on 2026-10-29, ran AxeOS v2.13.1 (no SV2) and last
  reported a power fault.
  Compare its AxeOS counters with solo.ckpool.org's per-address stats, then
  restore OCEAN V1.
- Affected files: none in the repo; notes in `doc/BITAXE.md`.
- Tradeoffs: real mainnet shares on CKpool, and a reference for what CKpool
  accepts. But it exercises ESP-Miner's SV2 client, not sv2.cc. It also takes
  the Bitaxe off OCEAN for the test.
- Effort: S (mostly waiting)

### Approach C: sv2.cc relay between the Bitaxe and CKpool

- Sketch: a small relay tool, SV2 server downstream and sv2.cc client
  upstream. The Bitaxe connects to it, and it forwards jobs and shares to
  CKpool. sv2.cc's client then carries real mainnet hashrate at CKpool's
  difficulty, and both sv2.cc roles are on the wire at once.
- Affected files: new `tools/sv2_relay.c`, reusing `tools/sv2_tool_net.c` and
  `tools/sv2_share.c`; a script next to A's.
- Tradeoffs: the only option that puts sv2.cc's client on CKpool's share
  path. It's a new tool, though: channel and extranonce mapping, job IDs and
  difficulty forwarding all have edge cases, and it needs the Bitaxe like B.
- Effort: M

## Recommendation

Do A now: it's a small change, it covers every gap found so far, and it makes
the two pools standing interop targets. Add B, as the reference for CKpool,
once you OK moving the Bitaxe. Do C only if sv2.cc's own client must be
shown carrying real shares to CKpool.

## Open questions

- OK to move the Bitaxe to CKpool SV2 for a timed test (approach B)?
- What does the SRI pool expect as user identity? `sv2cc-probe` opens a
  channel, but on mainnet a solo-style pool would need a payout address.
- Which software serves CKpool's SV2: ckpool itself or an SRI pool in front?
  Both pools answer SetupConnection identically (v2, flags 0).
