# Troubleshooting

`doc/BITAXE.md` in sv2.cc has the full table with the exact log lines;
this is the short version plus what is specific to the SRI build.

## Miner side (AxeOS log or `axeos.py status`)

| Symptom | Cause and fix |
|---------|---------------|
| `Noise handshake failed, reconnecting...` in a loop | The pinned key does not match the gateway's authority key, or another service answers on that port. Compare with the gateway's `Stratum V2 authority public key` line; the base58 string must match exactly. A clock far off from the gateway's can also fail the certificate check. |
| `Invalid decoded length (expected 38)` | The key was pasted incompletely or with extra characters (it is 50 to 52 base58 characters). |
| `SV2 authentication required but no authority pubkey configured` | Require Auth is on and the key field is empty. |
| Connects, then drops with no job | The gateway has no template: node still in IBD, RPC failing, or the gateway not connected to OCEAN with `pooled_mining_only` on. Check the gateway log. |
| `OpenChannel rejected by pool` | Empty user identity, or the gateway is at `max_clients`. Debug log shows the reason next to `sv2_open_channel`. |
| `isUsingFallbackStratum` true | The miner gave up on the gateway and is on its fallback (normally OCEAN V1): still earning, but not through the gateway. Fix the gateway, then restart the miner or wait for it to retry the primary. |
| `sharesAccepted` back to 0 | AxeOS resets it when switching between primary and fallback. Not a failure by itself. |
| Connection refused or timeout | Wrong port, `listen_port: 0`, `listen_addr` on another interface, or a firewall. `nc -vz GATEWAY 23335` from the miner's network. |
| No SV2 protocol selector or `stratumProtocol` field | The firmware predates SV2 support. Update ESP-Miner. |

## Gateway side

| Symptom | Cause and fix |
|---------|---------------|
| No `DATUM Server MOTD` line, miners refused | The gateway can't reach `datum-beta1.mine.ocean.xyz:28915` (DNS, firewall, outage). With `pooled_mining_only` it refuses miners until it can, on purpose. |
| RPC errors mentioning "initial sync", no work | The node is in IBD. See `node-sync.md`. |
| `Either bitcoind.rpcuser ... or bitcoind.rpccookiefile is required` | No RPC credentials in the config. |
| `Cannot open cookie file` | Wrong path, or the gateway's user can't read it (`rpccookieperms=group` on Core 28+, or run as the node's user). |
| `authority_key_file and certificate_validity_hours are not accepted` after an upgrade | The gateway no longer holds the authority secret. Issue a key file with the same key (`SV2_AUTHORITY_SECRET_KEY` set to the old file's 64 hex digits), keep the old file off the gateway, set `active_static_key`; miners keep their key. |
| `Stratum V2 static key and certificate from ...: the certificate is valid from ...` at startup, or miners failing the handshake later | The certificate ran out or is not valid yet. Issue a new key file and move it into place. |
| Difficulty stuck at 131072, shares minutes or hours apart | Normal: OCEAN's minimum difficulty. Time per share is `difficulty × 2^32 / hashrate`. |
| Stale shares after every block | One or two per block change are normal. Constant stales mean `blocknotify` is missing, so the gateway only sees new blocks on its poll. |

## Specific to the SRI build (`SV2_BACKEND=sri`)

These are behaviour differences from the default sv2.cc build, all
documented in `doc/SRI_BACKEND.md`:

- Each handshake generates a fresh static key and signs a fresh
  certificate (sv2.cc reuses one per thread), so connection setup costs
  more CPU. Irrelevant for a few miners, visible with hundreds.
- A `SetupConnection` with an unknown protocol number (> 2) is dropped
  instead of answered with `SetupConnection.Error`.
- The certificate is valid from the moment of the handshake. A miner whose
  clock is behind the gateway's by more than its leeway rejects it;
  ESP-Miner only checks the signature, so a Bitaxe is not affected.
- On x86_64 a build without `RUSTFLAGS="-C target-cpu=native"` (or
  `x86-64-v3`) encrypts 3 to 4 times slower per message.
- Build errors about a missing `sv2_sri` package mean the Rust part did not
  build: check that `cargo` is on `PATH` and the host can reach GitHub and
  crates.io for the pinned crates.

If the SRI build itself is the suspect, build the default one
(`datum/build.sh` without `SV2_BACKEND`) with the same config: both pass
the same end-to-end and SRI interop tests, so a problem that disappears is
in the SRI layer.
