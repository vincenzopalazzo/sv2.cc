# Reading the checks

What each result means for someone mining on OCEAN through a DATUM
Gateway, starting with the cases that are easy to misread.

## Looks bad, usually isn't

- **Long gaps between shares.** OCEAN sets a minimum share difficulty for
  DATUM gateways (131072 in late 2026) and the gateway raises every
  channel to it. The expected time per share is
  `difficulty × 2^32 / hashrate`: about 9 minutes at 1 TH/s, about 2 hours
  at 77 GH/s, longer for smaller miners. The script flags a worker only
  when its last share is more than four times overdue, which a healthy
  miner hits less than 2% of the time. Shares are credited by difficulty,
  so fewer, harder shares earn the same.
- **AxeOS `sharesAccepted` at 0.** It resets on every restart and every
  switch between primary and fallback pool. Read it with the uptime and
  the fallback flag.
- **OCEAN shows the worker "Offline" or with 0 hashrate in the 5-minute
  window.** OCEAN's short windows only count recent shares; with shares
  hours apart they are zero most of the time. Use the 3-hour and 24-hour
  windows, and the last share time.
- **Job height one off from the node tip.** A block can arrive between the
  two reads. Two or more apart is a real problem (stale templates, or the
  gateway reading a different node).
- **Tip age over an hour.** Blocks sometimes take that long. Only worry if
  the peers check also fails or it lasts several hours.
- **`assumeutxo` info.** A node that loaded a UTXO snapshot validates
  the old chain in the background for days. Mining works meanwhile.

## Looks minor, matters

- **Miner on its fallback pool.** It is still earning (usually on OCEAN
  directly over Stratum V1) so nothing looks broken on OCEAN, but it is not
  using the gateway or the user's own templates at all. Find out why the
  primary failed: the gateway down, a wrong key, wrong port.
- **Authority key mismatch** (SV2 miners). The Noise handshake can never
  succeed, so the miner sits on its fallback or reconnects in a loop. The
  fix is the key the gateway prints at startup
  (`Stratum V2 authority public key`). A changed gateway key usually means
  its key file was lost or the gateway runs from another directory.
- **Node in initial block download.** `getblocktemplate` refuses work
  until the sync ends, so the gateway has no jobs. Miners fall back.
- **Gateway not `Ready`.** With `pooled_mining_only` the gateway refuses
  miners while it can't reach OCEAN (on purpose: otherwise blocks would pay
  only `mining.pool_address`). Look at the pool-connection lines in the log.
- **Pool rejects above 2%.** Usually stale shares from a slow block switch
  (no `blocknotify` on the node), or a miner whose clock or firmware
  misbehaves. The per-client list shows which miner.
- **Gateway restarts** (systemd `NRestarts` > 0 or a short uptime). Every
  restart drops all miners for a while and resets the pool counters.
- **More than one `datum_gateway` process.** Two gateways competing for the
  same ports or key file.
- **Hashrate under 80% of expected.** Heat, power or a failing ASIC; check
  temperatures and the miner's own error rate in AxeOS.

## Sources that weren't checked

Say so in the report rather than guessing: "node not checked (no RPC
access from where the script ran)", "per-miner gateway stats not checked
(no admin password)". An unchecked source is not a passed check.
