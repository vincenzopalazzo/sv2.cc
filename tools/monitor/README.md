# Live monitor for DATUM Gateways on Stratum V2

`sv2_datum_monitor.py` watches one or more DATUM Gateways, typically the
two builds of this repository (sv2.cc's own protocol layer and the SRI one)
running side by side on one host and mining to the same pool, and serves a
dashboard and a JSON view of them.

Every `interval_s` seconds it samples:

- **each gateway:** its JSON API (ready, pool connection, shares the pool
  accepted and rejected, SV2 connections, channels and hashrate estimate,
  the current work), its process through the systemd unit's main PID (CPU,
  resident and swapped memory, threads, open files, uptime), and the lines
  its log grew by (warnings, errors, channel opens, connection resets,
  pool share answers, new blocks, failed template fetches, blocks found);
- **each miner:** AxeOS's `/api/system/info` (hashrate, temperature, power,
  shares, fallback flag, which gateway it is on, by SV2 port);
- **the pool:** OCEAN's public API for the payout address, every
  `ocean_interval_s` (workers' last share, hashrate, unpaid);
- **the template node:** Bitcoin Core's RPC (height, peers, mempool), and
  every `gbt_interval_s` how long `getblocktemplate` takes, since DATUM
  gives up after 5 seconds.

It serves:

| Path | What |
|------|------|
| `/` | the dashboard, refreshed every 15 s |
| `/json` | current state, `status` (`ok`, `warn`, `alert`) and `alerts`, for bots |
| `/history.json?hours=N` | the samples behind the charts, up to `history_hours` |
| `/healthz` | `ok` |

With `history_file` set, every sample is appended to it as a JSON line and the
last `history_hours` are loaded again at start, so the charts survive a
restart; the file is trimmed back to the window as it grows.

Alerts: a gateway not running, its API down or not ready; ten or more
miner connection resets in 15 minutes (a reconnect loop); failed template
fetches, error lines or pool rejections in 15 minutes; no new work for 5
minutes; memory growing more than 1 MB a minute over the last 3 hours, once a
gateway has run 4 (DATUM's template store fills for the first hours); a block found;
a miner unreachable, on its fallback pool or at zero hashrate for 5
minutes; the node's RPC failing, `getblocktemplate` over 2 s (warning) or
5 s (alert), no peers, or blocks behind headers; no share accepted by OCEAN
for `ocean_share_age_warn_s`.

Nothing published carries a secret: no RPC credentials (the password is
read from `rpcpassword_file`), no admin password, no miner URL, and LAN
addresses in log lines are masked.

## Run

Standard library only (Python 3.8 or later), on the gateways' host so it
can read their processes and logs:

    cp tools/monitor/config.example.json monitor.json   # edit it
    python3 tools/monitor/sv2_datum_monitor.py monitor.json

As a service:

    [Unit]
    Description=Live monitor of the DATUM Gateways
    After=network-online.target

    [Service]
    User=datum
    ExecStart=/usr/bin/python3 /opt/sv2.cc/tools/monitor/sv2_datum_monitor.py /etc/sv2-datum-monitor.json
    Restart=always

    [Install]
    WantedBy=multi-user.target

It listens on `127.0.0.1:7199` by default; publish it through a reverse
proxy or a tunnel if it should be reachable from outside.
