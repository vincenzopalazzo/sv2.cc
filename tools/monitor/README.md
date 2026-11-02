# Live monitor for DATUM Gateways on Stratum V2

`sv2_datum_monitor.py` watches one or more DATUM Gateways, typically the
two builds of this repository (sv2.cc's own protocol layer and the SRI one)
running side by side on one host and mining to the same pool, and serves a
dashboard and a JSON view of them.

Every `interval_s` seconds it samples:

- **each gateway:**
  - its JSON API: ready, pool connection, shares the pool accepted and
    rejected, SV2 connections, channels and hashrate estimate, the current
    work;
  - its process, through the systemd unit's main PID: CPU, resident and
    swapped memory, major page faults a minute, threads, open files, uptime;
  - the lines its log grew by: warnings, errors, channel opens, connection
    resets, pool share answers, new blocks, failed template fetches, pool
    timeouts, blocks found, and template parses that took 5 s or more;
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

Alerts:

- **gateways:**
  - not running, API down or not ready;
  - ten or more miner connection resets in 15 minutes (a reconnect loop);
  - in 15 minutes: failed template fetches, error lines, pool rejections,
    slow template parses, or pool connections dropped after 60 s without
    data;
  - no new work for 5 minutes;
  - more than 100 major page faults a minute;
  - memory growing more than 1 MB a minute over the last 3 hours, once a
    gateway has run 4 (DATUM's template store fills for the first hours);
  - a block found.
- **miners:** unreachable, on the fallback pool, at zero hashrate for 5
  minutes, or reporting a power fault from the core regulator.
- **the node:** RPC failing, `getblocktemplate` over 2 s (warning) or 5 s
  (alert), no peers, or blocks behind headers.
- **OCEAN:** no share accepted for `ocean_share_age_warn_s`, for any worker
  of the address except those in `ocean_ignore_workers` (a miner switched off
  on purpose).

Slow parses, pool timeouts and page faults usually come together and mean the
host is short of memory: see "On a host short of memory" in
`doc/RUNNING.md`.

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
