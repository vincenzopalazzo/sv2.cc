#!/usr/bin/env python3
"""Back up, repoint and restore an AxeOS (ESP-Miner) miner's primary pool.

    axeos.py check   http://MINER                 model, firmware, SV2 support, pools
    axeos.py status  http://MINER                 what it mines on now, shares, fallback
    axeos.py backup  http://MINER --out FILE      save /api/system/info (never overwrites)
    axeos.py point   http://MINER --backup FILE --host GW --port 23335 --user ADDR[.worker] --key BASE58
    axeos.py restore http://MINER --backup FILE [--password x]

`point` changes only the primary pool and refuses to run without a backup of
this same miner, so the fallback pool (normally OCEAN over Stratum V1) keeps
the miner earning if the gateway goes away, and `restore` can always put it
back. Uses PATCH /api/system and POST /api/system/restart, as AxeOS 2.14
accepts. Standard library only.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

# The primary-pool fields `point` writes and `restore` writes back.
PRIMARY = ("stratumURL", "stratumPort", "stratumUser", "stratumProtocol",
           "stratumV2ChannelType", "stratumV2AuthorityPubkey", "stratumTLS")


def api(base, method, path, body=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw) if raw and method == "GET" else None


def info(base):
    return api(base, "GET", "/api/system/info")


def pool_fields(d):
    """Every pool setting AxeOS reports, without the live fallback flag."""
    return sorted(k for k in d if ("tratum" in k or "allback" in k) and k != "isUsingFallbackStratum")


def restart_and_wait(base, limit=120):
    try:
        api(base, "POST", "/api/system/restart")
    except (urllib.error.URLError, OSError):
        pass  # the miner may drop the connection while it restarts
    t0 = time.time()
    time.sleep(5)
    while time.time() - t0 < limit:
        try:
            return info(base)
        except (urllib.error.URLError, OSError, ValueError):
            time.sleep(2)
    sys.exit(f"{base} did not come back within {limit} s after the restart")


def same_miner(d, b):
    # AxeOS reports the MAC address; fall back to the hostname
    for k in ("macAddr", "hostname"):
        if k in d and k in b:
            return d[k] == b[k]
    return True


def describe(d):
    proto = d.get("stratumProtocol", "V1 (firmware without SV2)")
    fb = d.get("isUsingFallbackStratum")
    hr = d.get("hashRate")
    print(f"miner      {d.get('hostname', '?')} {d.get('ASICModel', '?')} board {d.get('boardVersion', '?')}, firmware {d.get('version', '?')}")
    print(f"primary    {proto} {d.get('stratumURL')}:{d.get('stratumPort')} user {d.get('stratumUser')}")
    print(f"fallback   {d.get('fallbackStratumProtocol', '')} {d.get('fallbackStratumURL')}:{d.get('fallbackStratumPort')} user {d.get('fallbackStratumUser')}")
    print(f"now on     {'FALLBACK' if fb else 'primary'}")
    if hr is not None:
        print(f"hashrate   {float(hr):.1f} GH/s")
    print(f"shares     accepted {d.get('sharesAccepted')} rejected {d.get('sharesRejected')} (reset on primary/fallback switches)")


def cmd_check(a):
    d = info(a.miner)
    describe(d)
    sv2 = "stratumProtocol" in d
    print(f"SV2        {'supported' if sv2 else 'NOT supported: update the firmware before using Stratum V2'}")
    print(f"pool keys  {len(pool_fields(d))}: {', '.join(pool_fields(d))}")
    return 0 if sv2 else 1


def cmd_status(a):
    describe(info(a.miner))
    return 0


def cmd_backup(a):
    if os.path.exists(a.out):
        sys.exit(f"{a.out} exists; refusing to overwrite a backup (it may be the only copy of the original settings)")
    d = info(a.miner)
    with open(a.out, "x") as f:
        json.dump(d, f, indent=2, sort_keys=True)
    print(f"saved {len(d)} settings ({len(pool_fields(d))} pool fields) of {d.get('hostname', a.miner)} to {a.out}")
    describe(d)
    return 0


def load_backup(a, d):
    try:
        with open(a.backup) as f:
            b = json.load(f)
    except (OSError, ValueError) as e:
        sys.exit(f"cannot read the backup {a.backup}: {e}; run `backup` first")
    if not same_miner(d, b):
        sys.exit(f"{a.backup} was taken from a different miner ({b.get('hostname')}, {b.get('macAddr')})")
    return b


def cmd_point(a):
    d = info(a.miner)
    load_backup(a, d)
    if "stratumProtocol" not in d:
        sys.exit("this firmware has no Stratum V2 support (no stratumProtocol field); update it first")
    body = {
        "stratumURL": a.host,
        "stratumPort": a.port,
        "stratumUser": a.user,
        "stratumPassword": "x",
        "stratumProtocol": "SV2",
        "stratumV2ChannelType": a.channel,
        "stratumV2AuthorityPubkey": a.key,
    }
    if "stratumTLS" in d:
        body["stratumTLS"] = 0  # SV2 brings its own Noise encryption; AxeOS reports this as 0/1
    api(a.miner, "PATCH", "/api/system", body)
    print(f"primary pool set to SV2 {a.host}:{a.port} as {a.user}; restarting")
    restart_and_wait(a.miner)
    time.sleep(10)
    d = info(a.miner)
    describe(d)
    wrong = [k for k in ("stratumURL", "stratumPort", "stratumProtocol", "stratumV2AuthorityPubkey")
             if str(d.get(k)) != str(body[k])]
    if wrong:
        print(f"WARNING: the miner reports different values for {wrong}")
        return 1
    return 0


def cmd_restore(a):
    d = info(a.miner)
    b = load_backup(a, d)
    body = {k: b[k] for k in PRIMARY if k in b and k in d}
    body["stratumPassword"] = a.password
    for attempt in range(1, 6):
        try:
            api(a.miner, "PATCH", "/api/system", body)
            restart_and_wait(a.miner)
            time.sleep(10)
            d = info(a.miner)
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"restore attempt {attempt} failed: {e}")
            time.sleep(10)
            continue
        fields = pool_fields(b)
        bad = [k for k in fields if d.get(k) != b.get(k)]
        if not bad:
            print(f"RESTORED: all {len(fields)} pool fields match {a.backup}; "
                  f"password set to {'the given value' if a.password != 'x' else 'x (AxeOS does not report the old one)'}")
            describe(d)
            return 0
        print(f"attempt {attempt}: still different: " + ", ".join(f"{k}={d.get(k)!r} (backup {b.get(k)!r})" for k in bad))
    print("RESTORE FAILED: set the pool by hand in AxeOS from the backup file")
    return 1


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("check", "status", "backup", "point", "restore"):
        s = sub.add_parser(name)
        s.add_argument("miner", help="miner base URL, e.g. http://192.168.1.50")
        if name == "backup":
            s.add_argument("--out", required=True)
        if name in ("point", "restore"):
            s.add_argument("--backup", required=True, help="file written by `backup` for this miner")
        if name == "point":
            s.add_argument("--host", required=True, help="gateway IP or hostname, no scheme or port")
            s.add_argument("--port", type=int, default=23335)
            s.add_argument("--user", required=True, help="Bitcoin address OCEAN credits, optionally .worker")
            s.add_argument("--key", required=True, help="gateway's base58 authority public key")
            s.add_argument("--channel", choices=("extended", "standard"), default="extended")
        if name == "restore":
            s.add_argument("--password", default="x")
    a = p.parse_args()
    if not a.miner.startswith(("http://", "https://")):
        a.miner = "http://" + a.miner
    return {"check": cmd_check, "status": cmd_status, "backup": cmd_backup,
            "point": cmd_point, "restore": cmd_restore}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
