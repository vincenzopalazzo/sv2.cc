# Getting the node to the tip

The gateway cannot hand out work until Bitcoin Core leaves initial block
download (`getblocktemplate` refuses until then), so a slow sync is the
usual long pole. Measure before changing anything:

```sh
bitcoin-cli getblockchaininfo | grep -E '"(blocks|headers|initialblockdownload|verificationprogress)"'
grep UpdateTip ~/.bitcoin/debug.log | tail -n 2     # blocks per hour from two samples an hour apart
cat /proc/pressure/io                                # "full" well above 20%: disk-bound
lsblk -d -o NAME,ROTA,SIZE,MODEL                     # ROTA 1 on bare metal: a spinning disk
```

## Space

Full mainnet in late 2026 is about 780 GB of blocks plus undo data and an
11 GB chainstate (about 900 GB; plan 1 TB+, it grows about 85 GB a year).
Pruned (`prune=2000`) is about 15 GB. The gateway works with a pruned
node. Testnet4 is about 14 GB unpruned.

## What helps

- **An SSD for the chainstate.** Below the `assumevalid` height Core skips
  script checks, so the sync is bound by random reads of the UTXO database.
  A 7200 rpm disk manages a few hundred blocks an hour on recent blocks;
  an SSD does tens of thousands of random reads a second. Keep the block
  files on the big disk with `-blocksdir` and the datadir on the SSD.
- **An assumeutxo snapshot** (Core 28+). `loadtxoutset` jumps the active
  chain to the snapshot height; the old chain validates up to it in the
  background. Each Core release accepts only the heights compiled into it
  (31.1: 840,000 / 880,000 / 910,000 / 935,000; 32.0 adds 965,000). Get the
  file from a source tied to the Core PR that added the height and check
  its sha256 against an independent reviewer's value. Then:

  ```sh
  bitcoin-cli getmempoolinfo        # size must be 0, and only one chainstate (getchainstates)
  bitcoin-cli setnetworkactive false
  bitcoin-cli -rpcclienttimeout=0 loadtxoutset /path/to/mainnet-<height>-utxos.dat
  bitcoin-cli setnetworkactive true
  ```

  Turning the network off during the load matters on a slow disk: with the
  old chain still syncing beside it, one load crawled at a million coins
  every 9 to 95 minutes; with the network off the same 164M coins loaded
  in 20 minutes and the hash check took another 17. Run it detached
  (`setsid nohup`) so an SSH drop does not matter, and do not restart Core
  while it runs: an interrupted load is discarded and starts over. After
  `successfully activated snapshot` in `debug.log` the snapshot file can be
  deleted. Mining becomes possible when the new chain reaches the tip, not
  when the background validation finishes.

## What does not help, or hurts

- **A much larger `dbcache` on a disk-bound sync.** On the hard disk it
  changed nothing measurable (640 vs 590 blocks/h) because the cache fills
  only as fast as the disk delivers. On a 16 GB machine shared with other
  services, `dbcache=6000` plus a snapshot load pushed it into swap on the
  same disk, and it hard-reset twice (the journal just stopped after
  "Under memory pressure" messages; most likely the hardware watchdog).
  Size `dbcache` to the free memory, not the chainstate.
- **Copying or skipping block downloads.** Peers deliver blocks faster than
  a disk-bound node can apply them; the blocks are the input, not the
  bottleneck.
- **Restarting Core to "speed it up".** Each restart empties the cache.

## Another node in the meantime

To mine before the local node is synced, point `bitcoind.rpcurl` at a node
the user owns that is already at the tip (over an SSH tunnel or VPN, never
an RPC port open to the internet), then switch back once the local node is
synced.
