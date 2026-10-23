#!/usr/bin/env python3
"""A stand-in for a DATUM pool server: OCEAN's side of the DATUM protocol.

Just enough of the server for DATUM Gateway to connect, configure itself and
submit work: the handshake, the encrypted channel, the client configuration,
coinbaser responses carrying payout outputs, template validation and share
responses.  Every share is checked the way the pool has to check it:

- the coinbase is rebuilt from the job's coinb1/coinb2, the share's
  extranonce, the difficulty byte the share claims and the quick-diff tweak;
- the header is rebuilt from the job's merkle branches, and its hash must
  meet the claimed difficulty, which must be at least the pool minimum;
- a share flagged as a block must meet the network target;
- the coinbase must carry the pool's prime id, pay the outputs this pool
  handed out in its coinbaser, and send the rest to the pool's script;
- the first share of each job triggers a template validation request, and
  the transactions the gateway returns must rebuild the job's merkle path.

    fake_datum_pool.py --port 28915 [--state state.json] [--min-diff 1]

It prints "fake_datum_pool: pubkey <hex>", the value for the gateway's
datum.pool_pubkey.  The state file records every share and its verdict so a
test can assert on it after the run.  Needs PyNaCl (python3-nacl).
"""
import argparse
import hashlib
import json
import os
import random
import socket
import struct
import sys
import threading
import time

from nacl import bindings as nb
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.signing import SigningKey, VerifyKey

M32 = 0xFFFFFFFF
DIFF1 = 0xFFFF << 208
SHARE_ACCEPTED = 0x50
SHARE_REJECTED = 0x66


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def u16(b, i):
    return struct.unpack_from("<H", b, i)[0]


def u32(b, i):
    return struct.unpack_from("<I", b, i)[0]


def u64(b, i):
    return struct.unpack_from("<Q", b, i)[0]


def header_feedback(i):
    # datum_header_xor_feedback(): each header key derives the next one
    k = (i * 0xCC9E2D51) & M32
    k = ((k << 15) | (k >> 17)) & M32
    k = (k * 0x1B873593) & M32
    h = 0xB10CFEED ^ k
    h = ((h << 13) | (h >> 19)) & M32
    h = (h * 5 + 0xE6546B64) & M32
    h ^= 4
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & M32
    h ^= h >> 16
    return h


def header_pack(cmd_len, proto_cmd, signed=False, enc_pubkey=False, enc_channel=False):
    # T_DATUM_PROTOCOL_HEADER, a packed little-endian 32-bit bitfield
    return ((cmd_len & 0x3FFFFF) | (int(signed) << 24) | (int(enc_pubkey) << 25)
            | (int(enc_channel) << 26) | ((proto_cmd & 0x1F) << 27))


def header_unpack(v):
    return {
        "cmd_len": v & 0x3FFFFF,
        "signed": bool(v >> 24 & 1),
        "enc_pubkey": bool(v >> 25 & 1),
        "enc_channel": bool(v >> 26 & 1),
        "proto_cmd": v >> 27 & 0x1F,
    }


def nonce_increment(n):
    # datum_increment_session_nonce(): six native (LE) words, carry upward
    for w in range(0, 24, 4):
        v = (u32(n, w) + 1) & M32
        struct.pack_into("<I", n, w, v)
        if v:
            return


def session_nonces(nk, session_pk_ed):
    # The client's session_nonce_receiver and session_nonce_sender.
    recv, send = bytearray(24), bytearray(24)
    nk = (nk - 42) & M32
    nk ^= u32(session_pk_ed, 7)
    for j in range(0, 24, 4):
        r = header_feedback((nk - 42) & M32)
        struct.pack_into("<I", recv, j, r)
        struct.pack_into("<I", send, j, r ^ 0x57575757)
        nk = ~r & M32
    return recv, send


def varint(b, i):
    v = b[i]
    if v < 0xFD:
        return v, i + 1
    if v == 0xFD:
        return u16(b, i + 1), i + 3
    if v == 0xFE:
        return u32(b, i + 1), i + 5
    return u64(b, i + 1), i + 9


def txid(raw):
    # The id is the hash of the transaction without its witness.
    if len(raw) > 10 and raw[4] == 0 and raw[5] == 1:
        try:
            p = 6
            n, p = varint(raw, p)
            for _ in range(n):
                p += 36
                l, p = varint(raw, p)
                p += l + 4
            n, p = varint(raw, p)
            for _ in range(n):
                p += 8
                l, p = varint(raw, p)
                p += l
            if p + 4 <= len(raw):
                return sha256d(raw[:4] + raw[6:p] + raw[-4:])
        except (IndexError, struct.error):
            pass
    return sha256d(raw)


def merkle_path(txids):
    # The stratum merkle branches for the coinbase at index 0.
    path = []
    level = [None] + list(txids)
    while len(level) > 1:
        path.append(level[1])
        if len(level) % 2:
            level.append(level[-1])
        level = [None] + [sha256d(level[i] + level[i + 1]) for i in range(2, len(level), 2)]
    return path


def parse_coinbase(tx):
    """Return (input script, [(value, script)]) of a non-witness coinbase."""
    p = 4
    n, p = varint(tx, p)
    if n != 1:
        raise ValueError("coinbase has %d inputs" % n)
    p += 36
    l, p = varint(tx, p)
    script_sig = tx[p:p + l]
    p += l + 4
    n, p = varint(tx, p)
    outs = []
    for _ in range(n):
        value = u64(tx, p)
        p += 8
        l, p = varint(tx, p)
        outs.append((value, bytes(tx[p:p + l])))
        p += l
    if p + 4 != len(tx):
        raise ValueError("coinbase has %d trailing bytes" % (len(tx) - p - 4))
    return script_sig, outs


def nbits_target(nbits):
    exp = nbits >> 24
    mant = nbits & 0x007FFFFF
    return mant << (8 * (exp - 3)) if exp > 3 else mant >> (8 * (3 - exp))


class Pool:
    def __init__(self, args):
        self.args = args
        self.sign_key = SigningKey.generate()
        self.box_key = PrivateKey.generate()
        self.pubkey_hex = self.sign_key.verify_key.encode().hex() + self.box_key.public_key.encode().hex()
        self.prime_id = args.prime_id if args.prime_id is not None else random.randrange(1, 1 << 32)
        self.pool_script = bytes.fromhex("0014") + hashlib.sha256(b"fake datum pool").digest()[:20]
        self.payout_scripts = [bytes.fromhex("0014") + hashlib.sha256(b"payout %d" % i).digest()[:20]
                               for i in range(args.payouts)]
        self.lock = threading.Lock()
        self.state = {
            "pubkey": self.pubkey_hex,
            "prime_id": self.prime_id,
            "min_diff": args.min_diff,
            "connections": 0,
            "handshakes": 0,
            "configured": 0,
            "client_version": "",
            "coinbasers": 0,
            "shares_accepted": 0,
            "shares_rejected": 0,
            "blocks": 0,
            "reject_reasons": {},
            "users": {},
            "coinbase_ids": {},
            "jobs_validated": 0,
            "validation_failures": 0,
            "prevhashes": [],
            "shares": [],
        }
        self.save()

    def save(self):
        if not self.args.state:
            return
        tmp = self.args.state + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.state, f, indent=1)
        os.replace(tmp, self.args.state)

    def bump(self, key, sub=None, n=1):
        with self.lock:
            if sub is None:
                self.state[key] += n
            else:
                d = self.state[key]
                d[sub] = d.get(sub, 0) + n
            self.save()


class Session:
    """One gateway connection."""

    def __init__(self, pool, sock, peer):
        self.pool = pool
        self.sock = sock
        self.peer = peer
        self.send_lock = threading.Lock()
        self.alive = True
        self.jobs = {}          # DATUM job index -> job fields from the 0x01 block
        self.coinbasers = {}    # coinbaser id -> outputs we handed out
        self.next_coinbaser_id = 0
        self.seen = set()       # duplicate detection
        self.validation_pending = set()

    def log(self, msg):
        print("fake_datum_pool: %s" % msg, flush=True)

    def recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("gateway closed the connection")
            buf += chunk
        return bytes(buf)

    def read_frame(self, key):
        raw = u32(self.recv_exact(4), 0)
        h = header_unpack(raw ^ key)
        body = self.recv_exact(h["cmd_len"]) if h["cmd_len"] else b""
        return h, body

    # -- sending --

    def send_sealed(self, proto_cmd, payload):
        # Handshake reply: signed with the pool's long-term key, sealed to
        # the client's session key.
        payload += self.pool.sign_key.sign(payload).signature
        sealed = SealedBox(PublicKey(self.client_session_x)).encrypt(payload)
        with self.send_lock:
            hdr = header_pack(len(sealed), proto_cmd, signed=True, enc_pubkey=True) ^ self.send_key
            self.send_key = header_feedback(self.send_key)
            self.sock.sendall(struct.pack("<I", hdr) + sealed)

    def send_channel(self, proto_cmd, payload, signed=False):
        if signed:
            payload += self.session_sign.sign(payload).signature
        with self.send_lock:
            ct = nb.crypto_box_afternm(payload, bytes(self.send_nonce), self.shared)
            nonce_increment(self.send_nonce)
            hdr = header_pack(len(ct), proto_cmd, signed=signed, enc_channel=True) ^ self.send_key
            self.send_key = header_feedback(self.send_key)
            self.sock.sendall(struct.pack("<I", hdr) + ct)

    def pad(self):
        return os.urandom(1 + random.randrange(40))

    # -- handshake --

    def handshake(self):
        h, body = self.read_frame(0xDC871829)
        if h["proto_cmd"] != 1 or not h["enc_pubkey"] or not h["signed"]:
            raise ValueError("expected a sealed, signed hello, got %r" % h)
        try:
            plain = SealedBox(self.pool.box_key).decrypt(body)
        except CryptoError:
            raise ValueError("hello is not sealed to this pool's key")
        msg, sig = plain[:-64], plain[-64:]
        client_ed = msg[0:32]
        try:
            VerifyKey(client_ed).verify(msg, sig)
        except BadSignatureError:
            raise ValueError("hello signature does not verify")
        self.client_ed, self.client_x = client_ed, msg[32:64]
        session_ed, self.client_session_x = msg[64:96], msg[96:128]
        z = msg.index(b"\0", 128)
        version = msg[128:z].decode(errors="replace")
        if msg[z + 1] != 0xFE:
            raise ValueError("hello is missing its terminator")
        nk = u32(msg, z + 2)

        # The client sends with feedback(nk) and receives with feedback(~nk).
        self.recv_key = header_feedback(nk)
        self.send_key = header_feedback(~nk & M32)
        client_recv, client_send = session_nonces(nk, session_ed)
        self.send_nonce, self.recv_nonce = client_recv, client_send

        self.session_sign = SigningKey.generate()
        session_box = PrivateKey.generate()
        self.shared = nb.crypto_box_beforenm(self.client_session_x, session_box.encode())
        reply = (msg[0:128] + self.session_sign.verify_key.encode() + session_box.public_key.encode()
                 + self.pool.args.motd.encode() + b"\0")
        self.send_sealed(2, reply)
        self.log("handshake with %s, gateway %s" % (self.peer, version))
        with self.pool.lock:
            self.pool.state["handshakes"] += 1
            self.pool.state["client_version"] = version
            self.pool.save()

        # Client configuration: pool payout script, prime id, coinbase tag
        # and minimum difficulty.  Must be signed.
        tag = self.pool.args.tag.encode()
        cfg = (bytes([0x99, 0x01, len(self.pool.pool_script)]) + self.pool.pool_script
               + struct.pack("<I", self.pool.prime_id) + bytes([len(tag)]) + tag
               + struct.pack("<Q", self.pool.args.min_diff) + b"\x00\xFE")
        self.send_channel(5, cfg, signed=True)
        self.log("sent configuration: prime id %08x, min diff %d, pool script %s"
                 % (self.pool.prime_id, self.pool.args.min_diff, self.pool.pool_script.hex()))
        self.pool.bump("configured")

    # -- mining commands --

    def on_coinbaser_request(self, body):
        value = u64(body, 1)
        prevhash = body[9:41]
        cid = self.next_coinbaser_id
        self.next_coinbaser_id = (self.next_coinbaser_id + 1) & 0xFF
        outs = []
        each = min(self.pool.args.payout_sats, value // (len(self.pool.payout_scripts) + 1))
        for s in self.pool.payout_scripts:
            outs.append((each, s))
        self.coinbasers[cid] = {"value": value, "outputs": outs, "prevhash": prevhash}
        cb = bytes([cid]) + b"".join(struct.pack("<Q", v) + bytes([len(s)]) + s for v, s in outs)
        self.send_channel(5, bytes([0x11]) + struct.pack("<QI", value, len(cb)) + cb + self.pad())
        with self.pool.lock:
            self.pool.state["coinbasers"] += 1
            ph = prevhash[::-1].hex()
            if ph not in self.pool.state["prevhashes"]:
                self.pool.state["prevhashes"].append(ph)
            self.pool.save()
        self.log("coinbaser %d for %d sats on %s: %d payouts of %d sats"
                 % (cid, value, prevhash[::-1].hex()[:16], len(outs), each))

    def on_validation_reply(self, body):
        # 0x50 0x92: the job's full transaction list
        if body[1] != 0x92:
            self.log("ignoring template validation reply %02x" % body[1])
            return
        idx, status = body[2], body[3]
        job = self.jobs.get(idx)
        self.validation_pending.discard(idx)
        if status != 0x01 or job is None:
            self.log("template validation for job %d failed with status %02x" % (idx, status))
            self.pool.bump("validation_failures")
            return
        count = u16(body, 4)
        p, ids, size = 6, [], 0
        for _ in range(count):
            n = u16(body, p) | body[p + 2] << 16
            p += 3
            ids.append(txid(body[p:p + n]))
            size += n
            p += n
        ok = (body[p] == 0xFE and count == job["txn_count"] and size == job["txn_size"]
              and merkle_path(ids) == job["branches"])
        if ok:
            self.log("template for job %d validated: %d transactions rebuild its merkle path" % (idx, count))
            self.pool.bump("jobs_validated")
        else:
            self.log("template for job %d does NOT match its merkle path (%d txns, %d bytes)" % (idx, count, size))
            self.pool.bump("validation_failures")

    def on_share(self, body):
        p = 1
        job_idx, cb_id, flags, tbyte = body[p], body[p + 1], body[p + 2], body[p + 3]
        ntime, nonce, version = struct.unpack_from("<III", body, p + 4)
        en_size = body[p + 16]
        extranonce = body[p + 17:p + 17 + en_size]
        p += 17 + en_size
        z = body.index(b"\0", p)
        user = body[p:z].decode(errors="replace")
        p = z + 1 + 4
        is_block, subsidy_only, quickdiff = bool(flags & 1), bool(flags & 2), bool(flags & 4)
        new_job = False
        while body[p] != 0xFE:
            sec = body[p]
            p += 1
            if sec == 0x01:
                job = {"prevhash": body[p:p + 32], "pot_index": u16(body, p + 32), "nbits": body[p + 34:p + 38],
                       "coinbaser_id": body[p + 38], "height": u32(body, p + 39), "value": u64(body, p + 43)}
                job["txn_count"], job["txn_weight"], job["txn_size"], job["txn_sigops"] = struct.unpack_from("<IIII", body, p + 51)
                n = body[p + 67]
                p += 68
                job["branches"] = [body[p + 32 * i:p + 32 * i + 32] for i in range(n)]
                p += 32 * n
                job["coinbases"] = {}
                self.jobs[job_idx] = job
                new_job = True
            elif sec == 0x02:
                cid = body[p]
                l1, l2 = u16(body, p + 1), u16(body, p + 3)
                p += 5
                coinb1, coinb2 = body[p:p + l1], body[p + l1:p + l1 + l2]
                p += l1 + l2
                if job_idx in self.jobs:
                    self.jobs[job_idx]["coinbases"][cid] = (coinb1, coinb2)
            else:
                return self.reject(job_idx, tbyte, nonce, user, "bad-section-%02x" % sec, cb_id)

        if new_job and job_idx not in self.validation_pending:
            # ask for the whole template once per job, as the pool does to
            # check the work it is crediting
            self.validation_pending.add(job_idx)
            self.send_channel(5, bytes([0x50, 0x12, job_idx]) + self.pad())

        job = self.jobs.get(job_idx)
        if job is None:
            return self.reject(job_idx, tbyte, nonce, user, "unknown-job", cb_id)
        cb = job["coinbases"].get(0xFF if subsidy_only else cb_id)
        if cb is None:
            return self.reject(job_idx, tbyte, nonce, user, "unknown-coinbase", cb_id)
        if en_size != 12:
            return self.reject(job_idx, tbyte, nonce, user, "bad-extranonce-size", cb_id)

        coinb1 = bytearray(cb[0])
        pot = job["pot_index"]
        if pot >= len(coinb1) or coinb1[pot] != 0xFF:
            return self.reject(job_idx, tbyte, nonce, user, "bad-target-index", cb_id)
        # NOTE: same constants as the gateway's quick difficulty tweak
        if quickdiff:
            tail = u16(coinb1, len(coinb1) - 2)
            struct.pack_into("<H", coinb1, len(coinb1) - 2, 0x5144 if tail != 0x5144 else 0xAEBB)
        coinb1[pot] = tbyte
        coinbase = bytes(coinb1) + extranonce + cb[1]

        root = sha256d(coinbase)
        if not subsidy_only:
            for b in job["branches"]:
                root = sha256d(root + b)
        header = struct.pack("<I", version) + job["prevhash"] + root + struct.pack("<I", ntime) + job["nbits"] + struct.pack("<I", nonce)
        h = sha256d(header)
        hv = int.from_bytes(h, "little")
        share_diff = 1 << tbyte
        if share_diff < self.pool.args.min_diff:
            return self.reject(job_idx, tbyte, nonce, user, "below-pool-minimum", cb_id)
        if hv > DIFF1 // share_diff:
            return self.reject(job_idx, tbyte, nonce, user, "high-hash", cb_id)
        meets_network = hv <= nbits_target(u32(job["nbits"], 0))
        if is_block and not meets_network:
            return self.reject(job_idx, tbyte, nonce, user, "false-block-claim", cb_id)

        # the coinbase: pool prime id, the payouts we handed out, the rest to us
        try:
            script_sig, outs = parse_coinbase(coinbase)
        except (ValueError, IndexError, struct.error) as e:
            return self.reject(job_idx, tbyte, nonce, user, "bad-coinbase: %s" % e, cb_id)
        if struct.pack("<I", self.pool.prime_id) not in script_sig:
            return self.reject(job_idx, tbyte, nonce, user, "missing-prime-id", cb_id)
        paid = [(v, s) for v, s in outs if v > 0]
        pool_outs = [v for v, s in paid if s == self.pool.pool_script]
        others = [(v, s) for v, s in paid if s != self.pool.pool_script]
        if len(pool_outs) != 1:
            return self.reject(job_idx, tbyte, nonce, user, "pool-output-missing", cb_id)
        expect_total = (5000000000 >> (job["height"] // 210000)) if subsidy_only else job["value"]
        if sum(v for v, s in paid) != expect_total:
            return self.reject(job_idx, tbyte, nonce, user, "coinbase-value-mismatch", cb_id)
        cbr = self.coinbasers.get(job["coinbaser_id"])
        if others:
            if cbr is None or others != cbr["outputs"][:len(others)]:
                return self.reject(job_idx, tbyte, nonce, user, "unexpected-payouts", cb_id)

        key = (job_idx, bytes(extranonce), ntime, nonce, version)
        if key in self.seen:
            return self.reject(job_idx, tbyte, nonce, user, "duplicate", cb_id)
        self.seen.add(key)

        self.respond(SHARE_ACCEPTED, 0, nonce, tbyte, job_idx)
        entry = {"verdict": "accepted", "job": job_idx, "coinbase_id": cb_id, "user": user,
                 "diff": share_diff, "block": is_block, "subsidy_only": subsidy_only, "quickdiff": quickdiff,
                 "height": job["height"], "payouts": len(others), "hash": h[::-1].hex(),
                 "prevhash": job["prevhash"][::-1].hex(), "extranonce1": bytes(extranonce[:4]).hex()}
        with self.pool.lock:
            st = self.pool.state
            st["shares_accepted"] += 1
            st["blocks"] += int(is_block)
            st["users"][user] = st["users"].get(user, 0) + 1
            st["coinbase_ids"][str(cb_id)] = st["coinbase_ids"].get(str(cb_id), 0) + 1
            st["shares"].append(entry)
            del st["shares"][:-200]
            self.pool.save()
        self.log("share ACCEPTED from %s: height %d job %d coinbase %d diff %d%s, %d payouts in coinbase, hash %s"
                 % (user, job["height"], job_idx, cb_id, share_diff, " BLOCK" if is_block else "",
                    len(others), h[::-1].hex()[:24]))

    def reject(self, job_idx, tbyte, nonce, user, reason, cb_id):
        self.respond(SHARE_REJECTED, 1, nonce, tbyte, job_idx)
        with self.pool.lock:
            st = self.pool.state
            st["shares_rejected"] += 1
            st["reject_reasons"][reason] = st["reject_reasons"].get(reason, 0) + 1
            st["shares"].append({"verdict": "rejected", "reason": reason, "job": job_idx, "coinbase_id": cb_id, "user": user})
            del st["shares"][:-200]
            self.pool.save()
        self.log("share REJECTED from %s: %s (job %d)" % (user, reason, job_idx))

    def respond(self, status, reason, nonce, tbyte, job_idx):
        msg = bytes([0x8F, status]) + struct.pack("<HI", reason, nonce) + bytes([tbyte, job_idx])
        self.send_channel(5, msg + self.pad())

    def on_mining(self, body):
        if not body:
            return
        cmd = body[0]
        if cmd == 0x10:
            self.on_coinbaser_request(body)
        elif cmd == 0x27:
            self.on_share(body)
        elif cmd == 0x50:
            self.on_validation_reply(body)
        else:
            self.log("ignoring mining command %02x" % cmd)

    # -- main loop --

    def keepalive(self):
        # the gateway drops a pool it has not heard from in
        # datum.protocol_global_timeout seconds
        while self.alive:
            time.sleep(self.pool.args.ping_seconds)
            if not self.alive:
                break
            try:
                self.send_channel(1, os.urandom(8))
            except OSError:
                break

    def run(self):
        self.pool.bump("connections")
        try:
            self.handshake()
            threading.Thread(target=self.keepalive, daemon=True).start()
            while True:
                h, body = self.read_frame(self.recv_key)
                self.recv_key = header_feedback(self.recv_key)
                if not h["enc_channel"]:
                    raise ValueError("unencrypted command %d after the handshake" % h["proto_cmd"])
                body = nb.crypto_box_open_afternm(body, bytes(self.recv_nonce), self.shared)
                nonce_increment(self.recv_nonce)
                if h["proto_cmd"] == 5:
                    self.on_mining(body)
                else:
                    self.log("ignoring protocol command %d" % h["proto_cmd"])
        except (ConnectionError, OSError) as e:
            self.log("connection from %s closed: %s" % (self.peer, e))
        except (ValueError, CryptoError) as e:
            self.log("dropping %s: %s" % (self.peer, e))
        finally:
            self.alive = False
            self.sock.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=28915)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--state", default="")
    ap.add_argument("--min-diff", type=int, default=1, help="pool minimum share difficulty, a power of two")
    ap.add_argument("--prime-id", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--payouts", type=int, default=3, help="payout outputs in each coinbaser")
    ap.add_argument("--payout-sats", type=int, default=100000000)
    ap.add_argument("--tag", default="FAKE-DATUM-POOL")
    ap.add_argument("--motd", default="fake DATUM pool for sv2.cc tests")
    ap.add_argument("--ping-seconds", type=float, default=10.0)
    args = ap.parse_args()
    if args.min_diff < 1 or args.min_diff & (args.min_diff - 1):
        ap.error("--min-diff must be a power of two")
    pool = Pool(args)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(8)
    print("fake_datum_pool: pubkey %s" % pool.pubkey_hex, flush=True)
    print("fake_datum_pool: listening on %s:%d, prime id %08x" % (args.host, args.port, pool.prime_id), flush=True)
    try:
        while True:
            sock, peer = srv.accept()
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=Session(pool, sock, "%s:%d" % peer).run, daemon=True).start()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
