#!/usr/bin/env python3
"""Create a Stratum V2 authority key file and print its public key.

    authority_key.py <key_file>

Writes a fresh secret key to <key_file> (64 hex characters and a newline,
the format of the gateway's stratum_v2.authority_key_file) unless the file
exists, and prints the x-only public key in the base58check form miners and
SRI's roles take: a 2-byte little-endian version (1), the key, and the
first 4 bytes of its double SHA-256.

The SRI suite makes the key itself rather than reading it from the
gateway's log, so it works with any gateway that reads this key file.
Plain Python, no secp256k1 library: this is a test fixture, and timing
side channels do not matter here.
"""
import hashlib
import os
import sys

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P)
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (m * m - a[0] - b[0]) % P
    return (x, (m * (a[0] - x) - a[1]) % P)


def mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = add(out, pt)
        pt = add(pt, pt)
        k >>= 1
    return out


def base58check(payload):
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def main():
    path = sys.argv[1]
    if not os.path.exists(path):
        while True:
            k = int.from_bytes(os.urandom(32), "big")
            if 0 < k < N:
                break
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("%064x\n" % k)
    with open(path) as f:
        k = int(f.read().strip()[:64], 16)
    x = mul(k, G)[0]
    print(base58check((1).to_bytes(2, "little") + x.to_bytes(32, "big")))


if __name__ == "__main__":
    main()
