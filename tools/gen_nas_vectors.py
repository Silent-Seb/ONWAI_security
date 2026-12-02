#!/usr/bin/env python3
"""Independent oracle for NAS security protection (EPS and 5GS): writes vectors/nas.json.

Written from TS 33.501 6.4.3 / 6.4.4 / D.2 / D.3, TS 33.401 8.1 / B.1.3 / B.2.3 and TS 24.501 9.1.1 / 9.3 / 4.4.3 (the EPS layout
and the EPS SERVICE REQUEST short form are from TS 24.301, which is not local: marked verify in the Rust docs). The AES blocks and
CMAC come from the `cryptography` package; the counter block of 128-EEA2, the CMAC input of 128-EIA2, the header layouts, the
MAC-over-ciphertext order and the COUNT / BEARER / DIRECTION inputs are written here; it shares no code with the Rust implementation.

Each case: generation, connection (5G), direction, header type, algorithm numbers (0, 1, 2 or 3), keys, NAS COUNT, plain message and
the protected message. `service_request` cases are the EPS short form. Algorithms 1 (SNOW 3G) and 3 (ZUC) come from the independent
oracle tools/gen_snow_zuc_vectors.py, which needs the text of the SNOW 3G and ZUC specifications for its S-box tables.

Run:  python3 -I tools/gen_nas_vectors.py SNOW3G-Doc2.txt ZUC-Doc2.txt     (rewrites vectors/nas.json; the file is committed)
"""
import importlib.util
import json
import os
import random
import sys

from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x24501)

if len(sys.argv) != 3:
    sys.exit("usage: python3 -I tools/gen_nas_vectors.py SNOW3G-Doc2.txt ZUC-Doc2.txt")
_spec = importlib.util.spec_from_file_location("gen_snow_zuc_vectors", os.path.join(HERE, "gen_snow_zuc_vectors.py"))
_sz = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_sz)
SZ = _sz.Algorithms(sys.argv[1], sys.argv[2])


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def t1(count, bearer, direction):
    # COUNT[0..31] | BEARER[0..4] | DIRECTION | 0^26 : the 64 leading bits of the counter block / CMAC input
    return count.to_bytes(4, "big") + bytes([bearer << 3 | direction << 2, 0, 0, 0])


def nea2(key, count, bearer, direction, data):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    block = int.from_bytes(t1(count, bearer, direction) + bytes(8), "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = enc.update(block.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        block = (block + 1) % (1 << 128)
    return bytes(out)


def nia2(key, count, bearer, direction, msg):
    c = CMAC(algorithms.AES(key))
    c.update(t1(count, bearer, direction) + msg)
    return c.finalize()[:4]


def cipher(alg, key, count, bearer, direction, data):
    if alg == 0:
        return data
    return nea2(key, count, bearer, direction, data) if alg == 2 else SZ.eea(alg, key, count, bearer, direction, data)


def mac(alg, key, count, bearer, direction, msg):
    if alg == 0:
        return bytes(4)
    return nia2(key, count, bearer, direction, msg) if alg == 2 else SZ.eia(alg, key, count, bearer, direction, msg)


def protect(gen, conn, direction, htype, ealg, ialg, kenc, kint, count, plain):
    bearer = conn if gen == "5g" else 0
    body = cipher(ealg, kenc, count, bearer, direction, plain) if htype in (2, 4) else plain
    sn = count & 0xFF
    m = mac(ialg, kint, count, bearer, direction, bytes([sn]) + body)
    if gen == "5g":
        return bytes([0x7E, htype]) + m + bytes([sn]) + body
    return bytes([htype << 4 | 0x07]) + m + bytes([sn]) + body


doc = {
    "source": "independent oracle tools/gen_nas_vectors.py (TS 33.501 6.4.3/6.4.4, TS 33.401 8.1, TS 24.501 9.1.1/9.3; EPS layout verify)",
    "cases": [], "service_request": [],
}
COUNTS = [0, 1, 255, 256, 257, 70000, 0x123456, 0xFFFFFF]
for gen in ("5g", "eps"):
    for conn in ((1, 2) if gen == "5g" else (1,)):
        for direction in (0, 1):
            for htype in (1, 2, 3, 4):
                for ealg, ialg in ((2, 2), (0, 0), (0, 2), (2, 0)):
                    count = rng.choice(COUNTS)
                    kenc, kint = rb(16), rb(16)
                    plain = (b"\x7e\x00\x5e" if gen == "5g" else b"\x07\x5e") + rb(rng.choice([0, 1, 14, 15, 16, 17, 40, 100]))
                    doc["cases"].append({
                        "gen": gen, "conn": conn, "dir": direction, "htype": htype, "enc_alg": ealg, "int_alg": ialg,
                        "kenc": kenc.hex(), "kint": kint.hex(), "count": count, "plain": plain.hex(),
                        "protected": protect(gen, conn, direction, htype, ealg, ialg, kenc, kint, count, plain).hex(),
                    })

for i in range(8):
    kint = rb(16)
    count = rng.choice([0, 3, 31, 32, 33, 1000, 0xABCDE])
    ksi = rng.randrange(8)
    first = bytes([0xC7, ksi << 5 | (count & 0x1F)])
    m = nia2(kint, count, 0, 0, first)
    doc["service_request"].append({"kint": kint.hex(), "count": count, "ksi": ksi, "message": (first + m[2:]).hex()})

# SNOW 3G and ZUC (algorithms 1 and 3), appended with their own generator so the cases above do not change
rng2 = random.Random(0x24501 + 13)
for gen in ("5g", "eps"):
    for conn in ((1, 2) if gen == "5g" else (1,)):
        for direction in (0, 1):
            for htype in (1, 2, 3, 4):
                for ealg, ialg in ((1, 1), (3, 3), (1, 3), (3, 1)):
                    count = rng2.choice(COUNTS)
                    kenc, kint = bytes(rng2.randrange(256) for _ in range(16)), bytes(rng2.randrange(256) for _ in range(16))
                    plain = (b"\x7e\x00\x5e" if gen == "5g" else b"\x07\x5e") + bytes(
                        rng2.randrange(256) for _ in range(rng2.choice([0, 1, 14, 15, 16, 17, 40, 100])))
                    doc["cases"].append({
                        "gen": gen, "conn": conn, "dir": direction, "htype": htype, "enc_alg": ealg, "int_alg": ialg,
                        "kenc": kenc.hex(), "kint": kint.hex(), "count": count, "plain": plain.hex(),
                        "protected": protect(gen, conn, direction, htype, ealg, ialg, kenc, kint, count, plain).hex(),
                    })

with open(os.path.join(HERE, "..", "vectors", "nas.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(len(doc["cases"]), "cases,", len(doc["service_request"]), "service requests")
