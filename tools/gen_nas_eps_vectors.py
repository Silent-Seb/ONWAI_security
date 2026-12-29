#!/usr/bin/env python3
"""Independent oracle for the two EPS-only security header types: writes vectors/nas_eps.json.

Written from TS 24.301 4.4.3.3, 4.4.3.4, 4.4.5, 8.2.33, 8.2.35 and 9.3.1 and TS 33.401 8.1; shares no code with the Rust
implementation. AES and CMAC come from the `cryptography` package.

  5   partially ciphered: only the value of the ESM message container (IEI 0x78, two-octet length) or NAS message container
      (IEI 0x67) of a CONTROL PLANE SERVICE REQUEST is ciphered, with a key stream of that length
  11  EMM TRANSPORT: the data container after the sequence number is ciphered

Run:  python3 -I tools/gen_nas_eps_vectors.py     (rewrites vectors/nas_eps.json; the file is committed)
"""
import json
import os
import random

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x24301)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def t1(count, direction):
    # COUNT | BEARER (0 for EPS NAS) | DIRECTION | 0^26
    return count.to_bytes(4, "big") + bytes([direction << 2, 0, 0, 0])


def cipher(alg, key, count, direction, data):
    if alg == 0:
        return data
    enc = Cipher(algorithms.AES(key), modes.CTR(t1(count, direction) + bytes(8))).encryptor()
    return enc.update(data)


def mac(alg, key, count, direction, msg):
    if alg == 0:
        return bytes(4)
    c = CMAC(algorithms.AES(key))
    c.update(t1(count, direction) + msg)
    return c.finalize()[:4]


def cpsr(container):
    """(plain message, offset and length of the ciphered part)"""
    head = bytes([0x07, 0x4D, rng.randrange(8) << 4 | rng.randrange(2)])
    value = rb(rng.choice([2, 15, 16, 17, 60]))
    after = bytes([0x57, 0x02]) + rb(2) + bytes([0xD1])  # EPS bearer context status, device properties
    if container is None:
        return head + after, 0, 0
    if container == "esm":
        ie = bytes([0x78]) + len(value).to_bytes(2, "big")
    else:
        ie = bytes([0x67, len(value)])
    return head + ie + value + after, len(head) + len(ie), len(value)


cases = []
for htype in (5, 11):
    for direction in ((0,) if htype == 5 else (0, 1)):
        for container in (("esm", "nas", None) if htype == 5 else ("data", None)):
            for ealg, ialg in ((2, 2), (0, 2), (2, 0)):
                count = rng.choice([0, 255, 256, 70000, 0xFFFFFF])
                kenc, kint = rb(16), rb(16)
                if htype == 5:
                    plain, at, n = cpsr(container)
                else:
                    plain = rb(rng.choice([2, 16, 33])) if container else b""
                    at, n = 0, len(plain)
                body = plain[:at] + cipher(ealg, kenc, count, direction, plain[at:at + n]) + plain[at + n:]
                signed = bytes([count & 0xFF]) + body
                out = bytes([htype << 4 | 0x07]) + mac(ialg, kint, count, direction, signed) + signed
                cases.append({
                    "gen": "eps", "conn": 1, "dir": direction, "htype": htype, "enc_alg": ealg, "int_alg": ialg,
                    "kenc": kenc.hex(), "kint": kint.hex(), "count": count, "plain": plain.hex(), "protected": out.hex(),
                })

with open(os.path.join(HERE, "..", "vectors", "nas_eps.json"), "w") as f:
    json.dump({"source": "independent oracle tools/gen_nas_eps_vectors.py (TS 24.301 4.4.5, 9.3.1; TS 33.401 8.1)",
               "cases": cases}, f, indent=1)
    f.write("\n")
print(len(cases), "cases")
