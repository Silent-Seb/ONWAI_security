#!/usr/bin/env python3
"""Independent oracle for the 3GPP KDF (TS 33.220 B.2.0): writes vectors/kdf.json.

Uses only the Python standard library (hmac, hashlib, random); it shares no code with the Rust implementation.
Run:  python3 -I tools/gen_kdf_vectors.py            (rewrites vectors/kdf.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

rng = random.Random(0x33220)  # fixed seed: the output is reproducible


def kdf(key: bytes, fc: bytes, params: list) -> tuple:
    s = bytearray(fc)
    for p in params:
        assert len(p) <= 0xFFFF
        s += p + len(p).to_bytes(2, "big")
    return bytes(s), hmac.new(key, bytes(s), hashlib.sha256).digest()


def case(name, key, fc, params):
    s, out = kdf(key, fc, params)
    return {
        "name": name,
        "key": key.hex(),
        "fc": fc.hex(),
        "params": [p.hex() for p in params],
        "s": s.hex(),
        "out": out.hex(),
    }


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


cases = []
# Representative FC values of the specifications that use the KDF (the parameter shapes are those of the clauses
# named, but these vectors only test the generic construction; the per-clause functions have their own tests).
shapes = [
    ("33.401 A.2 KASME", 0x10, 32, [3, 6]),
    ("33.401 A.3 KeNB", 0x11, 32, [4]),
    ("33.401 A.4 NH", 0x12, 32, [32]),
    ("33.401 A.5 KeNB*", 0x13, 32, [2, 2]),
    ("33.401 A.7 algorithm key", 0x15, 32, [1, 1]),
    ("33.402 A.2 CK'/IK'", 0x20, 32, [11, 6]),
    ("33.402 A.3 WLCP", 0x21, 64, [8]),
    ("33.501 A.2 KAUSF", 0x6A, 32, [32, 6]),
    ("33.501 A.4 RES*", 0x6B, 32, [30, 16, 8]),
    ("33.501 A.6 KSEAF", 0x6C, 32, [32]),
    ("33.501 A.7 KAMF", 0x6D, 32, [15, 2]),
    ("33.501 A.9 KgNB", 0x6E, 32, [4, 1]),
    ("33.501 A.10 NH", 0x6F, 32, [32]),
    ("33.501 A.11 KNG-RAN*", 0x70, 32, [2, 3]),
    ("33.501 A.13 KAMF'", 0x72, 32, [1, 4]),
    ("33.501 A.17 SoR-MAC-IAUSF", 0x77, 32, [3, 2, 40]),
    ("33.501 A.22 KTIPSec", 0x84, 32, [1]),
    ("33.501 A.23 KIAB", 0x83, 32, [4, 4]),
]
for name, fc, keylen, plens in shapes:
    for i in range(2):
        cases.append(case(f"{name} #{i}", rb(keylen), bytes([fc]), [rb(n) for n in plens]))

# Edge shapes of the construction itself.
cases.append(case("no parameters", rb(32), bytes([0x69]), []))
cases.append(case("empty parameter", rb(32), bytes([0x69]), [b"", rb(3), b""]))
cases.append(case("short key (16 octets)", rb(16), bytes([0x6C]), [rb(10)]))
cases.append(case("key longer than the HMAC block (100 octets)", rb(100), bytes([0x6C]), [rb(10)]))
cases.append(case("long parameter (300 octets)", rb(32), bytes([0x15]), [rb(300), rb(1)]))
cases.append(case("many parameters (9)", rb(32), bytes([0x77]), [rb(i) for i in range(9)]))
cases.append(case("two-octet FC 0xFF05", rb(32), bytes([0xFF, 0x05]), [rb(5)]))
# Examples of TS 33.220 B.2.1.3: the integer 259 as a 4-octet NAS COUNT and as a 2-octet value.
cases.append(case("TS 33.220 B.2.1.3 example 1 (NAS COUNT 259)", rb(32), bytes([0x11]), [(259).to_bytes(4, "big")]))
cases.append(case("TS 33.220 B.2.1.3 example 2 (259, width undefined)", rb(32), bytes([0x11]), [(259).to_bytes(2, "big")]))

doc = {
    "description": "Known-answer vectors for the generic 3GPP KDF, HMAC-SHA-256(Key, FC || P0 || L0 || P1 || L1 ...) (TS 33.220 B.2.0)",
    "source": "independent oracle tools/gen_kdf_vectors.py (Python standard library hmac/hashlib); keys and parameters are pseudo-random test data, not real credentials",
    "fields": "key, fc, params: hex; s: the string S; out: HMAC-SHA-256(key, s) (32 octets)",
    "cases": cases,
}
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "kdf.json")
with open(path, "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(f"wrote {len(cases)} cases to {os.path.normpath(path)}")
