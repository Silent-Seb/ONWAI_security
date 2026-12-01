#!/usr/bin/env python3
"""Independent oracle for the key derivations of TS 33.501 Annex A: writes vectors/5gs.json.

Written from the text of Annex A only (Python standard library: hmac, hashlib, random); it shares no code with the Rust
implementation. Inputs come from a fixed-seed generator, plus chains whose CK, IK, AK, SQN and RES come from the TS 35.208
Milenage test sets (so KAUSF, RES*, KSEAF, KAMF, KgNB, NH and the algorithm keys are derived from the specification's own
authentication data).

Each case: {"fn", "in": {...}, "s": hex of S (absent for the plain SHA-256 of A.5), "out": hex}.
Run:  python3 -I tools/gen_5gs_vectors.py     (rewrites vectors/5gs.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x33501)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def kdf(key, fc, params):
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")  # TS 33.220 B.2.0: Li is 2 octets
    return s, hmac.new(key, s, hashlib.sha256).digest()


def u32(v):
    return v.to_bytes(4, "big")


def u16(v):
    return v.to_bytes(2, "big")


def snn(mcc, mnc):
    # TS 24.501 9.12.1: the MNC gets a leading zero if it has two digits
    return f"5G:mnc{mnc.zfill(3)}.mcc{mcc}.3gppnetwork.org"


cases = []


def add(name, fn, inputs, fc, key, params, trunc=None):
    s, out = kdf(key, fc, params)
    if trunc == "ls128":
        out = out[16:]
    cases.append(
        {
            "name": name,
            "fn": fn,
            "in": {k: v.hex() if isinstance(v, bytes) else v for k, v in inputs.items()},
            "s": s.hex(),
            "out": out.hex(),
        }
    )
    return out


PLMNS = [("001", "01"), ("310", "260"), ("262", "02"), ("234", "15"), ("505", "01")]
SUPIS = ["001010000000001", "310260123456789", "262021234567", "234150000000099", "505010000000123"]

# ---- chains from the Milenage test sets ----------------------------------------------------------------------------------
ms = json.load(open(os.path.join(HERE, "..", "vectors", "milenage.json")))["cases"]
for i, c in enumerate(ms[:10]):
    ck, ik = bytes.fromhex(c["f3"]), bytes.fromhex(c["f4"])
    sqn, ak = bytes.fromhex(c["sqn"]), bytes.fromhex(c["f5"])
    res, rand = bytes.fromhex(c["f2"]), bytes.fromhex(c["rand"])
    sx = bytes(a ^ b for a, b in zip(sqn, ak))
    mcc, mnc = PLMNS[i % len(PLMNS)]
    supi = SUPIS[i % len(SUPIS)]
    n = snn(mcc, mnc)
    tag = f"{c['name']}, {mcc}{mnc}"
    kausf = add(f"A.2 KAUSF from {tag}", "kausf", {"ck": ck, "ik": ik, "snn": n, "sqn_xor_ak": sx},
                0x6A, ck + ik, [n.encode(), sx])
    add(f"A.3 CK',IK' from {tag}", "ck_ik_prime", {"ck": ck, "ik": ik, "snn": n, "sqn_xor_ak": sx},
        0x20, ck + ik, [n.encode(), sx])
    rs = add(f"A.4 RES* from {tag}", "res_star", {"ck": ck, "ik": ik, "snn": n, "rand": rand, "res": res},
             0x6B, ck + ik, [n.encode(), rand, res], trunc="ls128")
    cases.append({
        "name": f"A.5 HRES* from {tag}", "fn": "hres_star",
        "in": {"rand": rand.hex(), "res_star": rs.hex()},
        "s": (rand + rs).hex(),
        "out": hashlib.sha256(rand + rs).digest()[16:].hex(),
    })
    kseaf = add(f"A.6 KSEAF from {tag}", "kseaf", {"kausf": kausf, "snn": n}, 0x6C, kausf, [n.encode()])
    abba = b"\x00\x00"
    kamf = add(f"A.7 KAMF from {tag}", "kamf", {"kseaf": kseaf, "supi": supi, "abba": abba},
               0x6D, kseaf, [supi.encode(), abba])
    count = rng.randrange(0, 1 << 24)
    kgnb = add(f"A.9 KgNB from {tag}, UL COUNT {count}", "access_key",
               {"kamf": kamf, "count": count, "access": 1}, 0x6E, kamf, [u32(count), b"\x01"])
    add("A.10 NH (first)", "nh", {"kamf": kamf, "sync": kgnb}, 0x6F, kamf, [kgnb])
    for ty in range(1, 7):
        parent = kamf if ty <= 2 else kgnb
        add(f"A.8 algorithm key type {ty} alg 2 from that chain", "alg_key",
            {"parent": parent, "type": ty, "alg": 2}, 0x69, parent, [bytes([ty]), b"\x02"], trunc="ls128")

# ---- A.2 – A.7 shapes ---------------------------------------------------------------------------------------------------
for mcc, mnc in PLMNS:
    n = snn(mcc, mnc)
    ck, ik, sx = rb(16), rb(16), rb(6)
    add(f"A.2 KAUSF {n}", "kausf", {"ck": ck, "ik": ik, "snn": n, "sqn_xor_ak": sx}, 0x6A, ck + ik, [n.encode(), sx])
    kausf = rb(32)
    add(f"A.6 KSEAF {n}", "kseaf", {"kausf": kausf, "snn": n}, 0x6C, kausf, [n.encode()])
# the NID form of the SNN (SNPN) is just another string for the KDF
n = snn("234", "15") + ":123456ABCDE"
ck, ik, sx = rb(16), rb(16), rb(6)
add("A.2 KAUSF with an SNPN serving network name", "kausf", {"ck": ck, "ik": ik, "snn": n, "sqn_xor_ak": sx},
    0x6A, ck + ik, [n.encode(), sx])
for rl in (4, 5, 8, 16):  # RES length is the variable L2
    ck, ik, rand, res = rb(16), rb(16), rb(16), rb(rl)
    n = snn("001", "01")
    add(f"A.4 RES* with a {rl}-octet RES", "res_star", {"ck": ck, "ik": ik, "snn": n, "rand": rand, "res": res},
        0x6B, ck + ik, [n.encode(), rand, res], trunc="ls128")
for _ in range(3):
    rand, rs = rb(16), rb(16)
    cases.append({"name": "A.5 HRES*", "fn": "hres_star", "in": {"rand": rand.hex(), "res_star": rs.hex()},
                  "s": (rand + rs).hex(), "out": hashlib.sha256(rand + rs).digest()[16:].hex()})
for supi, abba in [("001010000000001", b"\x00\x00"), ("208930000000003", b"\x00\x01"), ("262021234567", b"\x00\x00\x01"),
                   ("user1@example.com", b"\x00\x00")]:
    kseaf = rb(32)
    add(f"A.7 KAMF for {supi}, ABBA {abba.hex()}", "kamf", {"kseaf": kseaf, "supi": supi, "abba": abba},
        0x6D, kseaf, [supi.encode(), abba])

# ---- A.8: every type, algorithms 0..3 and the 4-bit edge ---------------------------------------------------------------
parent = rb(32)
for ty in range(1, 7):
    for alg in (0, 1, 2, 3, 15):
        add(f"A.8 algorithm key type {ty} alg {alg}", "alg_key", {"parent": parent, "type": ty, "alg": alg},
            0x69, parent, [bytes([ty]), bytes([alg])], trunc="ls128")

# ---- A.9: all access keys and the special counts -----------------------------------------------------------------------
for count in (0, 1, 0x100, 0xFFFFFF, 0xFFFFFFFF):
    kamf = rb(32)
    for access in (1, 2):
        add(f"A.9 access key, access type {access}, COUNT {count:#x}", "access_key",
            {"kamf": kamf, "count": count, "access": access}, 0x6E, kamf, [u32(count), bytes([access])])

# ---- A.10 – A.12 -----------------------------------------------------------------------------------------------------------
for _ in range(3):
    kamf, sync = rb(32), rb(32)
    add("A.10 NH", "nh", {"kamf": kamf, "sync": sync}, 0x6F, kamf, [sync])
for target, fc in (("gnb", 0x70), ("ng_enb", 0x71)):
    for pci, f in [(0, 0), (1007, 632628), (503, 3279165), (17, 65536), (400, 262143), (5, 0xFFFFFF)]:
        base = rb(32)
        add(f"A.11/12 KNG-RAN* {target} PCI {pci} freq {f}", "kng_ran_star",
            {"base": base, "target": target, "pci": pci, "freq": f}, fc, base, [u16(pci), f.to_bytes(3, "big")])

# ---- A.13 – A.16, A.21 ------------------------------------------------------------------------------------------------------
for count in (0, 9, 0x123456, 0xFFFFFFFF):
    kamf = rb(32)
    add(f"A.13 KAMF' handover COUNT {count:#x}", "kamf_prime", {"kamf": kamf, "kind": "handover", "count": count},
        0x72, kamf, [b"\x01", u32(count)])
    add(f"A.13 KAMF' idle COUNT {count:#x}", "kamf_prime", {"kamf": kamf, "kind": "idle", "count": count},
        0x72, kamf, [b"\x00", u32(count)])
    add(f"A.14.1 K'ASME idle COUNT {count:#x}", "kasme_prime", {"kamf": kamf, "kind": "idle", "count": count},
        0x73, kamf, [u32(count)])
    add(f"A.14.2 K'ASME handover COUNT {count:#x}", "kasme_prime", {"kamf": kamf, "kind": "handover", "count": count},
        0x74, kamf, [u32(count)])
    add(f"A.15.1 KAMF' from KASME idle COUNT {count:#x}", "kamf_from_kasme_idle", {"kasme": kamf, "count": count},
        0x75, kamf, [u32(count)])
    add(f"A.21 KASME_SRVCC COUNT {count:#x}", "kasme_srvcc", {"kamf": kamf, "count": count}, 0x7D, kamf, [u32(count)])
for _ in range(3):
    kasme, nh = rb(32), rb(32)
    add("A.15.2 KAMF' from KASME at handover", "kamf_from_kasme_handover", {"kasme": kasme, "nh": nh},
        0x76, kasme, [nh])
for counter in (0, 1, 65535):
    key = rb(32)
    add(f"A.16 KSN counter {counter}", "ksn", {"key": key, "counter": counter}, 0x79, key, [u16(counter)])

# ---- A.17 – A.20 -------------------------------------------------------------------------------------------------------------
for counter in (1, 2, 0xFFFF):
    kausf = rb(32)
    hdr = bytes([rng.randrange(256)])
    data = rb(rng.randrange(1, 40))
    add(f"A.17 SoR-MAC-IAUSF with data, counter {counter}", "sor_mac_iausf",
        {"kausf": kausf, "header": hdr, "counter": counter, "data": data}, 0x77, kausf, [hdr, u16(counter), data],
        trunc="ls128")
    add(f"A.17 SoR-MAC-IAUSF without data, counter {counter}", "sor_mac_iausf",
        {"kausf": kausf, "header": hdr, "counter": counter, "data": None}, 0x77, kausf, [hdr, u16(counter)],
        trunc="ls128")
    add(f"A.18 SoR-MAC-IUE counter {counter}", "sor_mac_iue", {"kausf": kausf, "counter": counter},
        0x78, kausf, [b"\x01", u16(counter)], trunc="ls128")
    upd = rb(rng.randrange(1, 60))
    add(f"A.19 UPU-MAC-IAUSF counter {counter}", "upu_mac_iausf", {"kausf": kausf, "data": upd, "counter": counter},
        0x7B, kausf, [upd, u16(counter)], trunc="ls128")
    add(f"A.20 UPU-MAC-IUE counter {counter}", "upu_mac_iue", {"kausf": kausf, "counter": counter},
        0x7C, kausf, [b"\x01", u16(counter)], trunc="ls128")

# ---- A.22, A.23 ----------------------------------------------------------------------------------------------------------------
for _ in range(2):
    parent = rb(32)
    for usage in (1, 2, 3):
        add(f"A.22 usage {usage}", "tnap_key", {"parent": parent, "usage": usage}, 0x84, parent, [bytes([usage])])
for cu, du in [(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])), (rb(16), rb(16)), (bytes([192, 168, 1, 1]), rb(16))]:
    key = rb(32)
    add(f"A.23 KIAB for {len(cu)}/{len(du)}-octet addresses", "kiab", {"key": key, "cu_ip": cu, "du_ip": du},
        0x83, key, [cu, du])

doc = {
    "description": "TS 33.501 Annex A key derivations, computed by tools/gen_5gs_vectors.py (independent Python oracle)",
    "source": "TS 33.501 Annex A, TS 33.220 B.2.0, TS 24.501 9.12.1 (SNN); chains from the TS 35.208 test sets",
    "cases": cases,
}
with open(os.path.join(HERE, "..", "vectors", "5gs.json"), "w") as fh:
    json.dump(doc, fh, indent=1)
    fh.write("\n")
print(f"wrote vectors/5gs.json: {len(cases)} cases")
