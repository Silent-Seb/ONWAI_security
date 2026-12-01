#!/usr/bin/env python3
"""Independent oracle for the key derivations of TS 33.401 Annex A: writes vectors/eps.json.

Written from the text of Annex A only (Python standard library: hmac, hashlib, random); it shares no code with the Rust
implementation. Inputs are drawn from a fixed-seed generator, plus chains whose CK, IK, AK and SQN come from the TS 35.208
Milenage test sets (so KASME is derived from the specification's own authentication data).

Each case: {"fn", "in": {...hex...}, "s": hex string S, "out": hex of the clause's output}.
Run:  python3 -I tools/gen_eps_vectors.py     (rewrites vectors/eps.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x33401)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def s_string(fc, params):
    """TS 33.220 B.2.0: S = FC || P0 || L0 || P1 || L1 ..., Li = 2 octets."""
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")
    return s


def kdf(key, fc, params):
    s = s_string(fc, params)
    return s, hmac.new(key, s, hashlib.sha256).digest()


def sn_id(mcc, mnc):
    """Figure A.2-1: [MCC2|MCC1] [MNC3|MCC3] [MNC2|MNC1], MNC3 = 0xF for a two-digit MNC."""
    m = [int(c) for c in mcc]
    n = [int(c) for c in mnc]
    n3 = n[2] if len(n) == 3 else 0xF
    return bytes([m[1] << 4 | m[0], n3 << 4 | m[2], n[1] << 4 | n[0]])


def u32(v):
    return v.to_bytes(4, "big")


def u16(v):
    return v.to_bytes(2, "big")


cases = []


def add(name, fn, inputs, fc, key, params, trunc=None):
    s, out = kdf(key, fc, params)
    if trunc == "ls128":
        out = out[16:]  # the 128 least significant bits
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


PLMNS = [("001", "01"), ("310", "260"), ("262", "02"), ("234", "150"), ("505", "01")]

# ---- A.2 from the Milenage test sets, then the chain below it ---------------------------------------------------------
ms = json.load(open(os.path.join(HERE, "..", "vectors", "milenage.json")))["cases"]
for i, c in enumerate(ms):
    ck, ik = bytes.fromhex(c["f3"]), bytes.fromhex(c["f4"])
    sqn, ak = bytes.fromhex(c["sqn"]), bytes.fromhex(c["f5"])
    sx = bytes(a ^ b for a, b in zip(sqn, ak))
    mcc, mnc = PLMNS[i % len(PLMNS)]
    kasme = add(
        f"A.2 KASME from {c['name']}, PLMN {mcc}{mnc}",
        "kasme",
        {"ck": ck, "ik": ik, "plmn": mcc + mnc, "sqn_xor_ak": sx},
        0x10, ck + ik, [sn_id(mcc, mnc), sx],
    )
    if i < 8:
        count = rng.randrange(0, 1 << 24)
        kenb = add(f"A.3 KeNB from that KASME, UL COUNT {count}", "kenb",
                   {"kasme": kasme, "count": count}, 0x11, kasme, [u32(count)])
        add("A.4 NH (first, SYNC-input = KeNB)", "nh", {"kasme": kasme, "sync": kenb}, 0x12, kasme, [kenb])

# ---- A.2 shape: serving network binding ---------------------------------------------------------------------------------
for mcc, mnc in PLMNS:
    ck, ik, sx = rb(16), rb(16), rb(6)
    add(f"A.2 KASME PLMN {mcc}{mnc}", "kasme", {"ck": ck, "ik": ik, "plmn": mcc + mnc, "sqn_xor_ak": sx},
        0x10, ck + ik, [sn_id(mcc, mnc), sx])

# ---- A.3, A.4 -------------------------------------------------------------------------------------------------------------
for count in (0, 1, 0xFF, 0x100, 0xFFFFFF, 0xFFFFFFFF):  # 0xFFFFFFFF: mapped context (9.2.2.2)
    kasme = rb(32)
    add(f"A.3 KeNB COUNT {count:#x}", "kenb", {"kasme": kasme, "count": count}, 0x11, kasme, [u32(count)])
for _ in range(3):
    kasme, sync = rb(32), rb(32)
    add("A.4 NH", "nh", {"kasme": kasme, "sync": sync}, 0x12, kasme, [sync])

# ---- A.5: both EARFCN lengths ---------------------------------------------------------------------------------------------
for pci, earfcn in [(0, 0), (503, 1300), (17, 65535), (17, 65536), (400, 262143), (1, 100000)]:
    base = rb(32)
    e = u16(earfcn) if earfcn <= 0xFFFF else earfcn.to_bytes(3, "big")  # L1 = 2 or 3
    add(f"A.5 KeNB* PCI {pci} EARFCN-DL {earfcn}", "kenb_star", {"base": base, "pci": pci, "earfcn": earfcn},
        0x13, base, [u16(pci), e])

# ---- A.7: every type, every algorithm 0..3 (and the 4-bit edge) -----------------------------------------------------------
parent = rb(32)
for ty in range(1, 7):
    for alg in (0, 1, 2, 3, 15):
        add(f"A.7 algorithm key type {ty} alg {alg}", "alg_key", {"parent": parent, "type": ty, "alg": alg},
            0x15, parent, [bytes([ty]), bytes([alg])], trunc="ls128")

# ---- A.8 - A.13 -----------------------------------------------------------------------------------------------------------
for count in (0, 7, 0x123456, 0xFFFFFFFF):
    kasme = rb(32)
    add(f"A.8 CK',IK' COUNT {count:#x}", "ck_ik_handover", {"kasme": kasme, "count": count}, 0x16, kasme, [u32(count)])
    add(f"A.9 NAS-token COUNT {count:#x}", "nas_token", {"kasme": kasme, "count": count}, 0x17, kasme, [u32(count)])
    add(f"A.12 CKSRVCC,IKSRVCC COUNT {count:#x}", "ck_ik_srvcc", {"kasme": kasme, "count": count}, 0x1A, kasme, [u32(count)])
    add(f"A.13 CK',IK' idle COUNT {count:#x}", "ck_ik_idle", {"kasme": kasme, "count": count}, 0x1B, kasme, [u32(count)])
for _ in range(3):
    ck, ik = rb(16), rb(16)
    nm, nu = rng.randrange(1 << 32), rng.randrange(1 << 32)
    add("A.10 K'ASME at handover", "kasme_mapped_handover", {"ck": ck, "ik": ik, "nonce_mme": nm}, 0x18, ck + ik, [u32(nm)])
    add("A.11 K'ASME idle", "kasme_mapped_idle", {"ck": ck, "ik": ik, "nonce_ue": nu, "nonce_mme": nm},
        0x19, ck + ik, [u32(nu), u32(nm)])

# ---- A.15 - A.18 ----------------------------------------------------------------------------------------------------------
for counter in (0, 1, 255, 65535):
    kenb = rb(32)
    add(f"A.15 S-KeNB SCG counter {counter}", "s_kenb", {"kenb": kenb, "counter": counter}, 0x1C, kenb, [u16(counter)])
    add(f"A.16 LWIP-PSK counter {counter}", "lwip_psk", {"kenb": kenb, "counter": counter}, 0x1E, kenb, [u16(counter)])
    add(f"A.18 S-KWT counter {counter}", "s_kwt", {"kenb": kenb, "counter": counter}, 0x1F, kenb, [u16(counter)])
for n in (1, 2, 200):
    mk, imsi = rb(32), b"001010000000001"
    fn_ = bytes([0, n, 0])  # an example f(n) = n || m of Annex F
    add(f"A.17 K_n for n={n}", "iops_kn", {"mk": mk, "f_n": fn_, "imsi": imsi}, 0x1D, mk, [fn_, imsi])

doc = {
    "description": "TS 33.401 Annex A key derivations, computed by tools/gen_eps_vectors.py (independent Python oracle)",
    "source": "TS 33.401 Annex A, TS 33.220 B.2.0; CK/IK/AK/SQN of the KASME chains from TS 35.208 test sets",
    "cases": cases,
}
with open(os.path.join(HERE, "..", "vectors", "eps.json"), "w") as fh:
    json.dump(doc, fh, indent=1)
    fh.write("\n")
print(f"wrote vectors/eps.json: {len(cases)} cases")
