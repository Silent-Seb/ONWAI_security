#!/usr/bin/env python3
"""Independent oracle for the 5GS mobility and interworking procedures: writes vectors/mobility.json.

Written from TS 33.501 clauses 6.9.2.3.3, 6.9.2.3.4, 6.9.3, 6.14, 6.15, 8.3, 8.4, 8.6 and Annex A (A.3/A.4 of TS 33.401 for the EPS
side), and TS 24.501 9.11.2.6 / 9.11.2.7 / 9.11.2.9 / 9.11.3.32 / 9.11.3.34 for the container octets. Python standard library for
the KDF; the `cryptography` package only for AES-CMAC (128-NIA2); it shares no code with the Rust implementation.

Each scenario lists its inputs and every value the AMF roles and the UE must end up with:

  n2        N2 handover: source AMF transfer (3 key-handling modes), target AMF container / {NH, NCC} / NSCI, UE state and KNG-RAN*
  register  mobility registration update: horizontal KAMF', NAS keys, new initial KgNB
  to_eps    5GS -> EPS: K'ASME (idle and handover), KeNB, NH x2, N1-to-S1 container
  to_5g     EPS -> 5GS: KAMF' (idle and handover), temporary KgNB, next NH, S1-to-N1 container with its MAC
  sor_upu   AUSF protection MACs for the first two counters, expected acknowledgements

Run:  python3 -I tools/gen_mobility_vectors.py     (rewrites vectors/mobility.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x6932)
U32 = 0xFFFFFFFF


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def kdf(key, fc, params):
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")
    return hmac.new(key, s, hashlib.sha256).digest()


def u32(v):
    return v.to_bytes(4, "big")


def u16(v):
    return v.to_bytes(2, "big")


# --- 5G functions (TS 33.501 Annex A) ------------------------------------------------------------------------
def alg_key(parent, ty, alg):          # A.8
    return kdf(parent, 0x69, [bytes([ty]), bytes([alg])])[16:]


NAS_INT = 0x02


def kgnb(kamf, ul_count):              # A.9, access type 0x01
    return kdf(kamf, 0x6E, [u32(ul_count), b"\x01"])


def nh(kamf, sync):                    # A.10
    return kdf(kamf, 0x6F, [sync])


def kng_ran_star(key, pci, arfcn):     # A.11
    return kdf(key, 0x70, [u16(pci), arfcn.to_bytes(3, "big")])


def kamf_prime(kamf, handover, count):  # A.13
    return kdf(kamf, 0x72, [b"\x01" if handover else b"\x00", u32(count)])


def kasme_prime(kamf, handover, count):  # A.14
    return kdf(kamf, 0x74 if handover else 0x73, [u32(count)])


def kamf_from_kasme_idle(kasme, ul):   # A.15.1
    return kdf(kasme, 0x75, [u32(ul)])


def kamf_from_kasme_ho(kasme, nh_):    # A.15.2
    return kdf(kasme, 0x76, [nh_])


# --- EPS functions (TS 33.401 A.3, A.4) ----------------------------------------------------------------------
def kenb(kasme, ul):
    return kdf(kasme, 0x11, [u32(ul)])


def nh_eps(kasme, sync):
    return kdf(kasme, 0x12, [sync])


# --- containers ----------------------------------------------------------------------------------------------
def nia2(key, count, bearer, direction, msg):
    c = CMAC(algorithms.AES(key))
    c.update(u32(count) + bytes([bearer << 3 | direction << 2, 0, 0, 0]) + msg)
    return c.finalize()[:4]


def container_mac(kamf, enc, integ, signed):
    assert integ == 2, "the oracle computes 128-NIA2 only"
    return nia2(alg_key(kamf, NAS_INT, integ), U32, 1, 1, signed)


def ksi(value, mapped):
    return value | (8 if mapped else 0)


def intra_n1(kamf, enc, integ, kacf, ngksi, dl):
    signed = bytes([enc << 4 | integ, (0x10 if kacf else 0) | ksi(ngksi, False), dl & 0xFF])
    return container_mac(kamf, enc, integ, signed) + signed


def s1_to_n1(kamf, enc, integ, ncc, eksi):
    signed = bytes([enc << 4 | integ, (ncc & 7) << 4 | ksi(eksi, True), 0, 0])
    return container_mac(kamf, enc, integ, signed) + signed


def estimate(stored, lsb):
    c = (stored & ~0xFF) | lsb
    if c <= stored:
        c += 0x100
    assert c < 1 << 24
    return c


H = lambda b: b.hex()
doc = {
    "source": "independent oracle tools/gen_mobility_vectors.py (TS 33.501 6.9, 6.14, 6.15, 8.x, Annex A; TS 33.401 A.3/A.4; TS 24.501 9.11.2.x)",
    "n2": [], "register": [], "to_eps": [], "to_5g": [], "sor_upu": [],
}

# ---------------- N2 handover --------------------------------------------------------------------------------
for mode in ("unchanged", "rekey", "horizontal"):
    for algs_changed in (False, True):
        for i in range(2):
            kamf, ngksi = rb(32), rng.randrange(7)
            chain_ul = rng.randrange(1, 1 << 20)      # UL COUNT of the SMC Complete that set up the AS context
            ul, dl = rng.randrange(1, 1 << 20), rng.randrange(2, 1 << 20)
            smc_ul = rng.randrange(1, 1 << 20)          # for "rekey": the last SMC Complete
            pci, arfcn = rng.randrange(1008), rng.randrange(1 << 24)
            enc_t, int_t = 2, 2                          # selected by the target AMF
            c = {"name": f"{mode}-{'algs' if algs_changed else 'same'}-{i}", "mode": mode, "algs_changed": algs_changed,
                 "kamf": H(kamf), "ngksi": ngksi, "ul": ul, "dl": dl, "chain_ul": chain_ul, "smc_ul": smc_ul,
                 "enc": enc_t, "int": int_t, "pci": pci, "arfcn": arfcn}
            # source AMF chain: KgNB (NCC 0), NH1 (NCC 1); "unchanged" takes NH2 (NCC 2)
            kg0 = kgnb(kamf, chain_ul)
            nh1 = nh(kamf, kg0)
            if mode == "unchanged":
                t_kamf, t_nh, t_ncc, change, hder = kamf, nh(kamf, nh1), 2, False, False
            elif mode == "rekey":
                t_kamf, t_nh, t_ncc, change, hder = kamf, kgnb(kamf, smc_ul), 0, True, False
            else:
                t_kamf = kamf_prime(kamf, True, dl)
                t_nh, t_ncc, change, hder = kgnb(t_kamf, U32), 0, True, True
            c["transfer"] = {"kamf": H(t_kamf), "nh": H(t_nh), "ncc": t_ncc, "change": change, "hder": hder, "dl": dl,
                             "source_dl_after": dl + 1}
            # target AMF
            has_container = hder or algs_changed
            if has_container:
                tc = intra_n1(t_kamf, enc_t, int_t, hder, ngksi, dl)
                c["container"] = H(tc)
                c["target_dl_after"] = (0 if hder else dl) + 1
                c["target_ul_after"] = 0 if hder else ul
            else:
                c["container"] = None
                c["target_dl_after"] = dl
                c["target_ul_after"] = ul
            c["to_ran"] = {"nh": H(t_nh), "ncc": t_ncc, "nsci": change}
            if change:
                stored = nh(t_kamf, t_nh)                   # A.10 with the received KgNB as SYNC input
                c["stored"] = {"nh": H(stored), "ncc": 1}
            else:
                c["stored"] = {"nh": H(t_nh), "ncc": t_ncc}
            # target RAN: KNG-RAN* from {NH, NCC}
            c["ran_kgnb"] = H(kng_ran_star(t_nh, pci, arfcn))
            # UE: stored DL COUNT is below the AMF's (the UE has accepted up to dl-1)
            ue_dl = dl - 1
            c["ue_dl"] = ue_dl
            c["ue_chain_ul"] = chain_ul
            c["key_set_change"] = change
            # UE expectations
            new_kamf = t_kamf if hder else kamf
            c["ue_kamf"] = H(new_kamf)
            c["ue_ul_after"] = 0 if hder else ul
            c["ue_dl_after"] = 0 if hder else (estimate(ue_dl, dl & 0xFF) if has_container else ue_dl)
            c["ue_kgnb"] = c["ran_kgnb"]
            doc["n2"].append(c)

# ---------------- mobility registration update -------------------------------------------------------------
for i in range(4):
    kamf, ngksi = rb(32), rng.randrange(7)
    req_ul, smc_ul = rng.randrange(1, 1 << 20), rng.randrange(1, 1 << 20)
    new = kamf_prime(kamf, False, req_ul)
    doc["register"].append({
        "kamf": H(kamf), "ngksi": ngksi, "request_ul": req_ul, "smc_ul": smc_ul, "enc": 2, "int": 2,
        "new_kamf": H(new), "nas_int": H(alg_key(new, NAS_INT, 2)), "nas_enc": H(alg_key(new, 0x01, 2)),
        "kgnb": H(kgnb(new, smc_ul)), "nh1": H(nh(new, kgnb(new, smc_ul))),
    })

# ---------------- 5GS -> EPS ---------------------------------------------------------------------------------
for i in range(4):
    kamf, ngksi = rb(32), rng.randrange(7)
    ul, dl = rng.randrange(1, 1 << 20), rng.randrange(1, (1 << 24) - 300)
    tau_ul = ul
    k_idle = kasme_prime(kamf, False, tau_ul)
    k_ho = kasme_prime(kamf, True, dl)
    ke = kenb(k_ho, U32)
    n1 = nh_eps(k_ho, ke)
    n2 = nh_eps(k_ho, n1)
    ue_stored = dl - 1 if (dl & 0xFF) else dl - 2          # a stored COUNT below dl whose estimate lands on dl
    assert estimate(ue_stored, dl & 0xFF) == dl
    doc["to_eps"].append({
        "kamf": H(kamf), "ngksi": ngksi, "ul": ul, "dl": dl, "tau_ul": tau_ul,
        "kasme_idle": H(k_idle), "kasme_ho": H(k_ho), "kenb": H(ke), "nh": H(n2), "ncc": 2,
        "container": H(bytes([dl & 0xFF])), "ue_stored_dl": ue_stored, "eksi": ksi(ngksi, True),
    })

# ---------------- EPS -> 5GS ---------------------------------------------------------------------------------
for i in range(4):
    kasme, eksi = rb(32), rng.randrange(7)
    tau_ul = rng.randrange(1, 1 << 20)
    eps_ul = rng.randrange(1, 1 << 20)                       # UL COUNT the MME's KeNB chain started from
    ncc = rng.choice([1, 2, 3])
    chain = nh_eps(kasme, kenb(kasme, eps_ul))                 # NCC 1
    for _ in range(ncc - 1):
        chain = nh_eps(kasme, chain)
    k_ho = kamf_from_kasme_ho(kasme, chain)
    kg = kgnb(k_ho, U32)
    enc, integ = 2, 2
    doc["to_5g"].append({
        "kasme": H(kasme), "eksi": eksi, "tau_ul": tau_ul, "eps_chain_ul": eps_ul, "ncc": ncc, "nh": H(chain),
        "kamf_idle": H(kamf_from_kasme_idle(kasme, tau_ul)), "kamf_ho": H(k_ho),
        "temp_kgnb": H(kg), "next_nh": H(nh(k_ho, kg)), "enc": enc, "int": integ,
        "container": H(s1_to_n1(k_ho, enc, integ, ncc, eksi)),
    })

# ---------------- SoR / UPU ----------------------------------------------------------------------------------
for i in range(3):
    kausf = rb(32)
    header = rb(1)
    data = rb(rng.choice([0, 7, 30])) or None
    udata = rb(rng.choice([4, 25]))
    sor = []
    upu = []
    for counter in (1, 2):
        p = [header, u16(counter)] + ([data] if data else [])
        sor.append({"counter": counter, "mac": H(kdf(kausf, 0x77, p)[16:]), "ack": H(kdf(kausf, 0x78, [b"\x01", u16(counter)])[16:])})
        upu.append({"counter": counter, "mac": H(kdf(kausf, 0x7B, [udata, u16(counter)])[16:]), "ack": H(kdf(kausf, 0x7C, [b"\x01", u16(counter)])[16:])})
    doc["sor_upu"].append({"kausf": H(kausf), "header": H(header), "data": H(data) if data else None, "update_data": H(udata),
                           "sor": sor, "upu": upu})

with open(os.path.join(HERE, "..", "vectors", "mobility.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print({k: len(v) for k, v in doc.items() if isinstance(v, list)})
