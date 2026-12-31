#!/usr/bin/env python3
"""Independent oracle for the SUCI (TS 33.501 clause 6.12 and Annex C): writes vectors/suci.json.

Written from TS 33.501 C.3 (parameters of profiles A and B), SEC 1 v2 §3.6.1 (X9.63 KDF), NIST SP 800-38A (CTR) and TS 24.501
§9.11.3.4 (binary SUCI); it shares no code with the Rust implementation. Elliptic-curve arithmetic and AES come from the
`cryptography` package, the X9.63 KDF, CTR mode with a 32-bit counter, the MAC and all framing are written here. The ECIES
part is first checked against the six sets of TS 33.501 C.4 (vectors/suci_spec.json), then used to produce further cases:
many MSIN and username lengths, 2- and 3-digit MNCs, routing indicators and key identifiers.

Run:  python3 -I tools/gen_suci_vectors.py     (rewrites vectors/suci.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x33501)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def x963(z, info, n):
    out, c = b"", 1
    while len(out) < n:
        out += hashlib.sha256(z + c.to_bytes(4, "big") + info).digest()
        c += 1
    return out[:n]


def aes_ctr32(key, icb, data):
    """AES-128 CTR where only the low 32 bits of the counter block increment (NIST SP 800-38A B.1, m = 32)."""
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = bytearray()
    block = bytearray(icb)
    for i in range(0, len(data), 16):
        ks = enc.update(bytes(block))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        ctr = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
        block[12:] = ctr.to_bytes(4, "big")
    return bytes(out)


def b_scalar(r):
    # a valid secp256r1 scalar from random octets
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    while True:
        s = r(32)
        if 0 < int.from_bytes(s, "big") < n:
            return s


def ecies(profile, hn_priv, eph_priv, plain):
    if profile == "A":
        hp = x25519.X25519PrivateKey.from_private_bytes(hn_priv)
        ep = x25519.X25519PrivateKey.from_private_bytes(eph_priv)
        raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
        hn_pub = hp.public_key().public_bytes(*raw)
        eph_pub = ep.public_key().public_bytes(*raw)
        z = ep.exchange(hp.public_key())
    else:
        hp = ec.derive_private_key(int.from_bytes(hn_priv, "big"), ec.SECP256R1())
        ep = ec.derive_private_key(int.from_bytes(eph_priv, "big"), ec.SECP256R1())
        comp = serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
        hn_pub = hp.public_key().public_bytes(*comp)
        eph_pub = ep.public_key().public_bytes(*comp)
        z = ep.exchange(ec.ECDH(), hp.public_key())
    k = x963(z, eph_pub, 16 + 16 + 32)
    ek, icb, mk = k[:16], k[16:32], k[32:]
    ct = aes_ctr32(ek, icb, plain)
    tag = hmac.new(mk, ct, hashlib.sha256).digest()[:8]
    return dict(hn_public=hn_pub, eph_public=eph_pub, shared=z, enc_key=ek, icb=icb, mac_key=mk,
                ciphertext=ct, mac=tag, scheme_output=eph_pub + ct + tag)


# --- self-check against TS 33.501 C.4 -------------------------------------------------------------------
spec = json.load(open(os.path.join(HERE, "..", "vectors", "suci_spec.json")))
checked = 0
for c in spec["cases"]:
    if c["scheme"] not in ("A", "B"):
        continue
    r = ecies(c["scheme"], bytes.fromhex(c["hn_private"]), bytes.fromhex(c["eph_private"]), bytes.fromhex(c["scheme_input"]))
    for k in ("hn_public", "eph_public", "shared", "enc_key", "mac_key", "ciphertext", "mac", "scheme_output"):
        assert r[k].hex() == c[k], (c["ref"], k)
    if "icb" in c:
        assert r["icb"].hex() == c["icb"], c["ref"]
    checked += 1
assert checked == 4, checked


# --- SUCI framing (TS 24.501 9.11.3.4; the text forms are marked verify in the Rust docs) --------------------
def bcd(digits):
    d = [int(x) for x in digits]
    out = bytearray()
    for i in range(0, len(d), 2):
        lo = d[i]
        hi = d[i + 1] if i + 1 < len(d) else 0xF
        out.append(hi << 4 | lo)
    return bytes(out)


def plmn_octets(mcc, mnc):
    m = [int(x) for x in mcc]
    n = [int(x) for x in mnc]
    n3 = n[2] if len(n) == 3 else 0xF
    return bytes([m[1] << 4 | m[0], n3 << 4 | m[2], n[1] << 4 | n[0]])


def ri_octets(ri):
    n = [int(x) for x in ri] + [0xF] * (4 - len(ri))
    return bytes([n[1] << 4 | n[0], n[3] << 4 | n[2]])


cases = []


def add(name, kind, scheme, mcc, mnc, ri, key_id, msin=None, user=None, realm=None):
    ci = dict(name=name, scheme=scheme, ri=ri, hn_key_id=key_id)
    if kind == "imsi":
        plain = bcd(msin)
        ci.update(supi_type=0, mcc=mcc, mnc=mnc, msin=msin)
        realm_text = f"5gc.mnc{mnc.zfill(3)}.mcc{mcc}.3gppnetwork.org"
    else:
        plain = user.encode()
        ci.update(supi_type=1, username=user, realm=realm)
        realm_text = realm
    if scheme == "null":
        out, key_id = plain, 0
        ci["hn_key_id"] = 0
        text_out = msin if kind == "imsi" else None
        nai_out = "userid" + (msin if kind == "imsi" else user)
    else:
        hn = b_scalar(rb) if scheme == "B" else rb(32)
        eph = b_scalar(rb) if scheme == "B" else rb(32)
        r = ecies(scheme, hn, eph, plain)
        ci.update(hn_private=hn.hex(), hn_public=r["hn_public"].hex(), eph_private=eph.hex(), eph_public=r["eph_public"].hex(),
                  shared=r["shared"].hex(), enc_key=r["enc_key"].hex(), icb=r["icb"].hex(), mac_key=r["mac_key"].hex(),
                  ciphertext=r["ciphertext"].hex(), mac=r["mac"].hex())
        out = r["scheme_output"]
        text_out = out.hex()
        nai_out = f"ecckey{r['eph_public'].hex()}.cip{r['ciphertext'].hex()}.mac{r['mac'].hex()}"
    sid = {"null": 0, "A": 1, "B": 2}[scheme]
    # TS 23.003 28.7.3: the null scheme has no hnkey field
    hnkey = "" if scheme == "null" else f"hnkey{ci['hn_key_id']}."
    ci["scheme_input"] = plain.hex()
    ci["scheme_output"] = out.hex()
    # binary 5GS mobile identity contents, from octet 4
    if kind == "imsi":
        b = bytes([0x01]) + plmn_octets(mcc, mnc) + ri_octets(ri) + bytes([sid, ci["hn_key_id"]]) + out
        ci["sbi"] = f"suci-0-{mcc}-{mnc}-{ri}-{sid}-{ci['hn_key_id']}-{text_out}"
    else:
        # NAI form; the SUPI format octet carries 1
        b = bytes([0x11]) + f"type1.rid{ri}.schid{sid}.{hnkey}{nai_out}@{realm_text}".encode()
    ci["nai"] = f"type{ci['supi_type']}.rid{ri}.schid{sid}.{hnkey}{nai_out}@{realm_text}"
    ci["mobile_identity"] = b.hex()
    ci["supi"] = (mcc + mnc + msin) if kind == "imsi" else f"{user}@{realm}"
    cases.append(ci)


for sch in ("null", "A", "B"):
    add(f"imsi-{sch}-9digit", "imsi", sch, "274", "012", "0", 0 if sch == "null" else 1, msin="001002086")
    add(f"imsi-{sch}-ri", "imsi", sch, "001", "01", "678", 27, msin="0123456789")
    add(f"imsi-{sch}-1digit", "imsi", sch, "310", "410", "1234", 254, msin="7")
    add(f"imsi-{sch}-2digit", "imsi", sch, "234", "15", "00", 3, msin="42")
    add(f"nai-{sch}", "nai", sch, None, None, "5", 9, user="verylongusername1", realm="3gpp.com")
    add(f"nai-{sch}-short", "nai", sch, None, None, "0", 0 if sch == "null" else 200, user="a", realm="example.org")
for i in range(6):
    for sch in ("A", "B"):
        n = rng.choice([1, 5, 9, 10])
        add(f"imsi-{sch}-random{i}", "imsi", sch, "460", "00", str(rng.randrange(10000)), rng.randrange(255),
            msin="".join(str(rng.randrange(10)) for _ in range(n)))
        u = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789.-_") for _ in range(rng.choice([3, 16, 17, 33, 40])))
        add(f"nai-{sch}-random{i}", "nai", sch, None, None, str(rng.randrange(10000)), rng.randrange(255), user=u, realm="example.net")

doc = {
    "source": "independent oracle tools/gen_suci_vectors.py (Python `cryptography` for curve arithmetic and AES blocks; "
              "X9.63 KDF, 32-bit-counter CTR, MAC and TS 24.501 framing written from the specifications)",
    "cases": cases,
}
with open(os.path.join(HERE, "..", "vectors", "suci.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(len(cases), "cases; C.4 self-check passed for", checked, "ECIES sets")
