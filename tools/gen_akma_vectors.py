#!/usr/bin/env python3
"""Independent oracle for AKMA (TS 33.535): writes vectors/akma.json.

Written from TS 33.535 Annex A.2-A.4 (FC 0x80-0x82), clause 6.1, Annex D.3.5 (the A-KID as a CBOR array) and TS 33.220 Annex H (the Ua* security
protocol identifier); Python standard library only. The CBOR encoder is checked against examples of RFC 8949 Appendix A. It shares no code with the Rust.

  cases   KAUSF, SUPI (IMSI and NAI form), RID, home network identifier, AF FQDN, Ua* identifier -> KAKMA, A-TID, A-KID (CBOR), AF_ID, KAF
          (S strings included)
  cbor    A-KID encodings with text of lengths around the CBOR length-head boundaries (23/24, 255/256)

Run:  python3 -I tools/gen_akma_vectors.py     (rewrites vectors/akma.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x33535)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def kdf(key, fc, params):
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")
    return s, hmac.new(key, s, hashlib.sha256).digest()


def head(major, n):
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n < 256:
        return bytes([m | 24, n])
    if n < 65536:
        return bytes([m | 25]) + n.to_bytes(2, "big")
    return bytes([m | 26]) + n.to_bytes(4, "big")


def tstr(s):
    b = s.encode()
    return head(3, len(b)) + b


def bstr(b):
    return head(2, len(b)) + b


def akid(rid, atid, hplmn):
    return b"\x83" + tstr(rid) + bstr(atid) + tstr(hplmn)


# RFC 8949 Appendix A
assert tstr("IETF") == bytes.fromhex("6449455446")
assert bstr(bytes.fromhex("01020304")) == bytes.fromhex("4401020304")
assert head(4, 3) + b"\x01\x02\x03" == bytes.fromhex("83010203")
assert head(0, 25)[0] == 0x18 and head(2, 100)[:2] == bytes([0x58, 100])

UA = {
    "default": bytes(5), "tls13": bytes([1, 0, 0, 0, 7]), "oscore": bytes([1, 0, 0, 0, 8]), "dtls": bytes([1, 0, 0, 0, 9]),
    "tls12:c02b": bytes([1, 0, 1, 0xC0, 0x2B]), "tls12-form:c02f": bytes([1, 0, 2, 0xC0, 0x2F]),
}
doc = {"source": "independent oracle tools/gen_akma_vectors.py (TS 33.535 A.2-A.4, D.3.5; TS 33.220 Annex H; RFC 8949)", "cases": [], "cbor": []}
supis = ["001010000000001", "310260123456789", "262021234567", "alice@example.com", "user.name@5gc.mnc015.mcc234.3gppnetwork.org"]
afs = ["af.example.com", "a.b", "akma-af.operator.example.org"]
i = 0
for supi in supis:
    for ua_name, ua in UA.items():
        kausf = rb(32)
        s_k, kakma = kdf(kausf, 0x80, [b"AKMA", supi.encode()])
        s_t, atid = kdf(kausf, 0x81, [b"A-TID", supi.encode()])
        fqdn = afs[i % len(afs)]
        i += 1
        afid = fqdn.encode() + ua
        s_f, kaf = kdf(kakma, 0x82, [afid])
        rid = str(rng.randrange(10000))
        hplmn = rng.choice(["mnc001.mcc001", "mnc015.mcc234", "310260"])
        doc["cases"].append({
            "kausf": kausf.hex(), "supi": supi, "rid": rid, "hplmn": hplmn, "fqdn": fqdn, "ua": ua_name, "ua_octets": ua.hex(),
            "s_kakma": s_k.hex(), "kakma": kakma.hex(), "s_atid": s_t.hex(), "a_tid": atid.hex(),
            "a_kid_cbor": akid(rid, atid, hplmn).hex(), "af_id": afid.hex(), "s_kaf": s_f.hex(), "kaf": kaf.hex(),
        })
for n in (0, 1, 22, 23, 24, 25, 255, 256, 257, 1000):
    rid = "r" * n
    hplmn = "h" * (n // 2 + 1)
    atid = rb(32)
    doc["cbor"].append({"rid": rid, "hplmn": hplmn, "a_tid": atid.hex(), "cbor": akid(rid, atid, hplmn).hex()})
with open(os.path.join(HERE, "..", "vectors", "akma.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(len(doc["cases"]), "cases,", len(doc["cbor"]), "cbor")
