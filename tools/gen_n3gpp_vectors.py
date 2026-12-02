#!/usr/bin/env python3
"""Independent oracle for the non-3GPP access keys and the IKEv2 AUTH value: writes vectors/n3gpp.json.

Written from TS 33.501 A.9 (access type distinguisher 0x02), A.22 (usage types 0x01-0x03), clauses 7.2.1, 7A and 7B, RFC 7296
section 2.15 and RFC 3748 (expanded EAP type); Python standard library only; it shares no code with the Rust implementation.

  keys    KN3IWF / KTNGF / KTWIF / KWAGF, KTIPSec, KTNAP, KFT for several NAS COUNTs, the N5CW and AUN3 cases, the AUN3 PMK from an MSK
  ikev2   AUTH values: prf(prf(secret, "Key Pad for IKEv2"), RealMessage | Nonce | prf(SK_p, ID body)) for the four HMAC PRFs, with
          KN3IWF (as MSK), a 64-octet MSK and KTIPSec (as PSK) as the shared secret, initiator and responder
  eap5g   packets of the EAP-5G envelope

Run:  python3 -I tools/gen_n3gpp_vectors.py     (rewrites vectors/n3gpp.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x7296)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def kdf(key, fc, params):
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")
    return hmac.new(key, s, hashlib.sha256).digest()


def access_key(kamf, ul):  # A.9, access type 0x02 (non-3GPP)
    return kdf(kamf, 0x6E, [ul.to_bytes(4, "big"), b"\x02"])


def tnap_key(parent, usage):  # A.22
    return kdf(parent, 0x84, [bytes([usage])])


H = lambda b: b.hex()
doc = {
    "source": "independent oracle tools/gen_n3gpp_vectors.py (TS 33.501 A.9, A.22, 7.x; RFC 7296 2.15; RFC 3748)",
    "keys": [], "ikev2": [], "eap5g": [],
}

for ul in (0, 1, 5, 123456, 0xFFFFFF):
    kamf = rb(32)
    k = access_key(kamf, ul)
    doc["keys"].append({
        "kamf": H(kamf), "ul": ul, "access_key": H(k),
        "ktipsec": H(tnap_key(k, 1)), "ktnap": H(tnap_key(k, 2)), "kft": H(tnap_key(k, 3)),
        "n5cw_ktwif": H(access_key(kamf, 0)), "n5cw_ktnap": H(tnap_key(access_key(kamf, 0), 2)),
        "n5cw_kft": H(tnap_key(access_key(kamf, 0), 3)),
        "msk": H(m := rb(64)), "aun3_pmk": H(m[:32]),
    })

PRFS = {2: "sha1", 5: "sha256", 6: "sha384", 7: "sha512"}


def prf(pid, key, data):
    return hmac.new(key, data, getattr(hashlib, PRFS[pid])).digest()


def auth(pid, secret, real_message, nonce, sk_p, id_body):
    signed = real_message + nonce + prf(pid, sk_p, id_body)
    return prf(pid, prf(pid, secret, b"Key Pad for IKEv2"), signed)


for pid in PRFS:
    for kind, secret in (("kn3iwf", rb(32)), ("msk", rb(64)), ("ktipsec", rb(32))):
        for role in ("initiator", "responder"):
            msg = rb(rng.choice([28, 300, 1200]))
            nonce = rb(rng.choice([16, 32, 256]))
            sk_p = rb({2: 20, 5: 32, 6: 48, 7: 64}[pid])
            id_body = bytes([rng.choice([1, 2, 3, 11])]) + b"\0\0\0" + rb(rng.choice([4, 16, 20]))
            doc["ikev2"].append({
                "prf": pid, "kind": kind, "role": role, "secret": H(secret), "real_message": H(msg), "peer_nonce": H(nonce),
                "sk_p": H(sk_p), "id_body": H(id_body),
                "maced_id": H(prf(pid, sk_p, id_body)),
                "key_pad": H(prf(pid, secret, b"Key Pad for IKEv2")),
                "auth": H(auth(pid, secret, msg, nonce, sk_p, id_body)),
            })


def eap5g(code, ident, mid, ext):
    body = bytes([254]) + (10415).to_bytes(3, "big") + (3).to_bytes(4, "big") + bytes([mid, 0]) + ext
    return bytes([code, ident]) + (4 + len(body)).to_bytes(2, "big") + body


for code, ident, mid, ext in ((1, 1, 2, b""), (2, 1, 3, rb(40)), (1, 7, 1, rb(3)), (2, 200, 4, b"")):
    doc["eap5g"].append({"code": code, "identifier": ident, "message_id": mid, "extensions": H(ext), "packet": H(eap5g(code, ident, mid, ext))})

with open(os.path.join(HERE, "..", "vectors", "n3gpp.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print({k: len(v) for k, v in doc.items() if isinstance(v, list)})
