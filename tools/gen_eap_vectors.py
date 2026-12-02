#!/usr/bin/env python3
"""Independent oracle for EAP-AKA' (RFC 5448 / RFC 9048 with the 3GPP profiles): writes vectors/eap_aka_prime.json.

Written from RFC 4187 section 8-10, RFC 5448 section 3, TS 33.402 Annex A and TS 33.501 Annex A.3, A.6 and F only (Python standard
library); it shares no code with the Rust implementation. Each case takes artificial AKA outputs (RAND, AUTN, CK, IK, RES: the
EAP layer does not care where they came from) and computes

  * CK', IK' (TS 33.402 A.2, FC 0x20, P0 = network name, P1 = AUTN[0..6] = SQN xor AK),
  * MK = PRF'(IK'|CK', "EAP-AKA'"|identity) split into K_encr, K_aut, K_re, MSK, EMSK,
  * the exact EAP-Request/AKA'-Challenge (AT_RAND, AT_AUTN, AT_KDF_INPUT, AT_KDF, AT_MAC) and EAP-Response/AKA'-Challenge
    (AT_RES, AT_MAC) packets with their AT_MAC,
  * for 5G cases KAUSF = EMSK[0..256 bits], KSEAF (A.6: FC 0x6C, P0 = SNN), for 4G cases the WLCP key (TS 33.402 A.3) and the
    emergency-session MSK (A.4).

Run:  python3 -I tools/gen_eap_vectors.py     (rewrites vectors/eap_aka_prime.json; the file is committed)
"""
import hashlib
import hmac
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
rng = random.Random(0x5448)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def hmac256(k, d):
    return hmac.new(k, d, hashlib.sha256).digest()


def kdf(key, fc, params):
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")
    return hmac256(key, s)


def prf_prime(k, s, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac256(k, t + s + bytes([i]))
        out += t
        i += 1
    return out[:n]


def attr(ty, value):
    assert (len(value) + 2) % 4 == 0
    return bytes([ty, (len(value) + 2) // 4]) + value


def padded(ty, head, data):
    v = head + data
    while (len(v) + 2) % 4:
        v += b"\0"
    return attr(ty, v)


def eap(code, ident, sub, attrs):
    body = bytes([50, sub, 0, 0]) + b"".join(attrs)
    return bytes([code, ident]) + (len(body) + 4).to_bytes(2, "big") + body


def with_mac(code, ident, sub, attrs, k_aut):
    """attrs contains the AT_MAC attribute with zero MAC as its last element; returns the packet with the MAC filled in."""
    pkt = eap(code, ident, sub, attrs)
    mac = hmac256(k_aut, pkt)[:16]  # the MAC field is zero in pkt (RFC 5448 3.4.2)
    return pkt[:-16] + mac


AT_MAC0 = attr(11, bytes(18))


def case(name, generation, nn, identity, ident):
    rand, ck, ik, res = rb(16), rb(16), rb(16), rb(8 + 4 * rng.randrange(0, 3))
    autn = rb(16)
    key = kdf(ck + ik, 0x20, [nn, autn[:6]])
    ck_p, ik_p = key[:16], key[16:]
    mk = prf_prime(ik_p + ck_p, b"EAP-AKA'" + identity, 208)
    k_encr, k_aut, k_re, msk, emsk = mk[:16], mk[16:48], mk[48:80], mk[80:144], mk[144:208]
    req = with_mac(
        1, ident, 1,
        [attr(1, b"\0\0" + rand), attr(2, b"\0\0" + autn), padded(23, len(nn).to_bytes(2, "big"), nn),
         attr(24, (1).to_bytes(2, "big")), AT_MAC0],
        k_aut,
    )
    resp = with_mac(2, ident, 1, [padded(3, (8 * len(res)).to_bytes(2, "big"), res), AT_MAC0], k_aut)
    out = {
        "name": name,
        "generation": generation,
        "network_name": nn.decode(),
        "identity": identity.decode(),
        "identifier": ident,
        "rand": rand.hex(), "autn": autn.hex(), "ck": ck.hex(), "ik": ik.hex(), "res": res.hex(),
        "ck_prime": ck_p.hex(), "ik_prime": ik_p.hex(),
        "k_encr": k_encr.hex(), "k_aut": k_aut.hex(), "k_re": k_re.hex(), "msk": msk.hex(), "emsk": emsk.hex(),
        "request": req.hex(), "response": resp.hex(),
    }
    if generation == "5g":
        kausf = emsk[:32]
        out["kausf"] = kausf.hex()
        out["kseaf"] = kdf(kausf, 0x6C, [nn]).hex()
    else:
        out["wlcp_key"] = kdf(emsk, 0x21, [b"wlcp-key"]).hex()
        imei = identity  # any octets serve as the input key of A.4
        out["emergency_imei"] = imei.hex()
        out["emergency_msk"] = kdf(imei, 0x22, [b"unauth-emer"]).hex()
    return out


def snn(mcc, mnc):
    return f"5G:mnc{mnc.zfill(3)}.mcc{mcc}.3gppnetwork.org".encode()


cases = []
for i, (nn, ident_text) in enumerate([
    (b"WLAN", b"0555444333222111"),
    (b"HRPD", b"6001010123456789"),
    (b"WLAN:ESSID", b"0001010123456789"),
    (b"TWAN:XYZ:5", b"user@example.org"),
]):
    cases.append(case(f"4g-{i}", "4g", nn, ident_text, 1 + i))
for i, (mcc, mnc, supi) in enumerate([
    ("001", "01", b"001010000000001"),
    ("234", "15", b"234150999999999"),
    ("310", "260", b"310260123456789"),
    ("901", "70", b"user-1@example.com"),
]):
    cases.append(case(f"5g-{i}", "5g", snn(mcc, mnc), supi, 10 + i))

doc = {
    "description": "EAP-AKA' packets and keys, computed by tools/gen_eap_vectors.py (independent Python oracle; artificial AKA outputs)",
    "cases": cases,
}
with open(os.path.join(HERE, "..", "vectors", "eap_aka_prime.json"), "w") as fh:
    json.dump(doc, fh, indent=1)
    fh.write("\n")
print(f"wrote vectors/eap_aka_prime.json: {len(cases)} cases")
