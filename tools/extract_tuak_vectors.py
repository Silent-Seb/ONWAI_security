#!/usr/bin/env python3
"""Copies the TUAK / Keccak-f[1600] test data of TS 35.233 into vectors/tuak.json.

These are the specification's own numbers (not an independent oracle); the script checks lengths and that the two copies of test
set 4 (hexadecimal and binary format) agree.

Run:  python3 -I tools/extract_tuak_vectors.py [dir containing 35233-j00.docx]   (default /home/sebastian/workspace/specs/TS_spec)
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx_text import paragraphs  # noqa: E402

SPEC_DIR = sys.argv[1] if len(sys.argv) > 1 else "/home/sebastian/workspace/specs/TS_spec"
HERE = os.path.dirname(os.path.abspath(__file__))
lines = paragraphs(os.path.join(SPEC_DIR, "35233-j00.docx"))


def hx(s):
    return re.sub(r"\s+", "", s).lower()


def bits_to_hex(s):
    b = re.sub(r"[^01]", "", s)
    assert len(b) % 8 == 0
    return "".join(f"{int(b[i:i+8], 2):02x}" for i in range(0, len(b), 8))


keccak, tuak = {}, {}
section, n, binary, key = None, None, False, None
for style, text in lines:
    if style.startswith("Heading"):
        m = re.match(r"(5|6)\.(\d+)\.?\s*Test set (\d+)", text)
        if m:
            section, n, binary, key = int(m.group(1)), int(m.group(3)), False, None
            (keccak if section == 5 else tuak).setdefault(n, {})
        elif re.match(r"(5|6)\.?\d*\s*(Conformance|Overview|Format)", text) or text.startswith("Annex"):
            section = None
        continue
    if section is None:
        continue
    t = text.strip()
    if section == 5:
        if t in ("IN:", "OUT:"):
            key = t[:-1].lower()
        elif key and style == "PL":
            keccak[n][key] = hx(t)
            key = None
    else:
        if t.startswith("Binary Format"):
            binary = True
            continue
        if t.startswith("Hexadecimal Format"):
            continue
        m = re.match(r"(K|RAND|SQN|AMF|TOP|TOPc|f1\*|f1|f2|f3|f4|f5\*|f5)\s*:\s*(.*)", t)
        if m and style == "PL":
            val = bits_to_hex(m.group(2)) if binary else hx(m.group(2))
            name = m.group(1).lower().replace("*", "_star")
            if binary:
                assert tuak[n][name] == val, f"set {n} {name}: hex and binary copies differ"
            else:
                tuak[n][name] = val
            continue
        if not binary and "length" in t.lower() and "=" in t:
            for k, v in re.findall(r"(K|MAC|CK|IK|RES)\s*length\s*=\s*(\d+)\s*bits", t, flags=re.I):
                tuak[n][k.lower() + "_bits"] = int(v)
            m = re.search(r"KeccakIterations\s*=\s*(\d+)", t)
            if m:
                tuak[n]["iterations"] = int(m.group(1))

assert sorted(keccak) == [1, 2, 3, 4, 5, 6] and sorted(tuak) == [1, 2, 3, 4, 5, 6], (sorted(keccak), sorted(tuak))
for n, d in keccak.items():
    assert len(d["in"]) == 400 and len(d["out"]) == 400, f"keccak set {n}: {len(d['in'])}/{len(d['out'])} hex digits"
for n, d in tuak.items():
    need = {"k_bits", "mac_bits", "ck_bits", "ik_bits", "res_bits", "iterations", "k", "rand", "sqn", "amf", "top", "topc", "f1", "f1_star", "f2", "f3", "f4", "f5", "f5_star"}
    assert need <= set(d), f"tuak set {n} missing {need - set(d)}"
    assert len(d["k"]) * 4 == d["k_bits"] and len(d["top"]) == 64 and len(d["topc"]) == 64
    assert len(d["f1"]) * 4 == d["mac_bits"] and len(d["f1_star"]) * 4 == d["mac_bits"]
    assert len(d["f2"]) * 4 == d["res_bits"] and len(d["f3"]) * 4 == d["ck_bits"] and len(d["f4"]) * 4 == d["ik_bits"]
    assert len(d["f5"]) == 12 and len(d["f5_star"]) == 12 and len(d["rand"]) == 32 and len(d["sqn"]) == 12 and len(d["amf"]) == 4

doc = {
    "description": "TUAK (TS 35.231) and Keccak-f[1600] test data",
    "source": "3GPP TS 35.233 clauses 5 and 6, copied by tools/extract_tuak_vectors.py",
    "fields": "keccak: in/out = the 200-octet state before/after the permutation, octet 0 first (IN[0] = least significant bit of octet 0). "
              "tuak: k, rand, sqn, amf, top, topc, f1 (MAC-A), f1_star (MAC-S), f2 (RES), f3 (CK), f4 (IK), f5, f5_star (AK) in hex; *_bits = configured lengths; iterations = Keccak iterations",
    "keccak": [{"name": f"TS 35.233 5.{n + 2} test set {n}", **keccak[n]} for n in sorted(keccak)],
    "tuak": [{"name": f"TS 35.233 6.{n + 2} test set {n}", **tuak[n]} for n in sorted(tuak)],
}
with open(os.path.join(HERE, "..", "vectors", "tuak.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(f"{len(keccak)} Keccak sets, {len(tuak)} TUAK sets written")
