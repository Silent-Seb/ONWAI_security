#!/usr/bin/env python3
"""Copies the implementers' test data of TS 33.501 Annex C.4 into vectors/suci_spec.json.

These are the specification's own numbers (not an independent oracle). The script checks that the numbers it copies are
consistent: scheme output = ephemeral key ‖ ciphertext ‖ tag, and the null-scheme output equals its input.
It does not recompute any cryptography.

Run:  python3 -I tools/extract_suci_vectors.py [dir containing 33501-k30.docx]   (default /home/sebastian/workspace/specs/TS_spec)
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx_text import paragraphs  # noqa: E402

SPEC_DIR = sys.argv[1] if len(sys.argv) > 1 else "/home/sebastian/workspace/specs/TS_spec"
HERE = os.path.dirname(os.path.abspath(__file__))
lines = paragraphs(os.path.join(SPEC_DIR, "33501-k30.docx"))

# the lines of clause C.4 grouped by their heading
start = next(i for i, (s, t) in enumerate(lines) if s.startswith("Heading") and t.startswith("C.4") and "test data" in t)
end = next(i for i, (s, t) in enumerate(lines) if i > start and s.startswith("Heading8"))
sections, cur = {}, None
for style, text in lines[start:end]:
    if style.startswith("Heading"):
        m = re.match(r"(C\.4\.\d(?:\.\d)?)", text)
        cur = m.group(1) if m else None
        if cur:
            sections[cur] = []
    elif cur:
        sections[cur].append(text)

HEX = re.compile(r"'\s*([0-9A-Fa-f ]+?)\s*['’]")


def hx(s):
    return re.sub(r"\s+", "", s).lower()


def find(block, label, after=0, nth=0):
    """first quoted hex value following `label` (searched from line index `after`); returns (value, line index)."""
    for i in range(after, len(block)):
        if label.lower() in block[i].lower():
            # the value is on the same line or on one of the next two
            for j in range(i, min(i + 3, len(block))):
                text = block[j][block[j].lower().index(label.lower()) + len(label):] if j == i else block[j]
                m = HEX.search(text)
                if m:
                    return hx(m.group(1)), j
    raise KeyError(label)


def need(block, label, after=0):
    return find(block, label, after)[0]


cases = []
imsi = {"plmn": "27401", "mcc": "274", "mnc": "012", "msin": "001002086"}
# C.4.2 null scheme
for ref, kind in (("C.4.2.1", "imsi"), ("C.4.2.2", "nai")):
    b = sections[ref]
    inp = need(b, "Scheme Input:")
    out = [t for t in b if t.strip().startswith("Scheme Output:")][0].split(":", 1)[1].strip()
    if kind == "imsi":
        assert hx(out.strip("'")) == inp
        cases.append({"ref": "TS 33.501 " + ref, "scheme": "null", "supi_type": 0, "mcc": "274", "mnc": "012", "msin": "001002086",
                      "scheme_input": inp, "scheme_output": inp})
    else:
        assert out == "userid" + bytes.fromhex(inp).decode()
        cases.append({"ref": "TS 33.501 " + ref, "scheme": "null", "supi_type": 1, "username": "verylongusername1", "realm": "3gpp.com",
                      "scheme_input": inp, "scheme_output": inp, "scheme_output_text": out})

# C.4.3 profile A, C.4.4 profile B
for ref, profile, kind in (("C.4.3.1", "A", "imsi"), ("C.4.3.2", "A", "nai"), ("C.4.4.1", "B", "imsi"), ("C.4.4.2", "B", "nai")):
    b = sections[ref]
    c = {"ref": "TS 33.501 " + ref, "scheme": profile}
    if kind == "imsi":
        c.update(supi_type=0, mcc="274", mnc="012", msin="001002086")
    else:
        c.update(supi_type=1, username="verylongusername1", realm="3gpp.com")
    if profile == "A":
        c["hn_private"] = need(b, "Home Network Private Key:")
        c["hn_public"] = need(b, "Home Network Public Key:")
        c["eph_private"] = need(b, "Eph. Private Key:")
        c["eph_public"] = need(b, "Eph. Public Key:")
    else:
        i = next(i for i, t in enumerate(b) if "Home Network Public Key" in t)
        c["hn_public_uncompressed"] = need(b, "uncompressed:", i)
        c["hn_public"] = need(b, "if compressed:", i)
        c["hn_private"] = need(b, "Home Network Private Key")
        # Eph. Public Key block: compressed value is the one the scheme output carries
        j = next(j for j, t in enumerate(b) if t.startswith("Eph. Public Key"))
        c["eph_public"] = need(b, "compressed:", j)
        c["eph_private"] = need(b, "Eph. Private Key:")
    c["shared"] = need(b, "Eph. Shared Key:")
    c["enc_key"] = need(b, "Eph. Enc. Key:")
    if any("ICB:" in t for t in b):
        c["icb"] = need(b, "ICB:")
    c["scheme_input"] = need(b, "Plaintext block:") if profile == "A" and kind == "imsi" or profile == "A" else need(b, "Scheme-input corresponding to the plaintext-block:")
    c["ciphertext"] = need(b, "Cipher-text vaue")
    c["mac_key"] = need(b, "Eph. mac key:")
    c["mac"] = need(b, "MAC-tag value:")
    out = [t for t in b if t.strip().startswith("Scheme Output:")]
    if kind == "imsi":
        k = next(k for k, t in enumerate(b) if t.strip().startswith("Scheme Output:"))
        c["scheme_output"] = hx(HEX.search(" ".join(b[k:k + 2]).replace("’", "'")).group(1))
        assert c["scheme_output"] == c["eph_public"] + c["ciphertext"] + c["mac"], ref
    else:
        k = next(k for k, t in enumerate(b) if t.strip().startswith("Scheme Output:"))
        text = b[k].split(":", 1)[1].strip() or b[k + 1].strip()
        c["scheme_output_text"] = text
        m = re.fullmatch(r"ecckey([0-9A-Fa-f]+)\.cip([0-9A-Fa-f]+)\.mac([0-9A-Fa-f]+)", text)
        assert m, text
        assert hx(m.group(1)) == c["eph_public"], (m.group(1), c["eph_public"])
        assert hx(m.group(2)) == c["ciphertext"], (m.group(2), c["ciphertext"])
        assert hx(m.group(3)) == c["mac"], ref
        c["scheme_output"] = c["eph_public"] + c["ciphertext"] + c["mac"]
    cases.append(c)

doc = {
    "source": "TS 33.501 Annex C.4 (implementers' test data), copied by tools/extract_suci_vectors.py; not an independent oracle",
    "cases": cases,
}
with open(os.path.join(HERE, "..", "vectors", "suci_spec.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(len(cases), "cases")
