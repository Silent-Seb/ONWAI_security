#!/usr/bin/env python3
"""Copies the algorithm test data of TS 33.401 Annex C into vectors/ciphers.json.

Not an oracle: these are the specification's own numbers (C.1 128-EEA2, C.2 128-EIA2, C.4 128-EIA1). TS 33.501 D.4 reuses the same data for
NEA2, NIA2 and NIA1. C.3 (128-EEA1) has no data of its own: it points to UEA2 in TS 35.217, which is not available locally.
The EIA1 sets are extracted now so the SNOW 3G step can use them; they are marked "needs": "snow3g".

Hex in the specification is left aligned in 32-bit words; the script cuts each value to ceil(bits/8) octets and asserts that the cut-off
octets and the unused low bits of the last octet are zero, so nothing is silently dropped.

Run:  python3 -I tools/extract_cipher_vectors.py [dir with 33401-j20.docx]
      (default dir: /home/sebastian/workspace/specs/TS_spec)
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx_text import paragraphs  # noqa: E402

SPEC_DIR = sys.argv[1] if len(sys.argv) > 1 else "/home/sebastian/workspace/specs/TS_spec"
HERE = os.path.dirname(os.path.abspath(__file__))
FIELD = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 \-]*?)\s*=\s*(.*)$")


def clean_hex(s):
    return re.sub(r"\s+", "", s).lower()


def cut(value_hex, bits, what):
    """Cuts a left-aligned hex string to ceil(bits/8) octets, checking the dropped bits are zero."""
    n = (bits + 7) // 8
    assert len(value_hex) >= 2 * n, f"{what}: {len(value_hex)//2} octets for {bits} bits"
    raw = bytes.fromhex(value_hex)
    assert all(b == 0 for b in raw[n:]), f"{what}: non-zero padding octets"
    if bits % 8:
        assert raw[n - 1] & (0xFF >> (bits % 8)) == 0, f"{what}: non-zero padding bits"
    return raw[:n].hex()


def parse_sets(lines, clause):
    """Yields (set number, {field: hex string}) for the headings 'C.<clause>.<n>Test Set <n>'."""
    cur, name, skip = None, None, False
    for style, text in lines:
        if style.startswith("Heading"):
            m = re.match(rf"C\.{clause}\.(\d+)\s*Test Set", text)
            if cur is not None:
                yield cur[0], cur[1]
            cur = (int(m.group(1)), {}) if m else None
            name = None
            continue
        if cur is None:
            continue
        m = FIELD.match(text)
        if m and not text.startswith(" " * 6):
            name, value = m.group(1).strip(), m.group(2)
            skip = value.startswith("(bin)")
            if skip:
                continue
            value = re.sub(r"^\(hex\)\s*", "", value)
            cur[1][name] = value
        elif name and not skip and text.startswith(" "):
            cur[1][name] += " " + text
    if cur is not None:
        yield cur[0], cur[1]


def nibble(s):
    return int(clean_hex(s), 16)


def eea2(lines):
    out = []
    for n, f in parse_sets(lines, 1):
        bits = int(re.match(r"(\d+)\s*bits", f["Length"]).group(1))
        out.append(
            {
                "id": f"C.1.{n}",
                "key": clean_hex(f["Key"]),
                "count": clean_hex(f["Count"]),
                "bearer": nibble(f["Bearer"]),
                "direction": nibble(f["Direction"]),
                "bits": bits,
                "plaintext": cut(clean_hex(f["Plaintext"]), bits, f"C.1.{n} plaintext"),
                "ciphertext": cut(clean_hex(f["Ciphertext"]), bits, f"C.1.{n} ciphertext"),
            }
        )
    return out


def eia(lines, clause):
    out = []
    for n, f in parse_sets(lines, clause):
        bits = int(re.match(r"(\d+)\s*bits", f["Length"]).group(1))
        out.append(
            {
                "id": f"C.{clause}.{n}",
                "key": clean_hex(f["IK"]),
                "count": clean_hex(f["Count-I"]),
                "bearer": nibble(f["Bearer"]),
                "direction": nibble(f["Direction"]),
                "bits": bits,
                "message": cut(clean_hex(f["Message"]), bits, f"C.{clause}.{n} message"),
                "mac": clean_hex(f["MACT"]),
            }
        )
    return out


def main():
    lines = paragraphs(os.path.join(SPEC_DIR, "33401-j20.docx"))
    # drop the table of contents (headings there use TOC styles, but be explicit)
    lines = [(s, t) for s, t in lines if not s.startswith("TOC")]
    e2 = eea2(lines)
    i2 = eia(lines, 2)
    i1 = eia(lines, 4)
    assert (len(e2), len(i2), len(i1)) == (6, 8, 7), (len(e2), len(i2), len(i1))
    for v in e2 + i2 + i1:
        assert len(v["key"]) == 32 and len(v["count"]) == 8 and v["bearer"] < 32 and v["direction"] < 2
    doc = {
        "source": "TS 33.401 V20.x Annex C (informative); TS 33.501 D.4.4/D.4.5/D.4.3 reuse the same data for NEA2/NIA2/NIA1",
        "note": "copied from the specification by tools/extract_cipher_vectors.py; bits = bit length, data left aligned",
        "eea2": e2,
        "eia2": i2,
        "eia1": [dict(v, needs="snow3g") for v in i1],
    }
    path = os.path.join(HERE, "..", "vectors", "ciphers.json")
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=1)
        fh.write("\n")
    print(f"wrote {os.path.normpath(path)}: {len(e2)} EEA2, {len(i2)} EIA2, {len(i1)} EIA1 sets")


main()
