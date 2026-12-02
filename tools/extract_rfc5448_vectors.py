#!/usr/bin/env python3
"""Copies the EAP-AKA' test vectors of RFC 5448 Appendix C (identical to RFC 9048 Appendix D) into vectors/eap_aka_prime_rfc.json.

Not an oracle: these are the RFC's own numbers. The RFC text is not vendored; fetch it first, for example
    curl -o /path/to/rfc5448.txt https://www.rfc-editor.org/rfc/rfc5448.txt
Run:  python3 -I tools/extract_rfc5448_vectors.py /path/to/rfc5448.txt
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIELDS = ["Identity", "Network name", "RAND", "AUTN", "IK", "CK", "RES", "CK'", "IK'", "K_encr", "K_aut", "K_re", "MSK", "EMSK"]


def main():
    text = open(sys.argv[1], encoding="ascii").read().replace("\f", "\n")
    start = text.rindex("Appendix C.  Test Vectors")
    lines = []
    for line in text[start:].splitlines():
        if re.match(r"^(Arkko, et al\.|RFC 5448 )", line) or not line.strip():
            continue
        if line.startswith("Appendix D") or line.startswith("Appendix C.") and lines:
            break
        lines.append(line.rstrip())
    body = "\n".join(lines)
    # stop at the section after the appendix, if any
    body = re.split(r"\n\d+\.\s|\nAuthors' Addresses", body)[0]
    cases = []
    for m in re.finditer(r"Case (\d+)\n(.*?)(?=\n\s+Case \d+\n|\Z)", body, re.S):
        raw = {}
        cur = None
        for line in m.group(2).splitlines():
            f = re.match(r"^\s+([A-Za-z_' ]+?):\s*(.*)$", line)
            if f and f.group(1) in FIELDS:
                cur = f.group(1)
                raw[cur] = f.group(2)
            elif cur and re.match(r"^\s+[0-9a-f ]+$", line):
                raw[cur] += " " + line.strip()
        assert set(raw) == set(FIELDS), (m.group(1), sorted(set(FIELDS) - set(raw)))
        case = {"id": f"C.{m.group(1)}"}
        for k in FIELDS:
            v = raw[k]
            if k in ("Identity", "Network name"):
                case[k.lower().replace(" ", "_")] = json.loads(v.replace("“", '"'))
            else:
                case[k.lower().replace("'", "_prime")] = re.sub(r"\s+", "", v)
        cases.append(case)
    assert len(cases) == 4, len(cases)
    sizes = {"rand": 32, "autn": 32, "ik": 32, "ck": 32, "ck_prime": 32, "ik_prime": 32, "k_encr": 32, "k_aut": 64, "k_re": 64, "msk": 128, "emsk": 128}
    for c in cases:
        for k, n in sizes.items():
            assert len(c[k]) == n, (c["id"], k, len(c[k]))
    out = {
        "source": "RFC 5448 Appendix C (RFC 9048 Appendix D has the same data); cases 1-2 use TS 35.208 test set 19 (Milenage), cases 3-4 are artificial",
        "note": "copied by tools/extract_rfc5448_vectors.py; hex without spaces; identity and network_name are ASCII strings",
        "cases": cases,
    }
    path = os.path.join(HERE, "..", "vectors", "eap_aka_prime_rfc.json")
    with open(path, "w") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")
    print(f"wrote {os.path.normpath(path)}: {len(cases)} cases")


main()
