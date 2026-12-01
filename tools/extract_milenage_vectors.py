#!/usr/bin/env python3
"""Copies the Milenage test data of TS 35.207 and TS 35.208 into vectors/milenage.json.

Not an oracle: these are the specification's own numbers. The script checks that the two documents agree where they overlap,
so a transcription slip in either parser shows up as an assertion failure.

Run:  python3 -I tools/extract_milenage_vectors.py [dir with 35207-j00.docx and 35208-j00.docx]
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


def h(s):
    return re.sub(r"\s+", "", s).lower()


def sets_208():
    """35.208 clause 4.3.N: a table of name/value pairs per test set."""
    lines = paragraphs(os.path.join(SPEC_DIR, "35208-j00.docx"))
    sets, cur = {}, None
    for style, text in lines:
        m = re.match(r"4\.3\.(\d+)\s*Test Set", text) if style.startswith("Heading") else None
        if m:
            cur = int(m.group(1))
            sets[cur] = {}
            name = None
            continue
        if style.startswith("Heading"):
            cur = None
        if cur is None:
            continue
        if style == "TAC":
            name = text.strip()
        elif style == "PL" and name:
            sets[cur][name] = h(text)
            name = None
    return sets


def sets_207():
    """35.207 clauses 4 (f1, f1*), 5 (f2, f5, f3) and 6 (f4, f5*): the final outputs per test set."""
    lines = paragraphs(os.path.join(SPEC_DIR, "35207-j00.docx"))
    res, clause, n, state = {}, None, None, None
    for style, text in lines:
        if style.startswith("Heading"):
            m = re.match(r"(\d)(?:\.\d+)?\s*(Authentication|Algorithms|Test Set|\.?Test Set)", text)
            top = re.match(r"([3-6])Authentication|([3-6])Algorithms|([3-6])Rijndael", text)
            if top:
                clause = int(next(g for g in top.groups() if g))
                continue
            m = re.match(r"([3-6])\.(\d+)\.?\s*Test Set", text)
            if m:
                clause, n = int(m.group(1)), int(m.group(2)) - 2  # "4.3" is set 1
                res.setdefault(n, {})
                state = None
            continue
        if clause is None or n is None:
            continue
        d = res[n]
        if clause == 4:
            if text.startswith("K:"):
                kv = dict(re.findall(r"(K|RAND|SQN|AMF|OP):\s*([0-9a-f ]+?)(?=\s*(?:RAND|SQN|AMF|OP):|$)", text))
                d.update({k: h(v) for k, v in kv.items()})
            elif text.startswith("Value of f1*"):
                state = "f1*"
            elif text.startswith("Value of f1"):
                state = "f1"
            elif text.strip() == "OPC":
                state = "OPC"
            elif style == "PL" and state:
                d[state] = h(text)
                state = None
        elif clause in (5, 6):
            if text.startswith("K:"):
                kv = dict(re.findall(r"(K|RAND|OP):\s*([0-9a-f ]+?)(?=\s*(?:RAND|OP):|$)", text))
                d.update({k: h(v) for k, v in kv.items()})
                d[f"_rows{clause}"] = []
            elif style == "PL" and re.fullmatch(r"[a-e]", text.strip()):
                state = text.strip()
                d[f"_rows{clause}"].append([])
            elif style == "PL" and state and f"_rows{clause}" in d:
                d[f"_rows{clause}"][-1].append(h(text))
    out = {}
    for n, d in res.items():
        out[n] = {k: v for k, v in d.items() if not k.startswith("_")}
        if d.get("_rows5"):
            out[n]["_e3"] = d["_rows5"][-1]  # the last row, "e", holds the final outputs: f2, f5, f3
        if d.get("_rows6"):
            out[n]["_e2"] = d["_rows6"][-1]  # f4, f5*
    return out


s208 = sets_208()
assert len(s208) >= 19, f"expected at least 19 sets in TS 35.208, found {len(s208)}"
names = ["K", "RAND", "SQN", "AMF", "OP", "OPC", "f1", "f1*", "f2", "f5", "f3", "f4", "f5*"]
cases = []
for n in sorted(s208):
    d = s208[n]
    assert set(names) <= set(d), f"set {n} is missing {set(names) - set(d)}"
    lens = {"K": 32, "RAND": 32, "SQN": 12, "AMF": 4, "OP": 32, "OPC": 32, "f1": 16, "f1*": 16, "f2": 16, "f5": 12, "f3": 32, "f4": 32, "f5*": 12}
    for k, L in lens.items():
        assert len(d[k]) == L, f"set {n} {k}: {len(d[k])} hex digits, expected {L}"
    cases.append({"name": f"TS 35.208 4.3.{n} test set {n}", **{k.lower().replace("*", "_star"): d[k] for k in names}})

# Cross-check against TS 35.207: its sets are matched to TS 35.208 sets by (K, RAND, OP) because the numbering differs.
by_inputs = {(d["K"], d["RAND"], d["OP"]): n for n, d in s208.items()}
s207 = sets_207()
checked = 0
unmatched = []
for n, d in sorted(s207.items()):
    if "K" not in d or "RAND" not in d:
        continue
    m = by_inputs.get((d["K"], d["RAND"], d["OP"]))
    if m is None:
        unmatched.append(n)
        continue
    ref = s208[m]
    for k in ("SQN", "AMF", "OPC", "f1", "f1*"):
        if k in d:
            assert d[k] == ref[k], f"35.207 set {n} vs 35.208 set {m}: {k} {d[k]} != {ref[k]}"
            checked += 1
    if "_e3" in d:
        assert d["_e3"] == [ref["f2"], ref["f5"], ref["f3"]], f"35.207 set {n} f2/f5/f3 vs 35.208 set {m}"
        checked += 1
    if "_e2" in d:
        assert d["_e2"] == [ref["f4"], ref["f5*"]], f"35.207 set {n} f4/f5* vs 35.208 set {m}"
        checked += 1
assert checked >= 25, f"only {checked} cross-checks ran; the 35.207 parser is probably broken"
for n in unmatched:  # sets that exist only in TS 35.207 are test data too
    d = s207[n]
    f2, f5, f3 = d["_e3"]
    f4, f5s = d["_e2"]
    full = {"K": d["K"], "RAND": d["RAND"], "SQN": d["SQN"], "AMF": d["AMF"], "OP": d["OP"], "OPC": d["OPC"],
            "f1": d["f1"], "f1*": d["f1*"], "f2": f2, "f5": f5, "f3": f3, "f4": f4, "f5*": f5s}
    cases.append({"name": f"TS 35.207 test set {n} (not in TS 35.208)", **{k.lower().replace("*", "_star"): v for k, v in full.items()}})
print(f"{len(cases)} cases (TS 35.208: {len(s208)}, TS 35.207 only: {unmatched}); TS 35.207 cross-checks passed: {checked}")

doc = {
    "description": "Milenage test sets (f1, f1*, f2, f3, f4, f5, f5*, OPc)",
    "source": "3GPP TS 35.208 clause 4.3 (design conformance test data), cross-checked against TS 35.207 clauses 4-6 by tools/extract_milenage_vectors.py",
    "fields": "k, rand, op, opc, sqn (6 octets), amf (2 octets): inputs; f1 = MAC-A, f1_star = MAC-S (8 octets); f2 = RES (8); f3 = CK, f4 = IK (16); f5, f5_star = AK (6); all hex",
    "cases": cases,
}
with open(os.path.join(HERE, "..", "vectors", "milenage.json"), "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
