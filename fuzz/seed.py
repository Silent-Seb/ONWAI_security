#!/usr/bin/env python3
"""Writes seed corpora for the fuzz targets from the committed vectors and the real capture (fuzz/corpus is git-ignored).

Run:  python3 -I fuzz/seed.py     then   cargo +nightly fuzz run <target> -- -max_total_time=300   (from the repository root, see fuzz/README.md)
"""
import json
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")


def put(target, name, data):
    d = os.path.join(HERE, "corpus", target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def vec(name):
    return json.load(open(os.path.join(ROOT, "vectors", name)))


for i, c in enumerate(vec("eap_aka_prime.json")["cases"]):
    put("eap_parse", f"req{i}", bytes.fromhex(c["request"]))
    put("eap_parse", f"resp{i}", bytes.fromhex(c["response"]))
for i, c in enumerate(vec("n3gpp.json")["eap5g"]):
    put("eap_parse", f"eap5g{i}", bytes.fromhex(c["packet"]))
for i, c in enumerate(vec("suci.json")["cases"]):
    put("suci_parse", f"bin{i}", bytes.fromhex(c["mobile_identity"]))
    put("suci_parse", f"nai{i}", c["nai"])
    if "sbi" in c:
        put("suci_parse", f"sbi{i}", c["sbi"])
for i, c in enumerate(vec("nas.json")["cases"]):
    put("nas_parse", f"nas{i}", bytes.fromhex(c["protected"]))
for i, c in enumerate(vec("nas.json")["service_request"]):
    put("nas_parse", f"sr{i}", bytes.fromhex(c["message"]))
os.makedirs(os.path.join(HERE, "corpus", "pcap_nas"), exist_ok=True)
shutil.copy(os.path.join(ROOT, "crates", "sec-tool", "tests", "data", "5g_attach.pcap"), os.path.join(HERE, "corpus", "pcap_nas", "5g_attach.pcap"))
print("seeds written to", os.path.join(HERE, "corpus"))
