"""Writes vectors/sage.json from the ETSI SAGE implementors' test data (SNOW 3G / UEA2 / UIA2 and ZUC / 128-EEA3 / 128-EIA3).

Input: the text of the two Document 3 PDFs made with `pdftotext -layout`. Nothing is computed here except consistency checks of the
document against itself (keystream XOR plaintext = ciphertext, lengths); the Rust tests then run the algorithms against the values.

    python3 -I tools/extract_sage_vectors.py UEA2-UIA2-Doc3.txt EEA3-EIA3-Doc3.txt vectors/sage.json

The full text of the test data is not committed, only the values the tests need (keys, inputs, outputs).
"""
import json
import re
import sys

FOOTER = re.compile(r"^\s*(3GPP Confidentiality and Integrity Algorithms|Implementor.?s.? Test Data)")


def lines_of(path):
    out = []
    for line in open(path, encoding="utf8").read().splitlines():
        if line.strip() and not FOOTER.match(line):
            out.append(line.rstrip())
    return out


def sets(lines, chapter):
    """Yield (number, lines) for each 'Test Set n' of the numbered chapter (TOC lines have dot leaders and are skipped)."""
    heading = re.compile(r"^\s*(\d+)\.(\d+)\.?\s+Test Set (\d+)\s*$")
    other = re.compile(r"^\s*(\d+)\.(\d*)\.?\s{2,}[A-Z][A-Z ]+")
    cur, buf = None, []
    for line in lines:
        m = heading.match(line)
        if m:
            if cur is not None:
                yield cur, buf
            cur, buf = (int(m.group(3)) if int(m.group(1)) == chapter else None), []
            continue
        if re.match(r"^\s*\d+\.\s+[A-Z][A-Z ’']+", line) and "...." not in line:  # next chapter
            if cur is not None:
                yield cur, buf
            cur, buf = None, []
            continue
        if cur is not None:
            buf.append(line)
    if cur is not None:
        yield cur, buf


def hexs(text):
    t = re.sub(r"\(hex\)", " ", text)
    t = t.replace(" ", "")
    assert re.fullmatch(r"[0-9a-fA-F]*", t), t
    return t.lower()


def field(buf, name):
    for line in buf:
        m = re.match(rf"^\s*{name}\s*[:=]\s*(.*)$", line, flags=re.I)
        if m:
            return m.group(1).strip()
    raise KeyError(name)


def block(buf, label, stops):
    """Hex lines after a line `label` up to a line starting with one of `stops`; a '(bin)' line ends the hex part."""
    out, on = [], False
    for line in buf:
        s = line.strip()
        if not on:
            if re.match(rf"^{label}\b", s, flags=re.I):
                on = True
                rest = s.split(":", 1)[1] if ":" in s else ""
                if rest.strip():
                    out.append(rest)
            continue
        if any(re.match(rf"^{st}", s, flags=re.I) for st in stops):
            break
        if s.startswith("(bin)"):
            break
        out.append(s)
    return hexs(" ".join(out))


def mask(data, bits):
    """First ceil(bits/8) octets with the unused low bits cleared."""
    n = (bits + 7) // 8
    assert len(data) >= 2 * n, (len(data), n)
    b = bytearray(bytes.fromhex(data[: 2 * n]))
    if bits % 8:
        b[-1] &= 0xFF << (8 - bits % 8) & 0xFF
    return b.hex()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(bytes.fromhex(a), bytes.fromhex(b))).hex()


def words(hexstr):
    return [hexstr[i : i + 8] for i in range(0, len(hexstr), 8)]


def snow3g(lines):
    out = []
    for n, buf in sets(lines, 3):
        if n is None:
            continue
        item = {"id": f"UEA2-UIA2 Doc3 3.{n + 2}" if n < 4 else "UEA2-UIA2 Doc3 3.6", "set": n}
        key = hexs(field(buf, "Key"))
        iv = hexs(field(buf, "IV"))
        # the SNOW 3G test data lists the key words in the order K0 K1 K2 K3 (UEA2/UIA2 use the reverse octet order)
        item["k"] = words(key)
        item["iv"] = words(iv)
        zs = {}
        for line in buf:
            m = re.match(r"^\s*z(\d+)\s*:\s*((?:[0-9A-Fa-f]{2}\s*){4})$", line)
            if m and int(m.group(1)) not in zs and not line.startswith(" " * 40):
                zs[int(m.group(1))] = hexs(m.group(2))
        item["z"] = {str(i): zs[i] for i in sorted(zs)}
        assert "1" in item["z"] and "2" in item["z"], (n, zs)
        out.append(item)
    return out


def uea2(lines):
    out = []
    for n, buf in sets(lines, 4):
        if n is None:
            continue
        bits = int(re.match(r"(\d+)", field(buf, "Length")).group(1))
        count = hexs(field(buf, "Count-C"))
        bearer = int(field(buf, "Bearer"), 16)
        direction = int(field(buf, "Direction"))
        ck = hexs(field(buf, "CK"))
        pt = block(buf, "Plaintext", ["K0"])
        ks, enc = [], []
        i = next(j for j, l in enumerate(buf) if l.strip().startswith("Wordnumber"))
        for l in buf[i + 1 :]:
            t = l.split()
            if not t or not t[0].isdigit() or not all(re.fullmatch(r"[0-9A-Fa-f]{2,8}", x) for x in t[1:]):
                continue
            body = t[1:]
            assert len(body) % 2 == 0, l
            ks += body[: len(body) // 2]
            enc += body[len(body) // 2 :]
        ks, enc = "".join(ks).lower(), "".join(enc).lower()
        nbytes = (bits + 7) // 8
        ks, enc = mask(ks, bits), mask(enc, bits)
        item = {"id": f"UEA2-UIA2 Doc3 4.{n + 2}", "set": n, "key": ck, "count": count.rjust(8, "0"), "bearer": bearer,
                "direction": direction, "bits": bits, "keystream": ks, "ciphertext": enc}
        if len(pt) >= 2 * nbytes and len(pt) % 2 == 0:
            item["plaintext"] = mask(pt, bits)
            assert xor(item["plaintext"], ks) == mask(xor(item["plaintext"], ks), bits)
            assert mask(xor(item["plaintext"], ks), bits) == enc, f"UEA2 set {n}: plaintext ^ keystream != enc/dec column"
        else:
            # the printed plaintext of this set is damaged in the document (a digit is missing); use the printed enc/dec column
            item["plaintext"] = mask(xor(ks.ljust(2 * nbytes, "0"), enc.ljust(2 * nbytes, "0")), bits)
            item["note"] = "the plaintext printed in the document is one hex digit short; derived as keystream XOR enc/dec column"
        out.append(item)
    return out


def uia2(lines):
    out = []
    for n, buf in sets(lines, 5):
        if n is None:
            continue
        bits = int(re.match(r"(\d+)", field(buf, "LENGTH")).group(1))
        msg = block(buf, "MESSAGE", ["K0"])
        z = None
        for j, l in enumerate(buf):
            if l.split()[:5] == ["z1", "z2", "z3", "z4", "z5"]:
                z = words(hexs(buf[j + 1]))
        assert z and len(z) == 5, n
        out.append({
            "id": f"UEA2-UIA2 Doc3 5.{n + 2}", "set": n,
            "key": hexs(field(buf, "IK")), "count_i": hexs(field(buf, "COUNT-I")), "fresh": hexs(field(buf, "FRESH")),
            "direction": int(field(buf, "DIRECTION")), "bits": bits, "message": mask(msg, bits), "z": z,
            "mac": hexs(field(buf, "MAC-I")),
        })
    return out


def zuc(lines):
    out = []
    for n, buf in sets(lines, 3):
        if n is None:
            continue
        item = {"id": f"EEA3-EIA3 Doc3 3.{n + 2}", "set": n, "key": hexs(field(buf, "Key")), "iv": hexs(field(buf, "IV"))}
        zs = {}
        for line in buf:
            m = re.match(r"^\s*z(\d+)\s*:\s*([0-9a-fA-F]{8})\s*$", line, flags=re.I)
            if m:
                zs[int(m.group(1))] = m.group(2).lower()
        item["z"] = {str(i): zs[i] for i in sorted(zs)}
        assert "1" in item["z"] and "2" in item["z"], (n, zs)
        out.append(item)
    return out


def common(buf):
    return {
        "key": hexs(field(buf, "Key")),
        "count": hexs(field(buf, "Count")).rjust(8, "0"),
        "bearer": int(field(buf, "Bearer").replace("(hex)", "").split()[0], 16),
        "direction": int(field(buf, "Direction").replace("(hex)", "").split()[0], 16),
        "bits": int(re.match(r"(\d+)", field(buf, "Length")).group(1)),
    }


def eea3(lines):
    out = []
    for n, buf in sets(lines, 4):
        if n is None:
            continue
        item = {"id": f"EEA3-EIA3 Doc3 4.{n + 2}", "set": n, **common(buf)}
        item["key"] = hexs(field(buf, "Key").split("(bin)")[0])
        item["plaintext"] = mask(block(buf, "Plaintext", ["Ciphertext"]), item["bits"])
        item["ciphertext"] = mask(block(buf, "Ciphertext", ["\\d+\\.?\\s+[A-Z]{3}"]), item["bits"])
        out.append(item)
    return out


def eia3(lines):
    out = []
    for n, buf in sets(lines, 5):
        if n is None:
            continue
        item = {"id": f"EEA3-EIA3 Doc3 5.{n + 1}", "set": n, **common(buf)}
        item["message"] = mask(block(buf, "Message", ["MAC"]), item["bits"])
        mac = next(l for l in buf if l.strip().startswith("MAC"))
        item["mac"] = hexs(mac.split(":", 1)[1].split("(bin)")[0])
        out.append(item)
    return out


def main(uea2_txt, eea3_txt, out_path):
    u = lines_of(uea2_txt)
    e = lines_of(eea3_txt)
    doc = {
        "source": "ETSI SAGE: UEA2 & UIA2 Document 3 (implementors' test data) v1.1 and 128-EEA3 & 128-EIA3 Document 3 v1.1",
        "note": "copied from the specifications by tools/extract_sage_vectors.py; bits = bit length, data left aligned, unused low bits cleared. "
                "snow3g.k are K0..K3 and iv are IV0..IV3 as printed in the SNOW 3G test sets (UEA2/UIA2 key octets run the other way).",
        "snow3g": snow3g(u),
        "uea2": uea2(u),
        "uia2": uia2(u),
        "zuc": zuc(e),
        "eea3": eea3(e),
        "eia3": eia3(e),
    }
    expect = {"snow3g": 4, "uea2": 5, "uia2": 6, "zuc": 4, "eea3": 5, "eia3": 5}
    for k, v in expect.items():
        assert len(doc[k]) == v, (k, len(doc[k]))
    json.dump(doc, open(out_path, "w", encoding="utf8"), indent=1)
    open(out_path, "a").write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:4])
