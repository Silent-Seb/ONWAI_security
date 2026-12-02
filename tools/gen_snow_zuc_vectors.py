"""Independent oracle for SNOW 3G / UEA2 / UIA2 (128-EEA1, 128-EIA1) and ZUC / 128-EEA3 / 128-EIA3: writes vectors/snow_zuc.json.

Written from the ETSI SAGE specifications in plain Python, sharing no code with the Rust implementation (different data structures:
word lists and Python integers; GF(2^64) by carry-less multiplication and reduction instead of the shift loop; the EIA3 keystream
windows from a bit string). The S-box tables are read from the specification text through tools/extract_sage_tables.py.

Before generating anything the oracle reproduces the SAGE implementors' test data (vectors/sage.json); a mismatch aborts.

    python3 -I tools/gen_snow_zuc_vectors.py SNOW3G-Doc2.txt ZUC-Doc2.txt vectors/sage.json vectors/snow_zuc.json
"""
import importlib.util
import json
import os
import random
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("extract_sage_tables", os.path.join(here, "extract_sage_tables.py"))
tables = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tables)

M32 = 0xFFFFFFFF


# ------------------------------------------------------------------ SNOW 3G (Document 2)
def mulx(v, c):
    return ((v << 1) & 0xFF) ^ (c if v & 0x80 else 0)


def mulxpow(v, i, c):
    for _ in range(i):
        v = mulx(v, c)
    return v


def mul_alpha(c):
    return (mulxpow(c, 23, 0xA9) << 24) | (mulxpow(c, 245, 0xA9) << 16) | (mulxpow(c, 48, 0xA9) << 8) | mulxpow(c, 239, 0xA9)


def div_alpha(c):
    return (mulxpow(c, 16, 0xA9) << 24) | (mulxpow(c, 39, 0xA9) << 16) | (mulxpow(c, 6, 0xA9) << 8) | mulxpow(c, 64, 0xA9)


class Snow3G:
    def __init__(self, sr, sq, k, iv):
        self.sr, self.sq = sr, sq
        ones = M32
        k0, k1, k2, k3 = k
        iv0, iv1, iv2, iv3 = iv
        self.s = [0] * 16
        s = self.s
        s[15] = k3 ^ iv0
        s[14] = k2
        s[13] = k1
        s[12] = k0 ^ iv1
        s[11] = k3 ^ ones
        s[10] = k2 ^ ones ^ iv2
        s[9] = k1 ^ ones ^ iv3
        s[8] = k0 ^ ones
        s[7], s[6], s[5], s[4] = k3, k2, k1, k0
        s[3], s[2], s[1], s[0] = k3 ^ ones, k2 ^ ones, k1 ^ ones, k0 ^ ones
        self.r1 = self.r2 = self.r3 = 0
        for _ in range(32):
            f = self.fsm()
            self.lfsr(f)
        self.fsm()  # output discarded
        self.lfsr(None)

    def sbox(self, w, box, c):
        b = [box[(w >> 24) & 255], box[(w >> 16) & 255], box[(w >> 8) & 255], box[w & 255]]
        x = lambda v: mulx(v, c)
        r0 = x(b[0]) ^ b[1] ^ b[2] ^ x(b[3]) ^ b[3]
        r1 = x(b[0]) ^ b[0] ^ x(b[1]) ^ b[2] ^ b[3]
        r2 = b[0] ^ x(b[1]) ^ b[1] ^ x(b[2]) ^ b[3]
        r3 = b[0] ^ b[1] ^ x(b[2]) ^ b[2] ^ x(b[3])
        return (r0 << 24) | (r1 << 16) | (r2 << 8) | r3

    def fsm(self):
        f = (((self.s[15] + self.r1) & M32) ^ self.r2)
        r = (self.r2 + (self.r3 ^ self.s[5])) & M32
        self.r3 = self.sbox(self.r2, self.sq, 0x69)
        self.r2 = self.sbox(self.r1, self.sr, 0x1B)
        self.r1 = r
        return f

    def lfsr(self, f):
        s = self.s
        v = ((s[0] << 8) & M32) ^ mul_alpha(s[0] >> 24) ^ s[2] ^ (s[11] >> 8) ^ div_alpha(s[11] & 255)
        if f is not None:
            v ^= f
        self.s = s[1:] + [v]

    def word(self):
        f = self.fsm()
        z = f ^ self.s[0]
        self.lfsr(None)
        return z


def snow_words(sr, sq, k, iv, n):
    g = Snow3G(sr, sq, k, iv)
    return [g.word() for _ in range(n)]


def key_to_k(key):  # UEA2 3.4: K3 = CK[0..31] ... K0 = CK[96..127]
    w = [int.from_bytes(key[i : i + 4], "big") for i in range(0, 16, 4)]
    return [w[3], w[2], w[1], w[0]]


def eea1_keystream(sr, sq, key, count, bearer, direction, bits):
    b = (bearer << 27) | (direction << 26)
    return snow_words(sr, sq, key_to_k(key), [b, count, b, count], (bits + 31) // 32)


# GF(2^64) with x^64 + x^4 + x^3 + x + 1: carry-less product, then reduction
POLY64 = (1 << 64) | 0x1B


def gf_mul(a, b):
    prod = 0
    for i in range(64):
        if (b >> i) & 1:
            prod ^= a << i
    for i in range(126, 63, -1):
        if (prod >> i) & 1:
            prod ^= POLY64 << (i - 64)
    return prod


def uia2(sr, sq, key, count_i, fresh, direction, message, bits):
    iv = [fresh ^ (direction << 15), count_i ^ (direction << 31), fresh, count_i]
    z = snow_words(sr, sq, key_to_k(key), iv, 5)
    p = (z[0] << 32) | z[1]
    q = (z[2] << 32) | z[3]
    d = (bits + 63) // 64 + 1
    bitstr = "".join(f"{byte:08b}" for byte in message)[:bits]
    blocks = []
    for i in range(d - 1):
        chunk = bitstr[64 * i : 64 * i + 64].ljust(64, "0")
        blocks.append(int(chunk, 2))
    ev = 0
    for m in blocks:
        ev = gf_mul(ev ^ m, p)
    ev ^= bits
    ev = gf_mul(ev, q)
    return ((ev >> 32) ^ z[4]) & M32


# ------------------------------------------------------------------ ZUC (Document 2)
D = [0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF, 0x4D78, 0x2F13, 0x6BC4, 0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC]
P31 = (1 << 31) - 1


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


class Zuc:
    def __init__(self, s0, s1, key, iv):
        self.S0, self.S1 = s0, s1
        self.s = [(key[i] << 23) | (D[i] << 8) | iv[i] for i in range(16)]
        self.r1 = self.r2 = 0
        for _ in range(32):
            x = self.br()
            w = self.f(x[0], x[1], x[2])
            self.step(w >> 1)
        x = self.br()
        self.f(x[0], x[1], x[2])
        self.step(None)

    def br(self):
        s = self.s
        return [
            ((s[15] >> 15) << 16) | (s[14] & 0xFFFF),
            ((s[11] & 0xFFFF) << 16) | (s[9] >> 15),
            ((s[7] & 0xFFFF) << 16) | (s[5] >> 15),
            ((s[2] & 0xFFFF) << 16) | (s[0] >> 15),
        ]

    def f(self, x0, x1, x2):
        w = ((x0 ^ self.r1) + self.r2) & M32
        w1 = (self.r1 + x1) & M32
        w2 = self.r2 ^ x2
        u = ((w1 & 0xFFFF) << 16) | (w2 >> 16)
        v = ((w2 & 0xFFFF) << 16) | (w1 >> 16)
        l1 = u ^ rotl32(u, 2) ^ rotl32(u, 10) ^ rotl32(u, 18) ^ rotl32(u, 24)
        l2 = v ^ rotl32(v, 8) ^ rotl32(v, 14) ^ rotl32(v, 22) ^ rotl32(v, 30)
        sb = lambda x: (self.S0[x >> 24] << 24) | (self.S1[(x >> 16) & 255] << 16) | (self.S0[(x >> 8) & 255] << 8) | self.S1[x & 255]
        self.r1, self.r2 = sb(l1), sb(l2)
        return w

    def step(self, u):
        s = self.s
        # v = 2^15 s15 + 2^17 s13 + 2^21 s10 + 2^20 s4 + (1 + 2^8) s0 mod 2^31 - 1, with real multiplications
        v = ((1 << 15) * s[15] + (1 << 17) * s[13] + (1 << 21) * s[10] + (1 << 20) * s[4] + (1 + (1 << 8)) * s[0]) % P31
        if u is not None:
            v = (v + u) % P31
        if v == 0:
            v = P31
        self.s = s[1:] + [v]

    def word(self):
        x = self.br()
        z = self.f(x[0], x[1], x[2]) ^ x[3]
        self.step(None)
        return z


def zuc_words(s0, s1, key, iv, n):
    z = Zuc(s0, s1, key, iv)
    return [z.word() for _ in range(n)]


def eea3_iv(count, bearer, direction):
    iv = list(count.to_bytes(4, "big")) + [(bearer << 3) | (direction << 2), 0, 0, 0]
    return iv + iv


def eia3_iv(count, bearer, direction):
    iv = list(count.to_bytes(4, "big")) + [bearer << 3, 0, 0, 0]
    iv = iv + iv
    iv[8] ^= direction << 7
    iv[14] ^= direction << 7
    return iv


def eia3(s0, s1, key, count, bearer, direction, message, bits):
    length_words = (bits + 31) // 32 + 2
    ks = zuc_words(s0, s1, key, eia3_iv(count, bearer, direction), length_words)
    stream = "".join(f"{w:032b}" for w in ks)
    z = lambda i: int(stream[i : i + 32], 2)
    bitstr = "".join(f"{byte:08b}" for byte in message)[:bits]
    t = 0
    for i, b in enumerate(bitstr):
        if b == "1":
            t ^= z(i)
    t ^= z(bits)
    return t ^ z(32 * (length_words - 1))


# ------------------------------------------------------------------ helpers
def clear(data, bits):
    b = bytearray(data[: (bits + 7) // 8])
    if bits % 8:
        b[-1] &= (0xFF << (8 - bits % 8)) & 0xFF
    return bytes(b)


def ks_bytes(words, bits):
    return clear(b"".join(w.to_bytes(4, "big") for w in words), bits)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def self_check(sage, sr, sq, s0, s1):
    h = bytes.fromhex
    for v in sage["snow3g"]:
        k = [int(x, 16) for x in v["k"]]
        iv = [int(x, 16) for x in v["iv"]]
        n = max(int(i) for i in v["z"])
        z = snow_words(sr, sq, k, iv, n)
        for i, want in v["z"].items():
            assert z[int(i) - 1] == int(want, 16), ("SNOW 3G", v["id"], i)
    for v in sage["uea2"]:
        ks = ks_bytes(eea1_keystream(sr, sq, h(v["key"]), int(v["count"], 16), v["bearer"], v["direction"], v["bits"]), v["bits"])
        assert ks.hex() == v["keystream"], ("UEA2 keystream", v["id"])
        assert xor(h(v["plaintext"]), ks).hex() == v["ciphertext"], ("UEA2", v["id"])
    for v in sage["uia2"]:
        m = uia2(sr, sq, h(v["key"]), int(v["count_i"], 16), int(v["fresh"], 16), v["direction"], h(v["message"]), v["bits"])
        assert f"{m:08x}" == v["mac"], ("UIA2", v["id"])
    for v in sage["zuc"]:
        n = max(int(i) for i in v["z"])
        z = zuc_words(s0, s1, h(v["key"]), list(h(v["iv"])), n)
        for i, want in v["z"].items():
            assert z[int(i) - 1] == int(want, 16), ("ZUC", v["id"], i)
    for v in sage["eea3"]:
        ks = ks_bytes(zuc_words(s0, s1, h(v["key"]), eea3_iv(int(v["count"], 16), v["bearer"], v["direction"]), (v["bits"] + 31) // 32), v["bits"])
        assert xor(h(v["plaintext"]), ks).hex() == v["ciphertext"], ("EEA3", v["id"])
    for v in sage["eia3"]:
        m = eia3(s0, s1, h(v["key"]), int(v["count"], 16), v["bearer"], v["direction"], h(v["message"]), v["bits"])
        assert f"{m:08x}" == v["mac"], ("EIA3", v["id"])


def load_tables(snow_txt, zuc_txt):
    """(SR, SQ, S0, S1) from the text of the SNOW 3G and ZUC specifications."""
    snow = open(snow_txt, encoding="utf8").read()
    zuc = open(zuc_txt, encoding="utf8").read()
    sr = tables.table(snow, "5.1.   The Rijndael S-box SR", "Table 1: Rijndael S-Box")
    sq = tables.table(snow, "5.2.   The S-box SQ", "Table 2: S-Box SQ")
    s0 = tables.table(zuc, "Table 3.1. The S-box S0", "Table 3.2. The S-box S1")
    s1 = tables.table(zuc, "Table 3.2. The S-box S1", "Note: The entries in the above S-boxes")
    return sr, sq, s0, s1


class Algorithms:
    """Byte-oriented 128-EEA1/EIA1 and 128-EEA3/EIA3 over whole octets, for the other oracles (NAS)."""

    def __init__(self, snow_txt, zuc_txt):
        self.sr, self.sq, self.s0, self.s1 = load_tables(snow_txt, zuc_txt)

    def eea(self, alg, key, count, bearer, direction, data):
        bits = 8 * len(data)
        if alg == 1:
            words = eea1_keystream(self.sr, self.sq, key, count, bearer, direction, bits)
        else:
            words = zuc_words(self.s0, self.s1, key, eea3_iv(count, bearer, direction), (bits + 31) // 32)
        return xor(data, ks_bytes(words, bits))

    def eia(self, alg, key, count, bearer, direction, msg):
        bits = 8 * len(msg)
        if alg == 1:
            m = uia2(self.sr, self.sq, key, count, bearer << 27, direction, msg, bits)
        else:
            m = eia3(self.s0, self.s1, key, count, bearer, direction, msg, bits)
        return m.to_bytes(4, "big")


def main(snow_txt, zuc_txt, sage_json, out_path):
    sr, sq, s0, s1 = load_tables(snow_txt, zuc_txt)
    self_check(json.load(open(sage_json, encoding="utf8")), sr, sq, s0, s1)

    rnd = random.Random(0x5A6E_2026)
    lengths = [1, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 255, 256, 257, 511, 1000, 1023, 2049]
    cipher_cases, mac_cases = [], []
    for alg in (1, 3):
        for n, bits in enumerate(lengths):
            key = rnd.randbytes(16)
            count = rnd.getrandbits(32)
            bearer = rnd.randrange(32)
            direction = rnd.randrange(2)
            data = bytearray(rnd.randbytes((bits + 7) // 8))
            case = {"id": f"alg{alg}-{n}", "alg": alg, "key": key.hex(), "count": f"{count:08x}", "bearer": bearer, "direction": direction, "bits": bits}
            # the data keeps random garbage in the unused low bits: implementations must ignore it
            if alg == 1:
                words = eea1_keystream(sr, sq, key, count, bearer, direction, bits)
            else:
                words = zuc_words(s0, s1, key, eea3_iv(count, bearer, direction), (bits + 31) // 32)
            ks = ks_bytes(words, bits)
            cipher_cases.append({**case, "plaintext": bytes(data).hex(), "keystream": ks.hex(), "ciphertext": xor(clear(bytes(data), bits), ks).hex()})
            if alg == 1:
                # 128-EIA1: UIA2 with COUNT-I = COUNT and FRESH = BEARER || 0^27 (TS 33.401 B.2.2)
                m = uia2(sr, sq, key, count, bearer << 27, direction, bytes(data), bits)
            else:
                m = eia3(s0, s1, key, count, bearer, direction, bytes(data), bits)
            mac_cases.append({**case, "message": bytes(data).hex(), "mac": f"{m:08x}"})
    doc = {
        "source": "oracle tools/gen_snow_zuc_vectors.py (independent Python implementation written from the ETSI SAGE specifications; "
                  "it first reproduces every SAGE implementors' test set of vectors/sage.json)",
        "note": "alg 1 = SNOW 3G (128-EEA1/EIA1), alg 3 = ZUC (128-EEA3/EIA3); data carries random bits beyond `bits` on purpose; "
                "ciphertext and keystream have their unused bits cleared",
        "cipher": cipher_cases,
        "mac": mac_cases,
    }
    with open(out_path, "w", encoding="utf8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:5])
