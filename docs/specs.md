# Specifications used, and what is (not) in the local folder

Local folder: `/home/sebastian/workspace/specs/TS_spec/` (not vendored here; see `NOTICE.md`).

| Spec | File | Status |
|---|---|---|
| TS 33.501 Rel-20 | `33501-k30.docx` | present |
| TS 33.401 | `33401-j20.docx` | downloaded 2026-12-01 |
| TS 33.402 | `33402-j00.docx` | downloaded 2026-12-01 |
| TS 33.220 | `33220-j10.docx` | downloaded 2026-12-01 |
| TS 33.102 | `33102-j10.docx` | downloaded 2026-12-01 (archive has a legacy `.doc`; converted with LibreOffice) |
| TS 33.535 (AKMA, optional) | `33535-j00.docx` | downloaded 2026-12-01 |
| TS 35.205/206/207/208 Milenage | `35205..35208-j00.docx` | downloaded (35.205 converted from `.doc`) |
| TS 35.231/232/233 TUAK | `35231..35233-j00.docx` | downloaded (35.231 converted from `.doc`) |
| TS 24.501 Rel-20 (5GS NAS) | `24501-k10/` (split docx) | present |
| TS 35.215/216/217, 35.221/222/223 | `3521x/3522x-j00.docx` | downloaded, **but they are stubs** |
| TS 24.502 (non-3GPP access) | `24502-k10.docx` | present; the EAP-5G envelope (9.3.2) was checked against it |
| TS 23.003 (`23003-k10.docx`) | `23003-k10.docx` | present; checked: the SUPI text forms (2.2, 28.7.2, 28.15, 28.16) and the SUCI NAI (2.2B, 28.7.3) |
| TS 24.302 (`24302-j00.docx`) | `24302-j00.docx` | present; checked: the access network identity (8.1.1) |
| TS 24.301 (`24301-k20.docx`) | `24301-k20.docx` | present; checked: the EPS NAS security layout (see NAS security below) |
| TS 29.503 | - | not present: rules from it are marked **verify** |
| TS 36.413 | - | not present; no rule rests on it (the NCC range is that of TS 33.401 7.2.2) |
| RFC 5448 (EAP-AKA'), RFC 9048 (its update), RFC 4187 (EAP-AKA) | - | read from rfc-editor.org on 2026-12-02, not vendored; used for the EAP packet layout, PRF', AT_MAC and the test vectors (Appendix C of RFC 5448 = Appendix D of RFC 9048) |
| RFC 3748, 5295, 5216, 9190 | - | not read in full: 3748 only for the EAP header, 5216/9190 are referenced for the EAP-TLS EMSK (the TLS exporter itself is out of scope) |

## The TS 35.215-217 / 35.221-223 stubs

These six documents contain only a cover, a scope and the sentence "The technical provisions of the current document are contained in
the SAGE Specification" (ETSI SAGE: "UEA2 & UIA2, Document 2: SNOW 3G specification" v1.1, and the ZUC / EEA3 & EIA3 specification).
The algorithms and their test data are therefore **not** in the 3GPP archive; they are in the ETSI SAGE documents listed in the last section of this
file, which the repository's SNOW 3G and ZUC code is written from.
TS 33.401 Annex C has no EEA1 data (it points to UEA2) and no data for EEA3/EIA3; it contains test data for 128-EEA2, 128-EIA2 and 128-EIA1 only.
The EEA1 / EEA3 / EIA3 test data is the SAGE Document 3 data in `vectors/sage.json`.

## SUCI (step 9)

Annex C of TS 33.501 (local) fixes the schemes, the ECIES parameters and the test data C.4; the binary SUCI is TS 24.501 §9.11.3.4 (local).
SECG SEC 1 v2 (ECIES §5.1, X9.63 KDF §3.6.1, ECC-CDH §3.3.2), SEC 2 (secp256r1) and RFC 7748 (X25519) are not local and were not needed beyond
what Annex C restates; the six sets of C.4 pin the key derivation, the counter mode and the MAC byte for byte. The NAI form
(`type<t>.rid….schid….hnkey….ecckey….cip….mac…@realm`, without `hnkey` for the null scheme) is TS 23.003 (`23003-k10.docx`) clauses
2.2B, 28.7.3, 28.15.5 and 28.16.5, checked on 2027-01-01. Its SUPI type numbers GLI as 2 and GCI as 3, the reverse of the SUPI format
of the binary identity in TS 24.501; each form follows its own specification. The `suci-0-…` text comes from TS 29.503, which is not
local: marked **verify**. An SNPN adds `nid<NID>` (11 hex digits, clause 12.7.1) to the realm (clause 28.2).
Their scheme-output strings are pinned by C.4.2.2, C.4.3.2 and C.4.4.2.

## Mobility and interworking (step 10)

All of it is TS 33.501 (local) plus the TS 24.501 container layouts (local): 6.9.2.3 (handover), 6.9.3 (mobility registration update),
6.9.4 (key change on the fly), 6.14 and 6.15 (SoR and UPU counters), 8.2-8.6 (interworking), Annex A.9-A.20 and A.23, Annex M.3.3.2 (KIAB), and
TS 24.501 9.11.2.6, 9.11.2.7, 9.11.2.9, 9.11.3.32, 9.11.3.34 and 4.4.3.3 (which octets the container MAC covers). The EPS side uses TS 33.401 A.3 and A.4.
TS 38.413 (`38413-j40.docx`) gives the NCC range `INTEGER (0..7)`; its keySetChangeIndicator and NSCI semantics have not been checked here. TS 38.331
(the RRC containers that carry the NAS containers) is not local.

## Non-3GPP access (step 11)

TS 33.501 clauses 7, 7A, 7B and Annex A.9, A.22 are local. RFC 7296 (IKEv2, AUTH computation 2.15 and 2.16) and RFC 3748 (expanded EAP type) are
not vendored; the AUTH formulas were checked against RFC 7296 on 2027-01-01. TS 24.502 clause 9.3.2 gives the EAP-5G packet format; only the envelope is implemented (the
AN-parameters and NAS-PDU stay raw). See `docs/n3gpp.md`.

## NAS security (step 12)

Local: TS 24.501 4.4.3 (COUNT, replay, integrity, ciphering), 4.4.4 (integrity of signalling), 4.4.6, 9.1.1 (formats), 9.3 (security header types), 9.7 (message types),
TS 33.501 6.4.3-6.4.5, D.2/D.3, TS 33.401 8.1, 8.2 (BEARER 0 for EPS NAS, the 16-bit short MAC of the SERVICE REQUEST). TS 24.301 (`24301-k20.docx`): 4.4.3.3, 4.4.3.4 and 4.4.5 (what is integrity protected and ciphered), 8.2.25, 8.2.33, 8.2.35, 9.3.1 (header types),
9.9.3.19 and 9.9.3.28 (SERVICE REQUEST). The EPS NAS layout was checked against these clauses. TS 24.007 (`24007-k10.docx`): 11.2.3.1.1 and 11.2.3.1.1A (the protocol discriminator and
EPD values) and 11.2.4 (the lengths of unknown IEIs).

## AKMA (step 17)

TS 33.535 (`33535-j00.docx`, local): clause 5.1 and 6.1 (hierarchy, A-KID), Annex A.2-A.4 (FC 0x80-0x82), Annex D.3.5 (the CBOR A-KID); TS 33.220 Annex H
(Ua security protocol identifiers) for the `AF_ID`. The textual NAI form of the A-KID (TS 29.535, TS 23.003) is not local and not implemented; the
home network identifier is a caller-supplied string.

## ETSI SAGE documents (downloaded 2026-12-02)

The documents the TS 35.215-217 and 35.221-223 stubs point to are now in the spec folder (from the GSMA-hosted ETSI/SAGE publications; the site refuses
requests without a browser `User-Agent`, which is why the first attempt returned HTTP 403):

| file | document |
|---|---|
| `SAGE-SNOW3G-Doc2-spec-v1.1.pdf` | UEA2 & UIA2, Document 2: SNOW 3G specification, v1.1 (6 Sep 2006) |
| `SAGE-UEA2-UIA2-Doc1-spec-v2.1.pdf` | UEA2 & UIA2, Document 1: UEA2 and UIA2 specification, v2.1 (16 Mar 2009) |
| `SAGE-UEA2-UIA2-Doc3-test-data-v1.1.pdf` | UEA2 & UIA2, Document 3: implementors' test data, v1.1 (25 Oct 2012) |
| `SAGE-ZUC-Doc2-spec-v1.6.pdf` | 128-EEA3 & 128-EIA3, Document 2: ZUC specification, v1.6 (28 Jun 2011) |
| `SAGE-EEA3-EIA3-Doc1-spec-v1.8.pdf` | 128-EEA3 & 128-EIA3, Document 1: algorithm specification, v1.8 (24 Jan 2019) |
| `SAGE-EEA3-EIA3-Doc3-test-data-v1.1.pdf` | 128-EEA3 & 128-EIA3, Document 3: implementor's test data, v1.1 (4 Jan 2011) |

SNOW 3G (128-EEA1/NEA1, 128-EIA1/NIA1) and ZUC (128-EEA3/NEA3, 128-EIA3/NIA3) in `sec-ciphers` are written from these texts (not from memory, not from the
C listings they contain) and pass all of their implementors' test data (`vectors/sage.json`, copied by `tools/extract_sage_vectors.py`) and the seven EIA1 sets of
TS 33.401 Annex C. The S-box tables of `crates/sec-ciphers/src/tables.rs` are generated from the text by `tools/extract_sage_tables.py`. Where the documents are
used for what:

| rule | document and clause |
|---|---|
| SNOW 3G LFSR, FSM, S1/S2, MULα/DIVα, initialisation and keystream | SNOW 3G Doc 2, clauses 3 and 4; tables 1 and 2 (clause 5) |
| 128-EEA1 / NEA1 (= UEA2): key octet order, IV from COUNT, BEARER, DIRECTION | UEA2/UIA2 Doc 1, clause 3; TS 33.401 B.1.2 |
| 128-EIA1 / NIA1 (= UIA2): IV, MUL/EVAL over GF(2⁶⁴), MAC-I; FRESH = BEARER ‖ 0²⁷ | UEA2/UIA2 Doc 1, clause 4; TS 33.401 B.2.2 |
| ZUC LFSR (GF(2³¹−1)), bit reorganisation, F, S0/S1, key loading, initialisation | ZUC Doc 2, clause 3 |
| 128-EEA3 / NEA3 and 128-EIA3 / NIA3: IVs, keystream length, MAC | EEA3/EIA3 Doc 1, clauses 3 and 4 |

Findings while reading: the SNOW 3G document's example `MULx(0x69, 0x1B) = 0xC2` contradicts its own rule (the top bit of 0x69 is 0, so the result is 0xD2; the
second example and all test data agree with the rule); in UEA2 test set 5 the printed plaintext is one hex digit short, so the vector uses the keystream and the
printed enc/dec column. In the SNOW 3G test sets the key words are listed as K0..K3 in the order of the printed octets, while UEA2/UIA2 put the first four octets
of CK/IK into K3 (the library does the UEA2/UIA2 mapping; `sec_ciphers::sage::snow3g_keystream` takes the SNOW 3G form).
