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
| TS 24.301, 24.502, 24.302, 23.003, 29.503, 36.413 | - | not present: rules from them are marked **verify** |
| RFC 5448 (EAP-AKA'), RFC 9048 (its update), RFC 4187 (EAP-AKA) | - | read from rfc-editor.org on 2026-12-02, not vendored; used for the EAP packet layout, PRF', AT_MAC and the test vectors (Appendix C of RFC 5448 = Appendix D of RFC 9048) |
| RFC 3748, 5295, 5216, 9190 | - | not read in full: 3748 only for the EAP header, 5216/9190 are referenced for the EAP-TLS EMSK (the TLS exporter itself is out of scope) |

## The TS 35.215-217 / 35.221-223 stubs

These six documents contain only a cover, a scope and the sentence "The technical provisions of the current document are contained in
the SAGE Specification" (ETSI SAGE: "UEA2 & UIA2, Document 2: SNOW 3G specification" v1.1, and the ZUC / EEA3 & EIA3 specification).
The algorithms and their test data are therefore **not** available in the 3GPP archive. The SAGE documents are published by ETSI / GSMA
under licensing conditions; an automated download from the GSMA site was refused (HTTP 403), so they have to be supplied by hand.
Until they are, SNOW 3G (128-EEA1/NEA1, 128-EIA1/NIA1) and ZUC (128-EEA3/NEA3, 128-EIA3/NIA3) are not implemented: `sec-ciphers` returns
`Error::CipherNotImplemented` / `IntegrityNotImplemented` for them and `onwai-sec` exits with code 1; see README step 4.
TS 33.401 Annex C has no EEA1 data (it points to UEA2 in TS 35.217) and no data for EEA3/EIA3 (TS 35.223).
TS 33.401 Annex C contains test data for 128-EEA2, 128-EIA2 and 128-EIA1 only.

## SUCI (step 9)

Annex C of TS 33.501 (local) fixes the schemes, the ECIES parameters and the test data C.4; the binary SUCI is TS 24.501 §9.11.3.4 (local).
SECG SEC 1 v2 (ECIES §5.1, X9.63 KDF §3.6.1, ECC-CDH §3.3.2), SEC 2 (secp256r1) and RFC 7748 (X25519) are not local and were not needed beyond
what Annex C restates; the six sets of C.4 pin the key derivation, the counter mode and the MAC byte for byte. The text forms (`suci-0-…`, and
`type0.rid…​.schid…​.hnkey…​.ecckey…​.cip…​.mac…​@realm`) come from TS 23.003 (clause 28.7.3) and TS 29.503, which are not local: marked **verify**.
Their scheme-output strings are pinned by C.4.2.2, C.4.3.2 and C.4.4.2.

## Mobility and interworking (step 10)

All of it is TS 33.501 (local) plus the TS 24.501 container layouts (local): 6.9.2.3 (handover), 6.9.3 (mobility registration update),
6.9.4 (key change on the fly), 6.14 and 6.15 (SoR and UPU counters), 8.2-8.6 (interworking), Annex A.9-A.20 and A.23, Annex M.3.3.2 (KIAB), and
TS 24.501 9.11.2.6, 9.11.2.7, 9.11.2.9, 9.11.3.32, 9.11.3.34 and 4.4.3.3 (which octets the container MAC covers). The EPS side uses TS 33.401 A.3 and A.4.
TS 38.413 (NGAP, for the NCC range and the keySetChangeIndicator and NSCI semantics) and TS 38.331 (the RRC containers that carry the NAS containers)
are not local: marked **verify**.

## Non-3GPP access (step 11)

TS 33.501 clauses 7, 7A, 7B and Annex A.9, A.22 are local. RFC 7296 (IKEv2, AUTH computation 2.15 and 2.16) and RFC 3748 (expanded EAP type) are
not vendored. TS 24.502 (EAP-5G packet format, Message-Id values, AN-Parameters and NAS-PDU extensions) is not local, so EAP-5G is implemented as an
envelope only; **if you supply TS 24.502 the message names and extensions can be added**. See `docs/n3gpp.md`.

## NAS security (step 12)

Local: TS 24.501 4.4.3 (COUNT, replay, integrity, ciphering), 4.4.4 (integrity of signalling), 4.4.6, 9.1.1 (formats), 9.3 (security header types), 9.7 (message types),
TS 33.501 6.4.3-6.4.5, D.2/D.3, TS 33.401 8.1, 8.2 (BEARER 0 for EPS NAS, the 16-bit short MAC of the SERVICE REQUEST). Not local, **verify**: TS 24.301 (the EPS layout,
the SERVICE REQUEST format, which octets its short MAC covers) and TS 24.007 (the protocol discriminator and EPD values). If you supply TS 24.301 these can be checked.

## AKMA (step 17)

TS 33.535 (`33535-j00.docx`, local): clause 5.1 and 6.1 (hierarchy, A-KID), Annex A.2-A.4 (FC 0x80-0x82), Annex D.3.5 (the CBOR A-KID); TS 33.220 Annex H
(Ua security protocol identifiers) for the `AF_ID`. The textual NAI form of the A-KID (TS 29.535, TS 23.003) is not local and not implemented; the
home network identifier is a caller-supplied string.
