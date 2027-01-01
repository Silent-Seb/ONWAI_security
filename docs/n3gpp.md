# Non-3GPP access: keys and what the library does with them

TS 33.501 clauses 7 (untrusted), 7A (trusted) and 7B (wireline). The key derivations are in `sec_5gs::annex_a` (A.9, A.22); the
module `sec_5gs::n3gpp` ties them to the access types, and `onwai-sec n3gpp` runs them.

```
KAMF ──A.9 (access type 0x02, UL NAS COUNT of NAS connection 0x02)──► KN3IWF  = IKEv2 MSK                       (untrusted, N3IWF)
                                                                  ├► KTNGF ──A.22──► KTIPSec (usage 0x01)  IKEv2 PSK, NULL encryption
                                                                  │                ├► KTNAP   (usage 0x02)  IEEE 802.11 PMK
                                                                  │                └► KFT     (usage 0x03)  802.11 FT root (MPMK)
                                                                  ├► KTWIF (UL COUNT 0, N5CW) ──A.22──► KTNAP, KFT
                                                                  └► KWAGF (UL COUNT of connection 0x02; 0 for AUN3 with the 5G hierarchy)
EAP-AKA' MSK (AUN3 without the 5G hierarchy, no KAUSF, no KAMF) ──first 256 bits──► PMK
```

| step | where | what the code does |
|---|---|---|
| 7.2.1 step 12, 7A.2.1 step 10a | AMF, after the NAS Security Mode Complete | `n3gpp::untrusted_access`, `n3gpp::trusted_tngf` with the uplink COUNT of connection 0x02 |
| 7.2.1 steps 5, 7; 7B.2 steps 3, 5 | UE, AMF | `n3gpp::non_3gpp_ul_count`: 0 for the first non-3GPP message after a 3GPP registration to the same AMF |
| 7A.2.1 step 10b | TNGF | KTNAP from KTNGF, handed to the TNAP |
| 7A.2.1 step 13 | UE, TNGF | KTIPSec as the IKEv2 PSK: `ikev2::auth` with `Ktipsec::expose()` |
| 7.2.1 step 14 | UE, N3IWF | KN3IWF as the MSK in the AUTH payloads: `ikev2::auth` with `Kn3iwf::expose()` |
| 7A.2.4 | N5CW device, TWIF | `n3gpp::trusted_twif_n5cw` (a fresh primary authentication must come first, NOTE 1) |
| 7B.7.2 / 7B.7.3 | AUN3 behind a 5G-RG | `aun3_without_hierarchy` (MSK) / `aun3_with_hierarchy` (KWAGF, COUNT 0) |

## IKEv2 AUTH (RFC 7296 2.15, 2.16)

```
AUTH = prf( prf(shared secret, "Key Pad for IKEv2"), RealMessage | Nonce(other side) | prf(SK_p, ID payload without its generic header) )
```

The library computes this for the four HMAC PRFs (transform IDs 2, 5, 6, 7). It does not run IKEv2: the caller supplies the IKE_SA_INIT
message as sent (from the IKE header on: without the four zero octets of the non-ESP marker on UDP port 4500), the other side's nonce value, SK_pi / SK_pr and its ID payload body. The responder's first AUTH (before EAP) is a
signature with the N3IWF certificate and is out of scope. The formulas were checked against RFC 7296 (not vendored). The oracle
(`tools/gen_n3gpp_vectors.py`) is written from the same text, and no value has been checked against another IKEv2 implementation.

## EAP-5G: only the envelope

The envelope follows TS 24.502 clause 9.3.2: the expanded EAP type (254), the 3GPP Vendor-Id (10415), Vendor-Type 3, the Message-Id
(1 5G-Start, 2 5G-NAS, 3 5G-Notification, 4 5G-Stop) and the spare octet. What follows is left raw: the AN-parameters, NAS-PDU and
extensions are not decoded. Nothing in the key derivations depends on them.

## Not covered

* Annex S (NSWO authentication) and Annex O (additional EAP methods for N5GC devices).
* The IEEE 802.11 four-way handshake and the FT key hierarchy below KFT (PMK-R0, PMK-R1): KTNAP is the PMK, KFT the MPMK, as the clauses say.
* MOBIKE and IPsec child SA keys (derived from the DH exchange of IKEv2, not from KN3IWF / KTIPSec, 7.2.1 NOTE a).
