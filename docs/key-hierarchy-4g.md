# 4G key hierarchy (TS 33.401, 33.402)

```
K ──Milenage/TUAK──► CK, IK ──A.2 (FC 0x10, SN id, SQN⊕AK)──► KASME ─┬─A.7 (0x15)──► KNASenc, KNASint                 (algorithm type 0x01, 0x02)
(USIM / AuC)                                                         ├─A.3 (0x11, UL NAS COUNT)──► KeNB ─┬─A.7──► KRRCenc, KRRCint, KUPenc, KUPint   (types 0x03-0x06)
                                                                     │                                    ├─A.15 (0x1C)──► S-KeNB (dual connectivity)
                                                                     │                                    ├─A.16 (0x1E)──► LWIP-PSK      A.18 (0x1F)──► S-KWT
                                                                     ├─A.4 (0x12, SYNC-input)──► NH (NCC 1, 2, …) ─A.5 (0x13, PCI, EARFCN-DL)──► KeNB*  (also from the current KeNB)
                                                                     ├─A.8 (0x16, DL NAS COUNT)──► CK', IK'  handover to UTRAN/GERAN
                                                                     ├─A.13 (0x1B, UL NAS COUNT)──► CK', IK' idle mode mobility to UTRAN/GERAN;  A.9 (0x17)──► NAS-token
                                                                     └─A.12 (0x1A, DL NAS COUNT)──► CKSRVCC, IKSRVCC
mapped contexts (UTRAN/GERAN → EPS): A.10 (0x18, NONCE_MME) handover, A.11 (0x19, NONCE_UE, NONCE_MME) idle: K'ASME from CK ‖ IK
IOPS: A.17 (0x1D) K_n from MK, f(n) and the IMSI
non-3GPP (TS 33.402): CK', IK' (A.2, FC 0x20; P0 = access network identity) ─ EAP-AKA' PRF' ─► MK ─► K_encr, K_aut, K_re, MSK, EMSK ─► WLCP key (A.3, FC 0x21)
                      unauthenticated emergency session: MSK from the IMEI (A.4, FC 0x22)
```

* **Input rules** (checked against the oracle in `vectors/eps.json`, 123 cases): SN id is the 3-octet coding of MCC / MNC (`Plmn::sn_id`, filler nibble F for a 2-digit MNC);
  the uplink NAS COUNT is 4 octets (the 24-bit COUNT in the low three); the EARFCN of A.5 is 2 octets up to 65535 and 3 octets above (the length field follows);
  a mapped context uses the uplink COUNT 2³²−1 for its KeNB.
* **Truncation**: algorithm keys are the 128 *least* significant bits of the KDF output; CK', IK' are the most / least significant 128 bits.
* **Roles**: `sec_eps::aka::{Hss, Ue}` and `check_res` for the MME; `AsKeyChain` is the eNB / MME / UE view of KeNB, NH and NCC.
* **Algorithms**: EEA/EIA 0 (null) and 2 (AES) are implemented; 1 (SNOW 3G) and 3 (ZUC) need the ETSI SAGE documents.
* **CLI**: `onwai-sec eps …`, `onwai-sec chain --gen 4g`, `onwai-sec eap …`; example `cargo run -p sec-eps --example full_4g_eps`.
