# 5G key hierarchy (TS 33.501)

```
K ──► CK, IK ──A.2 (FC 0x6A, SNN, SQN⊕AK)──► KAUSF ──A.6 (FC 0x6C, SNN)──► KSEAF ──A.7 (FC 0x6D, SUPI, ABBA)──► KAMF ─┬─A.8 (FC 0x69)──► KNASenc, KNASint
        (5G AKA)       RES*: A.4 (0x6B) HXRES*: A.5 (SHA-256)                                                      │
(EAP-AKA': CK', IK' ─PRF'─► EMSK[0..256] = KAUSF; EAP-TLS: the EMSK of the TLS exporter)                           ├─A.9 (0x6E, UL NAS COUNT, access type 0x01)──► KgNB ─┬─A.8──► KRRC*, KUP*
                                                                                                                   │                                                    ├─A.10 (0x6F)──► NH ─A.11/A.12 (0x70/0x71)──► KNG-RAN*
                                                                                                                   │                                                    ├─A.16 (0x79)──► KSN (secondary node) ─A.23──► KIAB
                                                                                                                   ├─A.9 (access type 0x02)──► KN3IWF (= IKEv2 MSK), KTNGF, KTWIF, KWAGF
                                                                                                                   │       KTNGF/KTWIF ─A.22 (0x84)──► KTIPSec (1), KTNAP = 802.11 PMK (2), KFT (3)
                                                                                                                   ├─A.13 (0x72) ──► KAMF' (horizontal derivation, AMF change)
                                                                                                                   ├─A.14 (0x73/0x74) ──► K'ASME (mapping to EPS);  A.15 (0x75/0x76): KASME ──► KAMF'
                                                                                                                   └─A.21 (0x7D) ──► KASME for SRVCC
KAUSF ─┬─AKMA (TS 33.535): A.2 (0x80) KAKMA ─A.4 (0x82, AF_ID)─► KAF;  A.3 (0x81) A-TID ─► A-KID
       ├─A.17/A.18 (0x77/0x78)──► SoR-MAC-IAUSF, SoR-MAC-IUE      ─┬─ counters CounterSoR / CounterUPU (sor_upu)
       └─A.19/A.20 (0x7B/0x7C)──► UPU-MAC-IAUSF, UPU-MAC-IUE      ─┘
```

* **Serving network name** (TS 24.501 9.12.1): `5G:mncMMM.mccCCC.3gppnetwork.org` with the MNC padded to 3 digits (`SnName`).
* **Truncation**: RES*, HRES*, MACs and algorithm keys keep the 128 *least* significant bits; the other keys are the whole 256 bits.
* **Counters**: KgNB and KN3IWF use the *uplink* NAS COUNT of the connection (0x01 3GPP, 0x02 non-3GPP); the value 2³²−1 stands for "derive a new initial key without using
  a real COUNT" (horizontal derivation, mapped contexts); N5CW KTWIF and AUN3 KWAGF use COUNT 0.
* **5G AKA** (`sec_5gs::aka5g`): ARPF → AUSF → SEAF ↔ UE with HXRES* at the SEAF and XRES* at the AUSF; the failure branches of 6.1.3.2.2 and the AUTS recovery are tested.
* **EAP-AKA'** (`sec_5gs::eap_aka_prime`): network name = SNN, key-derivation identity = SUPI, KAUSF = EMSK[0..256]; no fast re-authentication in 5GS.
* **Mobility** (`handover`, `interworking`): N2 handover in three modes, registration update, 5G↔EPS mapping with the NAS transparent containers of TS 24.501; see the module docs.
* **Non-3GPP access**: `docs/n3gpp.md`. **SUCI**: `sec-suci`. **NAS protection**: `sec-nas`.
* **CLI**: `onwai-sec 5g …`, `chain --gen 5g`, `mobility …`, `n3gpp …`; example `cargo run -p sec-5gs --example full_5g_aka`, `handover_keys`.
* Verified against another implementation: the AUTN, RES*, KAMF, NAS keys and 7 NAS MACs of a real capture (`onwai-sec selftest --suite foreign-capture`).
