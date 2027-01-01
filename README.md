# ONWAI_security

A Rust library for the **authentication and key management of the 3GPP mobile network**: 4G **EPS** (TS 33.401, 33.402) and 5G **5GS** (TS 33.501),
including **non-3GPP access** (N3IWF, TNGF/TWIF, W-AGF), with a **verification tool** (CLI and offline browser calculator) that reproduces every
derivation and algorithm so you can check a network trace, a core implementation or a SIM by hand.

> **Status: all 17 steps of the checklist at the end are done** (4G and 5G key derivations, AKA, EAP-AKA', SUCI, mobility and interworking, non-3GPP access,
> NAS protection, AKMA, all four cipher/integrity algorithms 0-3 including SNOW 3G and ZUC, the `onwai-sec` CLI with `selftest` (986 checks), the browser
> calculator, `pcap nas` for NGAP captures). The checklist entries describe what each step contains and what it does not. Open items: S1AP (4G) captures,
> the finer structure of the SOR additional parameters (SOR-CMCI, SOR-SNPN-SI), EAP-AKA' fast re-authentication, and the **verify** marks that rest on TS 29.503 (not in the spec folder).
> Rules taken from specifications that are not in the local folder are marked **verify**; see [`docs/specs.md`](docs/specs.md) for what is local.
> The spec folder also holds the ETSI SAGE documents that SNOW 3G and ZUC are written from (TS 35.215-217 / 35.221-223 only point to them).

**It is a library, not a network function.** Everything is a pure, synchronous function or small struct: no sockets, no HTTP, no state machines.
You plug it into an AUSF/UDM/AMF/MME/HSS, a gNB/eNB, a UE simulator, or a test tool, and you keep ownership of storage and transport.

---

## What is included

| Area | Content | Spec |
|---|---|---|
| **AKA core** | Milenage and TUAK (f1…f5*, OPc), AuC vector generation, AUTN build/parse, USIM-side verification, AUTS and resynchronisation, SQN policy trait | TS 33.102, TS 35.205-208, 35.231-233 |
| **4G EPS** | EPS AKA (HSS, MME, UE roles), KASME, KeNB, NH, KeNB*, NAS/RRC/UP keys, mobility to 2G/3G and SRVCC, dual-connectivity keys, LWIP/LWA keys | TS 33.401 (Annex A), 33.102 |
| **4G non-3GPP** | CK'/IK' derivation, EAP-AKA' key hierarchy (MK, MSK, EMSK), WLCP key, emergency MSK | TS 33.402 |
| **5G primary authentication** | serving network name, 5G AKA (ARPF, AUSF, SEAF, UE), EAP-AKA' with packet codec and AT_MAC, EAP-TLS key extraction | TS 33.501 §6.1, Annex A, B, F |
| **5G key hierarchy** | KAUSF → KSEAF → KAMF → NAS and AS keys, KgNB, NH chain, KNG-RAN*, KAMF', 5G↔EPS context mapping, KSN, KIAB, SoR/UPU MACs | TS 33.501 §6.2, §6.9, §8.6, Annex A |
| **5G non-3GPP access** | KN3IWF, KTNGF, KTWIF, KWAGF (A.9); KTIPSec, KTNAP (802.11 PMK), KFT (A.22); EAP-5G packets; the IKEv2 AUTH value from KN3IWF or KTIPSec | TS 33.501 §7, 7A, 7B |
| **Identity privacy** | SUCI concealment and de-concealment: null scheme, ECIES profile A (X25519) and B (P-256) | TS 33.501 §6.12, Annex C |
| **Algorithms** | 128-EEA/NEA and 128-EIA/NIA 0-3 (null, SNOW 3G, AES, ZUC) | TS 33.401 Annex B, TS 33.501 Annex D, ETSI SAGE specs |
| **NAS security** | EPS and 5GS NAS security header, COUNT reconstruction, MAC input, protect / unprotect | TS 24.501; TS 24.301 |
| **Verification tool** | `onwai-sec` CLI, offline web calculator, `selftest` against all spec vectors, NAS decryption of pcap files | this repo |
| *Optional* | AKMA key derivation | TS 33.535 |

**Not included:** SBI/HTTP (see ONWAI_sbi), NAS/RRC/NGAP/S1AP message codecs (NGAP: ONWAI_ngap), SCTP (ONWAI_sctp), state machines, SQN or key
storage, HSM integration, TLS/IKEv2/IPsec/802.11 stacks (we derive their keys and the IKEv2 AUTH value, we do not run them), N32/SEPP security.

Where this README and a specification disagree, **the specification wins**. The specifications are not vendored (see `NOTICE.md`).
The code is written from the specifications, not translated from another implementation.

---

## Key hierarchies at a glance

```
4G:  K ─► CK,IK ─► KASME ─► KNASint, KNASenc
                      └────► KeNB ─► KRRCint, KRRCenc, KUPint, KUPenc      NH ─► KeNB*  (handover)

5G:  K ─► CK,IK ─► KAUSF ─► KSEAF ─► KAMF ─► KNASint, KNASenc
        (EAP-AKA': CK',IK' ─► EMSK ─► KAUSF)     ├─► KgNB ─► KRRCint, KRRCenc, KUPint, KUPenc    NH ─► KNG-RAN*
                                                 ├─► KN3IWF  (untrusted non-3GPP, IKEv2 MSK)
                                                 ├─► KTNGF ─► KTIPSec, KTNAP (PMK), KFT      (trusted non-3GPP)
                                                 ├─► KTWIF ─► KTNAP, KFT                      (N5CW)
                                                 └─► KWAGF                                    (wireline)
```

---

## Repository structure

```
ONWAI_security/
├── Cargo.toml  rust-toolchain.toml  rustfmt.toml  deny.toml
├── README.md  CLAUDE.md  NOTICE.md  LICENSE
├── .github/workflows/ci.yml
├── crates/
│   ├── sec-core/      keys, KDF, SHA-256, PLMN/SN id, Rng trait, errors
│   ├── sec-aka/       Milenage, TUAK, AUTN, USIM-side checks, AUTS / resync
│   ├── sec-ciphers/   EEA/NEA, EIA/NIA 0-3 (AES, SNOW 3G, ZUC)
│   ├── sec-eps/       4G keys and procedures, 4G non-3GPP (33.402)
│   ├── sec-5gs/       5G AKA, EAP-AKA', key hierarchy, mobility, SoR/UPU, n3gpp/
│   ├── sec-suci/      SUCI, ECIES profiles A and B
│   ├── sec-nas/       NAS security header and protection (EPS, 5GS)
│   ├── sec-tool/      the `onwai-sec` command-line verification tool
│   └── sec-web/       WebAssembly build + static page (offline calculator)
├── vectors/           known-answer vectors (JSON), shared by tests, selftest and the web page
├── tools/             independent oracle scripts that generate the vectors (Python; not needed to build)
├── fuzz/              cargo-fuzz targets for the EAP, SUCI, NAS and pcap parsers (nightly, own workspace)
└── docs/              specs status, architecture, key hierarchies 4G / 5G, n3gpp, verification tool, testing, security (audit)
```

```
sec-core ◄─ sec-aka ◄──┐
         ◄─ sec-ciphers ◄─ sec-eps ◄─ sec-5gs ◄─ sec-tool, sec-web
         ◄─ sec-suci ───────────────────────┘      sec-nas ◄─ sec-tool
```

Only RustCrypto crates provide primitives (SHA-256, HMAC, AES, CMAC, X25519, P-256, zeroize, subtle). SNOW 3G, ZUC, Milenage, TUAK, the X9.63 KDF and all
3GPP framing are written here. Every crate is `#![forbid(unsafe_code)]`; key types zeroize on drop, compare in constant time and never print their value.

---

## Using the library

```rust
// 5G AKA, all four roles in one process (implemented: see crates/sec-5gs/examples/full_5g_aka.rs)
let he = Arpf::new(Milenage::new(&k, &opc)).generate_he_av(&snn, &rand, &sqn, &amf);   // AMF separation bit forced to 1; RAND, AUTN, XRES*, KAUSF
let (se, pending) = Ausf::derive_se_av(he, &snn);                           // HXRES* (A.5); the AUSF keeps XRES* and KAUSF
let ue_out = ue.respond(&snn, &se.rand, &se.autn)?;                         // USIM checks AUTN; RES*, KAUSF, KSEAF. Err(SyncFailure(auts)) on a stale SQN
let seaf_ok = Seaf::check_hres_star(&se.rand, &ue_out.res_star, &se.hxres_star);   // step 9
let confirmed = decide(seaf_ok, pending.confirm(&ue_out.res_star))?;         // step 11-12: RES* vs XRES*; Err(Rejection::..) per 6.1.3.2.2
let kamf = Seaf::derive_kamf(confirmed.kseaf, &supi, &Abba::default());     // A.7
let nas  = kamf.nas_keys(CipherAlg::Aes, IntegrityAlg::Aes);                // A.8
let kgnb = sec_5gs::annex_a::kgnb(&kamf, ul_nas_count);                     // A.9
```

```rust
// 4G (implemented): HSS vector, UE check, KASME, NAS keys, KeNB and the NH chain
let hss = sec_eps::aka::Hss::new(Milenage::new(&k, &opc));
let av  = hss.generate(&plmn, &rand, &sqn, &amf);                           // RAND, AUTN (separation bit set), XRES, KASME (A.2)
let mut ue = sec_eps::aka::Ue::new(Milenage::new(&k, &opc), ArraySqnPolicy::profile());
let ok  = ue.authenticate(&plmn, &rand, &av.autn)?;                         // RES, KASME; Err carries the AUTS on a sync failure
assert!(sec_eps::aka::check_res(&av.xres, &ok.res) && ok.kasme == av.kasme);
let nas = ok.kasme.nas_keys(CipherAlg::Aes, IntegrityAlg::Aes);             // KNASenc, KNASint (A.7)
let mut chain = AsKeyChain::new(ok.kasme.clone(), ul_nas_count);            // KeNB (A.3, NCC 0) and NH (A.4, NCC 1)
let as_keys = chain.kenb().as_keys(CipherAlg::Aes, IntegrityAlg::Aes);      // KRRCenc/int, KUPenc/int
let kenb_star = chain.handover(pci, earfcn_dl, ncc)?;                       // UE side of a handover (7.2.8.4.4)
```

```rust
// SUCI (UE) and de-concealment (SIDF)
use sec_suci::{HomeNetworkKey, RoutingIndicator, Scheme, Subscriber, conceal, deconceal};
let sub  = Subscriber::imsi(Plmn::new("274", "012")?, "001002086")?;
let key  = HomeNetworkKey { id: 1, public: home_public_key.to_vec() };            // 32 octets (A), SEC 1 point (B)
let suci = conceal(&sub, Scheme::ProfileA, &RoutingIndicator::default(), Some(&key), &mut OsRng)?;
let wire = suci.to_lv_e()?;                                                        // 5GS mobile identity, TS 24.501 9.11.3.4
let text = suci.to_string();                                                       // suci-0-274-012-0-1-1-<hex>
let back = deconceal(&suci, Some(&home_private_key))?;                              // MAC checked first; == sub
```

```rust
// NAS protection check (what the verification tool does for a pcap)
use sec_nas::{Connection, Generation, protect::unprotect};
let u = unprotect(Generation::Nr, &keys, Connection::ThreeGpp, Direction::Uplink, last_accepted, &pdu)?;   // COUNT estimated, MAC verified, deciphered
let plain = u.plain;                                                         // u.count is the new largest accepted COUNT
// or keep both COUNTs in an Endpoint (Role::Ue / Role::Network): endpoint.send(..), endpoint.receive(..), send_initial / receive_initial
```

---

## The verification tool

`onwai-sec` runs any derivation with explicit inputs and shows the intermediate string, so you can find *which input* differs from another implementation.
It is modelled on the LTE security calculator at <https://fabricioapps.blogspot.com/2012/05/lte-security.html> (one tab per Annex A function, the Annex B
algorithms, KASME from CK/IK/AUTN/SN id, NAS decryption of a capture) and extends it to 5G and non-3GPP access.

```
$ onwai-sec kdf --key <hex> --fc 0x6d --p <supi-hex> --p 0000          # raw TS 33.220 KDF
$ onwai-sec milenage --k <hex> --opc <hex> --rand <hex> --sqn <hex> --amf 8000
$ onwai-sec tuak --k <hex> --top <hex> --rand <hex> --sqn <hex> --amf 8000 [--res-bits 64 --iterations 1]
$ onwai-sec aka vector|autn|auts|resync --alg milenage|tuak --k <hex> --opc <hex> --rand <hex> ...   # AuC and USIM sides of TS 33.102 §6.3
$ onwai-sec eps kasme --ck <hex> --ik <hex> --plmn 00101 --sqn-xor-ak <hex> --explain      # or --autn <hex>
$ onwai-sec eps kenb|nh|kenb-star|alg-key|nas-keys|as-keys|ck-ik|nas-token|kasme-mapped|secondary-key|iops-kn ...   # TS 33.401 Annex A
$ onwai-sec 5g kausf|res-star|hres-star|kseaf|kamf|nas-keys|as-keys|access-key|nh|kng-ran-star|kamf-prime|kamf-from-kasme|ksn|sor-mac-*|upu-mac-*|tnap-key|kiab ...   # TS 33.501 Annex A; --plmn 00101 builds the SNN
$ onwai-sec n3gpp keys|ike-auth|aun3-pmk|eap5g ...                                     # see the n3gpp lines below
$ onwai-sec akma anchor|kaf|akid ...                                              # TS 33.535: KAKMA, A-TID, A-KID, KAF
$ onwai-sec eap keys --ck <hex> --ik <hex> --autn <hex> --network-name WLAN --identity <text>     # 4G: CK', IK', K_encr, K_aut, K_re, MSK, EMSK, WLCP key
$ onwai-sec eap keys --ck <hex> --ik <hex> --autn <hex> --plmn 00101 --supi <imsi|nai>          # 5G: network name = SNN, identity = SUPI (Annex F.3), KAUSF, KSEAF
$ onwai-sec eap run --k <hex> --opc <hex> --rand <hex> --sqn <hex> --plmn 00101 --supi <imsi>   # whole exchange, packets and both sides' keys
$ onwai-sec eap decode --packet <hex> --k-aut <hex>                                              # parse an EAP-AKA' packet and check AT_MAC
$ onwai-sec eap kausf|wlcp-key|emergency-msk ...                                                # KAUSF from any EMSK (EAP-TLS too), TS 33.402 A.3 / A.4
$ onwai-sec mobility n2 --kamf <hex> --ul-count 10 --dl-count 20 --chain-ul-count 3 --mode unchanged|rekey|horizontal --pci 7 --arfcn 632628   # source AMF, target AMF, RAN and UE side by side
$ onwai-sec mobility register|to-eps|to-5g|container ...                                       # registration update, 5G<->EPS mapping, NAS transparent containers with MAC check
$ onwai-sec n3gpp keys --kamf <hex> --access untrusted|trusted|n5cw|wireline|aun3 --ul-count 5          # KN3IWF / KTNGF + KTIPSec, KTNAP, KFT / KTWIF / KWAGF
$ onwai-sec n3gpp ike-auth --secret <KN3IWF|KTIPSec|MSK> --real-message <hex> --peer-nonce <hex> --sk-p <hex> --id-body <hex> --expect <hex>
$ onwai-sec suci conceal --scheme a --plmn 274012 --msin 001002086 --hn-key-id 1 --hn-public <hex>   # --explain shows Z, EK, ICB, MK, ciphertext, tag
$ onwai-sec suci deconceal --suci suci-0-274-012-0-1-1-<hex> --hn-private <hex>                       # also --mobile-identity <hex>, --lv-e <hex>, NAI form (+ --mnc-len)
$ onwai-sec suci decode|keygen|x963 ...                                                              # fields of a SUCI, home key pairs, the X9.63 KDF alone
$ onwai-sec cipher --alg nea2 --key <hex> --count 1 --bearer 1 --dir ul --data <hex>
$ onwai-sec mac    --alg nia2 --key <hex> --count 1 --bearer 1 --dir ul --data <hex>
$ onwai-sec nas decode --gen 5g --pdu <hex>                                        # security header, MAC, SN; message name for plain 5GMM/5GSM; optional IEs of a plain initial message (4.4.6)
$ onwai-sec nas decrypt --gen 4g|5g --knas-int <hex> --knas-enc <hex> --int-alg 2 --enc-alg 2 --dir ul --pdu <hex> [--overflow N | --search-overflow N]   # checks the MAC, deciphers
$ onwai-sec nas protect --gen 4g|5g --knas-int <hex> --knas-enc <hex> --dir dl --plain <hex> --count 0 --header-type 2 [--container]   # --container: 5G UL initial message with a ciphered NAS message container (TS 24.501 4.4.6)
$ onwai-sec chain --gen 4g|5g --k <hex> --opc <hex> --rand <hex> --sqn <hex> --amf 8000 --plmn 00101
$ onwai-sec pcap nas --in trace.pcapng --keys keys.toml --out trace.decrypted.pcap   # 5G (NGAP); 4G planned
$ onwai-sec selftest [--suite NAME] [--list]                               # every committed spec / oracle vector as a conformance table; exit code 1 on any failure
```

All commands accept `--json`. The **web calculator** (`crates/sec-web`) offers the same functions as tabs (one per Annex A derivation, algorithms,
Milenage, chain, SUCI, NAS); it is a static page that runs entirely in your browser from WebAssembly, so keys never leave your machine.
`pcap nas` never modifies the input file; it writes a patched copy (SCTP checksums recomputed) that Wireshark can decode.

---

## Where the rules come from

| Source | What this repo takes from it |
|---|---|
| TS 33.501 (Rel-20, k30) | 5G primary authentication, key hierarchy, Annex A KDFs, Annex C SUCI, Annex D algorithms, §7/7A/7B non-3GPP access, Annex F EAP-AKA' profile |
| TS 33.401, 33.402 | 4G key hierarchy and KDFs, EEA/EIA, CK'/IK' (shared with 5G), non-3GPP EPS keys |
| TS 33.220 | the KDF (HMAC-SHA-256 over `FC‖P0‖L0‖…`), NAI encoding |
| TS 33.102, TS 35.205-208, 35.231-233 | AKA, AUTN/SQN/AUTS, Milenage, TUAK |
| ETSI SAGE: SNOW 3G / UEA2 / UIA2 and ZUC / 128-EEA3 / 128-EIA3, Documents 1-3 *(in the local folder as `SAGE-*.pdf`; TS 35.215-217 / 35.221-223 only point to them)* | SNOW 3G and ZUC algorithms and test data |
| TS 24.501 | 5GS NAS security header, SN name, ngKSI, ABBA |
| TS 24.301 | EPS NAS security header and header types |
| TS 24.502 §9.3.2 | the EAP-5G envelope |
| TS 23.003 §2.2B, §28.7.3, §28.15.5, §28.16.5 | the SUCI NAI form |
| TS 24.302 §8.1.1 | the access network identity |
| TS 23.003 §2.2, §28.7.2, §28.15, §28.16 | SUPI text forms |
| TS 29.503 *(not in the spec folder)* | `suci-0-…` text: **verify** |
| RFC 5448/9048/4187/3748, 7296, 7748; SECG SEC 1/2 | EAP-AKA', IKEv2 AUTH, X25519, ECIES |

---

## Building and testing

```
cargo test --workspace --all-features
cargo run -p sec-tool -- selftest
cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```
The toolchain is pinned to Rust 1.100.0 (`rust-toolchain.toml`). The vectors in `vectors/` come from the specifications and from independent oracle scripts in
`tools/`; they are committed, so tests need no Python.

---

## Security notes

No key material in logs or `Debug` output; keys zeroize on drop; secret comparisons are constant time. NEA0/NIA0 (EEA0/EIA0) provide no protection and are for the cases the
specifications allow (unauthenticated emergency sessions). SNOW 3G and ZUC use table lookups and are not constant time; this is documented and acceptable for keystream generation (see `docs/security.md`).
**This is verification and integration tooling; it has not been audited. Do not use the CLI with production long-term keys on shared machines.**

---

## Implementation checklist

- [x] 0 specs downloaded, scaffold, CI (TS 35.215-217 / 35.221-223 turned out to be stubs, see `docs/specs.md`)
- [x] 1 sec-core: KDF and types (`onwai-sec kdf`)
- [x] 2 Milenage (`onwai-sec milenage`; all 20 test sets of TS 35.207/35.208)
- [x] 3 AUTN, USIM side, AUTS, TUAK (`onwai-sec tuak`, `onwai-sec aka`; all 6 Keccak and 6 TUAK sets of TS 35.233)
- [x] 4 EEA/NEA, EIA/NIA 0-3: algorithms 0 (null), 1 (SNOW 3G), 2 (AES CTR/CMAC) and 3 (ZUC), bit-exact on the 6 EEA2, 8 EIA2 and 7 EIA1 sets of TS 33.401 Annex C and on all implementors' test sets of the ETSI SAGE documents (SNOW 3G keystream incl. the 2500-word table-coverage set, UEA2, UIA2 incl. the 16448-bit set, ZUC incl. the 2000-word set, 128-EEA3, 128-EIA3); `sec_ciphers::sage` exposes the SAGE-level entry points (free FRESH for UIA2, raw keystream). SNOW 3G and ZUC are written from the SAGE documents (never from memory); an independent Python oracle (`tools/gen_snow_zuc_vectors.py`, first reproduces the SAGE sets) agrees on 80 random cases; `onwai-sec cipher`, `onwai-sec mac` (`--explain` shows K0..K3, IVs, z1..z5 / the ZUC IV); S-box tables generated from the document text by `tools/extract_sage_tables.py`. Found in the documents: the printed example `MULx(0x69, 0x1B) = 0xC2` contradicts the rule (0xD2), and UEA2 set 5's printed plaintext is a digit short (see `docs/specs.md`). Table lookups are not constant time
- [x] 5 4G: sec-eps (all of TS 33.401 Annex A with an independent Python oracle, 123 vectors; HSS/MME/UE roles, NH/NCC chain; `onwai-sec eps *`, `onwai-sec chain --gen 4g`). Not in this step: CK'/IK' for non-3GPP access (step 8, TS 33.402) and the use of the keys with SNOW 3G or ZUC (they work since step 4 was completed)
- [x] 6 5G: Annex A and hierarchy (all of TS 33.501 A.2-A.23 incl. the N3GPP keys, SNN of TS 24.501 9.12.1, AMF/UE key chain with NH/NCC; independent Python oracle with 271 vectors in `vectors/5gs.json`; `onwai-sec 5g *`). 5G AKA procedures are step 7, EAP-AKA' step 8
- [x] 7 5G AKA (`sec_5gs::aka5g`: Arpf, Ausf + PendingConfirmation, Seaf, Ue, `decide`; sync-failure recovery; RES*/HXRES*/KAUSF/KSEAF/KAMF of a Milenage chain equal the independent oracle; `onwai-sec chain --gen 5g`, `examples/full_5g_aka.rs`)
- [x] 8 EAP-AKA' (4G and 5G): `sec_eps::eap` (EAP/AT_* codec, AT_MAC over the raw packet, AT_CHECKCODE), `sec_eps::eap_aka_prime` (PRF', MK split, AV', `Server` and `Peer` with AT_KDF negotiation, AUTN reject, sync failure, client error), `sec_eps::non3gpp` (WLCP key A.3, emergency MSK A.4), `sec_5gs::eap_aka_prime` (SNN, SUPI identity, KAUSF = EMSK[0..256], `EapAusf`, `EapUe`); RFC 5448 Appendix C (4 cases) and an independent oracle (8 cases, exact packets) pass; `onwai-sec eap *`. Not implemented: fast re-authentication, pseudonyms, AKA-Identity round, protected result indications
- [x] 9 SUCI: `sec-suci` (null scheme; ECIES profiles A (X25519) and B (secp256r1, compressed ephemeral key) with the X9.63 KDF, `EK ‖ ICB ‖ MK` split, AES-128-CTR with a 32-bit counter, 8-octet HMAC tag; SUCI as binary 5GS mobile identity (TS 24.501 9.11.3.4), `suci-0-…` text and NAI form; MAC checked before deciphering; low-order X25519 and off-curve points rejected). All six sets of TS 33.501 C.4 (`vectors/suci_spec.json`, copied by `tools/extract_suci_vectors.py`) reproduce every listed intermediate value; an independent Python oracle (`tools/gen_suci_vectors.py`, 42 cases) agrees on all encodings; `onwai-sec suci conceal|deconceal|decode|keygen|x963`. **verify**: the `suci-0-…` text (TS 29.503 is not local). The NAI form follows TS 23.003 (no `hnkey` for the null scheme; GLI is type 2 and GCI type 3, the reverse of the binary identity; SNPN realms carry the NID, which the binary identity does not; anonymous SUCIs may have an empty username); the NAI form of an IMSI-based SUCI pads the MNC to three digits, so decoding it needs `--mnc-len` for a 2-digit MNC. Proprietary schemes (0xC-0xF) are carried opaquely, not processed; the 3000-octet limit for them is not enforced
- [x] 10 mobility, interworking, SoR/UPU, KIAB. The Annex A functions (A.10-A.21, A.23) were done in step 6; this step is the procedure layer: `sec_5gs::nas_container` (Intra N1 mode, S1 mode to N1 mode and N1 mode to S1 mode containers with the 32-bit NAS MAC at COUNT 2^32-1, TS 24.501 octet layouts), `handover` (N2 handover: source AMF in three key-handling modes, target AMF container and `{NH, NCC}`, UE verification and KNG-RAN*; mobility registration update and key refresh with horizontal KAMF'), `interworking` (clause 8.6 mapping both ways, 5GS to EPS handover with KeNB and `{NH, NCC = 2}`, DL COUNT estimation from 8 LSB, EPS to 5GS handover with temporary KgNB and container), `sor_upu` (AUSF and UE roles with CounterSoR / CounterUPU: start values, increment, freshness, exhaustion), `iab` (KIAB from KgNB / S-KgNB / KSN, CU-CP / CU-UP). An independent Python oracle (`tools/gen_mobility_vectors.py`, 27 scenarios) agrees value for value for all roles; a failed container MAC leaves the UE state untouched; `onwai-sec mobility n2|register|to-eps|to-5g|container`. **verify**: the EPS NAS COUNTs of a mapped context are the 5G COUNTs used in the derivation (8.6.1 does not say whether before or after the AMF's increment); the AMF increments the downlink COUNT of the target context after creating the container, the UE sets both COUNTs to 0 on a new KAMF (6.9.2.3.3, 6.9.2.3.4). The SoR / UPU transparent containers were added later (`sec_5gs::ue_containers`, `onwai-sec sor-upu`: header bits, MAC and counter octets, PLMN ID and access technology list checks, the UE parameters update data sets; the SOR additional parameters were decoded later in `sec_5gs::sor_additional`: octet `o`, the SOR-CMCI rules, the SNPN identities of the SOR-SNPN-SI and the framing of the SOR-SNPN-SI-LS; the SNPN info entries (time and location validity) and the GIN lists stay octets, and `sor-upu sor-decode` prints the fields). Not implemented: the 6.9.5 concurrency rules (they constrain message ordering, not keys), the CIoT and dual connectivity procedures beyond the A.16 / KSN derivation of step 6
- [x] 11 non-3GPP access (`docs/n3gpp.md`): `sec_5gs::n3gpp` ties A.9 / A.22 to the access types (untrusted KN3IWF as IKEv2 MSK; trusted KTNGF with KTIPSec, KTNAP = PMK, KFT; N5CW KTWIF at COUNT 0; wireline KWAGF; AUN3 with and without the 5G key hierarchy, PMK from the MSK; the COUNT rule for the first non-3GPP message), `n3gpp::ikev2` (the IKEv2 AUTH value of RFC 7296 2.15 for PRF_HMAC_SHA1/256/384/512 from KN3IWF, KTIPSec or an MSK), `n3gpp::eap5g` (envelope only). Independent oracle `tools/gen_n3gpp_vectors.py` (33 cases); `onwai-sec n3gpp keys|ike-auth|aun3-pmk|eap5g`. The IKEv2 AUTH formulas were checked against RFC 7296 (not vendored) and the EAP-5G envelope was checked against TS 24.502 9.3.2 on 2027-01-01. Not done: the coding of the EAP-5G AN-parameters and NAS-PDU, Annex S (NSWO), the 802.11 key hierarchy below KFT
- [x] 12 sec-nas: `header` (5GS layout of TS 24.501 9.1.1 and EPS layout, security header types 1-4, for EPS also 5 partially ciphered, 11 EMM TRANSPORT and the SERVICE REQUEST short form 12-15), `count` (24-bit NAS COUNT, receiver estimation so that each COUNT is accepted once, wrap rule), `protect` (cipher first, then MAC over `SN || message`; COUNT, BEARER = connection id or 0 for EPS, DIRECTION; `Endpoint` for the UE or network side with both COUNTs, 5G-IA0 may wrap, a failed receive changes nothing), `names` (all 5GMM and 5GSM message type names of TS 24.501 Tables 9.7.1 / 9.7.2). Independent Python oracle (`tools/gen_nas_vectors.py`, 192 protect cases + 8 service requests; algorithms 1 and 3 come from `tools/gen_snow_zuc_vectors.py`) for both generations, both connections, both directions, all four header types and NIA/NEA 0, 1, 2 and 3; `onwai-sec nas decode|decrypt|protect` (`decrypt --search-overflow` finds the overflow counter from the MAC). The EPS layout was checked against TS 24.301 on 2026-12-30, with header types 5 and 11 tested against `tools/gen_nas_eps_vectors.py`; PD 0x7, EPD 0x7E / 0x2E and the unknown IEI lengths were checked against TS 24.007 on 2027-01-01; SNOW 3G and ZUC (algorithms 1 and 3) work like AES. The initial NAS messages of a valid context were added later (`sec_nas::initial`: the cleartext IE lists of TS 24.501 4.4.6 for REGISTRATION REQUEST, DEREGISTRATION REQUEST and SERVICE REQUEST, `wrap` / `open` of the NAS message container, `Endpoint::send_initial` / `receive_initial`, `nas protect --container`, `nas decrypt` and `pcap nas` decipher the container; the NEA2 container value is checked against Python `cryptography`). `sec_nas::acceptance` answers which plain 5GMM messages the UE (4.4.4.2) and the AMF (4.4.4.3) process before the secure exchange is established, and which the AMF processes despite a failed MAC (`pcap nas` uses it to flag plain messages after the secure exchange). Not done: the initial message without a security context (inside the SECURITY MODE COMPLETE), the 5GS CONTROL PLANE SERVICE REQUEST and its CIoT small data container
- [x] 13 onwai-sec CLI complete, selftest: `sec_tool::selftest` (a library target, reused by the web page in step 14) runs 13 suites at that step (17 now) over the embedded `vectors/*.json` (KDF, Milenage, TUAK, EEA2/EIA2, TS 33.401 and 33.501 Annex A, EAP-AKA' RFC data and oracle, SUCI C.4 and oracle, mobility, non-3GPP, NAS; later AKMA, the foreign capture, SAGE data, SNOW 3G / ZUC oracle): 967 checks pass (after SNOW 3G and ZUC were added, the 7 EIA1 sets of Annex C that were reported as **skipped** run too); a mismatch or a panic is a failed check with exit code 1; `--suite`, `--list`, `--explain`, `--json` (counts per suite); CI runs it. `--explain` was added to `mobility`, `nas` and `n3gpp keys` (S strings, counter block, MAC input). `docs/verification-tool.md` is the command reference. JSON output (`--json`) works for every command. Not done: the `pcap` command (step 15)
- [x] 14 web calculator (`crates/sec-web`): the CLI moved into the library (`sec_tool::cli::run`, `describe`), `sec-web` exports `run` / `describe` / `version` through wasm-bindgen (under `forbid(unsafe_code)`), `www/` holds the static page (tabs per command, forms generated from `describe()`, `--explain` and `--json`, example buttons from `examples.json`, the equivalent command line, the self-test), `build.sh` builds it, a Content-Security-Policy keeps it offline, SUCI randomness comes from `crypto.getRandomValues`. Tested natively (`cargo test -p sec-web`, every example is run) and in headless Chrome (`tools/web_smoke.py`: the self-test in the browser, the TS 33.501 C.4.3.1 SUCI, a fresh key pair, NAS MAC check, the error path); CI has a `web` job (wasm32 build, wasm-bindgen, Chrome smoke test). The module is 2.5 MB (no wasm-opt). Not done: publishing the page anywhere (it is only built)
- [x] 15 pcap NAS decryption for NGAP (feature `pcap-ngap`, `docs/verification-tool.md`): `sec_tool::pcap` reads and writes classic pcap and pcapng (untouched packets are byte-identical), walks link / IP / SCTP, reassembles fragments, finds every NAS-PDU of the NAS-carrying NGAP messages through ONWAI_ngap (pinned by rev), estimates the NAS COUNT per UE and direction, verifies the MAC, deciphers, and writes a **new** capture with plain NAS, re-encoded NGAP, fixed lengths, IPv4 checksum and recomputed SCTP CRC32c; `onwai-sec pcap nas --in --keys --out`. **Checked against another implementation**: all 7 protected NAS messages of a real UE-simulator / 5G-core capture verify (`crates/sec-tool/tests/data/5g_attach.pcap`), together with its AUTN, RES* and KAMF; `selftest --suite foreign-capture`. Synthetic captures cover COUNT overflow, bundled and fragmented chunks, retransmissions, pcapng and the NEA1/NIA1, NEA2/NIA2 and NEA3/NIA3 contexts. A plain NAS message seen after the SECURITY MODE COMPLETE verified is reported as `PlainAfterSecurity` (TS 24.501 4.4.4.2, 4.4.4.3; informational, not an error exit). Not done: S1AP (EPS) captures (needs an S1AP decoder and TS 36.413), NAS nested in other IEs, rewriting fragmented messages
- [x] 16 hardening, fuzzing, docs: **properties** (proptest) for the cipher involution and MAC sensitivity, NAS protect / unprotect and COUNT estimation, the EAP codec and AT_MAC, SUCI in every encoding with tamper detection, X9.63, capture files and the SCTP layers, and a corrupted-capture run through the whole `pcap nas` pipeline; **fuzz targets** `eap_parse`, `suci_parse`, `nas_parse`, `pcap_nas` (`fuzz/`, nightly; no crash in the runs done, see `docs/security.md`); **audit** (`docs/security.md`): one non-constant-time comparison fixed (EPS short MAC), RES* / XRES* made a redacted, constant-time, wiped type, every `derive(Debug)` type scanned for raw secret fields, no `unsafe`; **examples** (`full_4g_eps`, `full_5g_aka`, `handover_keys`, `suci_roundtrip`, `protect_nas`, run in CI); **docs**: `architecture.md`, `key-hierarchy-4g.md`, `key-hierarchy-5g.md`, `testing.md`, `security.md`. Not done: long fuzz campaigns (the CI does not fuzz), a formal constant-time check (dudect-style), memory-safety of stack copies of key arrays (documented limit)
- [x] 17 AKMA (TS 33.535, local): `sec_5gs::akma` (a module of `sec-5gs`, not a cargo feature: it is small and has no dependencies): KAKMA (A.2, FC 0x80), A-TID (A.3, FC 0x81), KAF (A.4, FC 0x82, `AF_ID = FQDN ‖ Ua* identifier` with the identifiers of TS 33.220 Annex H), the A-KID as the CBOR array of Annex D.3.5, the AUSF / UE derivation `derive_anchor` and an `Aanf` that keeps the latest context per SUPI (a new primary authentication replaces it, 6.1 NOTE 1a). Independent oracle `tools/gen_akma_vectors.py` (30 + 10 cases, CBOR checked against RFC 8949 examples); `onwai-sec akma anchor|kaf|akid`; selftest suite `akma`; page tab. **verify**: the specification states no truncation, so all three outputs are the whole 256-bit KDF output (the A-TID as 32 octets); the textual NAI form of the A-KID is not defined in the local documents and is not implemented. Not covered: KAF lifetimes, the NEF path, roaming checks, the Ua* protocols (TLS PSK, OSCORE, DTLS)

License: Apache-2.0.
