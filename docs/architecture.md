# Architecture

ONWAI_security is a library: pure functions and small structs, no sockets, no HTTP, no threads, no global state. The caller owns transport,
storage of SQNs and keys, and the decision which procedure runs when. The roles (HSS, MME, UE, ARPF, AUSF, SEAF, AMF, target AMF, N3IWF, …) exist as
structs so a test or simulator can run all sides in one process, but none of them keeps anything the caller did not hand over.

```
sec-core ◄─ sec-aka ◄──┐                                       sec-tool (library + binary `onwai-sec`) ◄─ sec-web (wasm)
         ◄─ sec-ciphers ◄─ sec-eps ◄─ sec-5gs ◄────────────────┘
         ◄─ sec-suci ─────────────────────────────┘             sec-nas ◄─ sec-tool
```

| crate | what it owns | built on |
|---|---|---|
| `sec-core` | secret byte types, the 3GPP KDF (TS 33.220 B.2.0), PLMN / SN id, hex, the `Rng` trait (`OsRng`, `DeterministicRng`) | RustCrypto `hmac sha2 subtle zeroize`, `getrandom` |
| `sec-aka` | Milenage, TUAK (Keccak-f[1600]), AuC vectors, AUTN, USIM-side checks, AUTS and re-synchronisation, SQN policies | `aes` |
| `sec-ciphers` | 128-EEA/NEA and 128-EIA/NIA 0-3 as one engine (0 null, 1 SNOW 3G, 2 AES, 3 ZUC; SNOW 3G and ZUC are written here from the ETSI SAGE documents) | `aes` |
| `sec-eps` | 4G: Annex A of TS 33.401, EPS AKA roles, the KeNB / NH chain, mobility and dual-connectivity keys, **EAP codec and EAP-AKA' (shared with 5G)**, TS 33.402 keys | `sec-aka sec-ciphers` |
| `sec-5gs` | 5G: Annex A of TS 33.501, 5G AKA roles, EAP-AKA' profile, handover and registration-update key handling, 5G↔EPS mapping, NAS containers, SoR / UPU protection, non-3GPP keys, IKEv2 AUTH, KIAB, AKMA; SOR additional parameters decoded in `sor_additional` | `sec-eps` |
| `sec-suci` | SUCI: null scheme, ECIES profiles A and B, X9.63 KDF, the three SUCI encodings | `x25519-dalek p256 aes ctr` |
| `sec-nas` | NAS security header, NAS COUNT, protect / unprotect for EPS and 5GS, initial messages with the NAS message container (TS 24.501 4.4.6), acceptance of plain 5GMM messages (4.4.4.2, 4.4.4.3) | `sec-ciphers` |
| `sec-tool` | the CLI as a library function (`cli::run`, `cli::describe`), the self-test, and (feature `pcap-ngap`) the pcap pipeline | all of the above, `clap` |
| `sec-web` | wasm-bindgen wrapper (`run`, `describe`, `version`) and the static page | `sec-tool` |

## Design rules

* **Everything cryptographic is in TS 33.xxx.** The 3GPP logic (key derivations, procedures, framing) is written here from the specifications; only the
  primitives (SHA-256, HMAC, AES, CMAC-free AES-CTR/CMAC building blocks, X25519, P-256) come from RustCrypto. SNOW 3G and ZUC are written here from the ETSI SAGE documents, never from memory.
* **Typed keys.** Each key of the hierarchy is its own type (`Kamf`, `Kausf`, `KnasInt`, …) made by `secret_newtype!`: zeroized on drop, constant-time `==`,
  redacted `Debug`, and an explicit `expose()` at every place the octets leave the type. One key cannot be passed where another is expected.
* **Every derivation has two functions**: `foo_input(…) -> KdfInput` (the exact string `S = FC ‖ P0 ‖ L0 ‖ …`, used by `--explain` and the tests) and
  `foo(…) -> Key`. The independent oracles compare *both*.
* **Procedures are values, not callbacks.** A handover is `SourceAmf::n2_handover → target_amf_n2 → ue_n2_handover`, each a function from inputs to
  outputs; on a failed check the UE function returns an error and the caller keeps its old state.
* **Rules from documents that are not in the local spec folder are marked "verify"** in doc comments and the README (TS 24.301, 24.502, 24.302, 23.003, RFCs).
* `#![forbid(unsafe_code)]` in every crate (also `sec-web`, whose wasm-bindgen glue compiles under it).

## One command, three front ends

`sec_tool::cli::run(args) -> Outcome {code, stdout, stderr}` is the whole command line. The binary `onwai-sec` prints it; `sec-web` calls it from JavaScript
(`run`), and builds its forms from `sec_tool::cli::describe()`, so a new subcommand appears in the browser with no page code. Selftest, examples
and the CI all use the same entry points.

## Where the data comes from

`vectors/*.json` are the single source of known-answer data. Tests read them from disk, `onwai-sec selftest` has them compiled in, the page runs the
same self-test. They are either copied from a specification (`tools/extract_*.py`) or produced by an independent Python implementation
(`tools/gen_*.py`) that shares no code with the Rust. See `docs/testing.md`.
