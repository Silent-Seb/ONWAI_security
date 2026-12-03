# Security notes and the hardening audit (step 16)

**This is verification and integration tooling; it has not been independently audited.** Do not use the CLI or the page with production long-term
keys on shared machines or untrusted pages.

## What the code guarantees

| property | how | checked by |
|---|---|---|
| no `unsafe` | `#![forbid(unsafe_code)]` in every crate, workspace lint `unsafe_code = "forbid"` (also `sec-web`) | the compiler; `grep -rn unsafe crates/*/src` shows only the lint names |
| keys never print | `secret_newtype!` and `Secret<N>`: `Debug` prints `Name(****)`; structs that hold keys print `****` or derive `Debug` only over such types | tests `debug_output_never_contains_key_material` (SUCI), redaction tests in every crate, a scan of every `derive(Debug)` type for raw byte fields (below) |
| secrets compared in constant time | `subtle::ConstantTimeEq` for every MAC, RES, XRES*, HXRES*, AUTN MAC, AUT-S, EAP AT_MAC, SoR / UPU MAC, IKEv2 AUTH, NAS MAC, ECIES tag; `==` on secret types is constant time | grep of all comparisons (below) |
| keys wiped on drop | `Secret<N>` and `sensitive_bytes!` zeroize in `Drop`; intermediates are `Zeroizing`; the RustCrypto `aes` / `x25519-dalek` / `p256` types are built with their zeroize support | code review |
| MAC before decipher | ECIES de-concealment, NAS (`unprotect`), EAP, SoR / UPU verify first | tests that flipped bits are rejected |
| no panic on input | every parser returns an error; properties and fuzz targets throw arbitrary and mutated bytes at them | `tests/properties.rs`, `fuzz/` |
| bounded work | lengths are checked against the available octets before allocation; EAP attributes ≤ 1020 octets; pcap records and pcapng blocks must fit the file | the same |
| randomness | only SUCI ephemeral keys (and keygen) draw random numbers, from the operating system (`getrandom`; `crypto.getRandomValues` in the browser); the deterministic generator is for tests and says so | review |

## Audit of this step (2026-12-02)

* **Comparisons.** Every comparison of a MAC or response in library code goes through `ConstantTimeEq`. One exception was found and fixed: the 16-bit short MAC of the EPS
  SERVICE REQUEST in `sec-nas` was compared with `!=`.
* **`Debug` of sensitive values.** A scan of every type deriving `Debug` found no raw secret byte fields. `ResStar` (RES* / XRES*) was the one *value* type that printed its octets
  and compared with `==`; the XRES* held by the AUSF lets anyone answer a challenge, so it is now a `sensitive_bytes!` type (redacted `Debug`, constant-time equality, wiped on drop).
  RAND, AUTN, HRES*, HXRES* and the SoR / UPU MACs stay `public_bytes!` (they travel in the clear).
* **Copies of key material.** Rust moves and copies arrays freely; a key that was derived into a `[u8; N]` and passed by value leaves copies on the stack that `Drop` cannot reach. The
  types wipe *their own* storage; the language gives no stronger guarantee, and the code does not pretend to. Do not rely on this library to protect keys against an attacker who can read
  the process memory.
* **Timing.** AES, HMAC, SHA-256, X25519 and P-256 are the RustCrypto implementations. The Keccak-f[1600] permutation of TUAK is written here with rotations and XORs only (no table
  lookups, no data-dependent branches). SNOW 3G and ZUC (written here from the ETSI SAGE documents) use table-lookup S-boxes (SR, SQ, ZUC S0/S1) and are **not constant time** with respect to the key;
  acceptable for bulk key streams, as in their reference programs, but not against a local attacker who can observe cache timing. The UIA2 polynomial multiplication uses masks, not branches on key stream bits. X9.63 and the key schedules work on public lengths.
* **Low-order points.** ECIES profile A rejects an all-zero X25519 shared secret (low-order public key) on both sides; profile B rejects off-curve and uncompressed ephemeral keys.
* **Unauthenticated fields.** The clear fields of a SUCI (routing indicator, key identifier, home network identifier) are not covered by the ECIES MAC (SharedInfo2 is empty, as Annex C
  fixes), so they can be changed in transit without failing de-concealment; a test documents this.
* **Nested NAS and replay.** The NAS COUNT estimate assumes at most one SQN wrap between two messages and each COUNT is accepted once; the `Endpoint` enforces both, the `pcap nas`
  tool deliberately retries a repeated COUNT (a NAS retransmission) and reports it.
* **Review passes after step 17 (2026-12-03).** A hostile-input test over every CLI command found an unbounded `suci x963 --len` (now capped). Encoders built from public
  fields silently wrapped a length: an EAP attribute over 1020 octets and a SUCI over 65535 octets are now refused when encoding (`Eap::encode`, `Suci::new`, `Suci::to_lv_e`).
  The boolean verification helpers (`check_res`, `check_hres_star`, the SoR / UPU MAC matchers, `ikev2::verify`, ...) are `#[must_use]`, so a dropped result is a compiler warning.
* **Dependencies.** `cargo deny` checks advisories, licences, duplicate bans and sources (the one git source is the sibling NGAP codec, pinned by revision).

## Fuzzing and properties

`fuzz/README.md` lists the five targets and how to run them; see `docs/testing.md` for the property tests. A 75-second libFuzzer run of each target on the committed seeds found no crash (`eap_parse` 4.3 M executions, `suci_parse` 122 k, `nas_parse` 3.1 M, `pcap_nas` 134 k; the SUCI and pcap targets
are slow because they do elliptic-curve work and walk a 27 kB capture per input). The later `container_parse` target (SOR / UPU containers and the SOR additional parameters) and the extended `nas_parse` (initial messages with a NAS message container) ran 45 s and 60 s without a crash. They are meant to be run for much longer (`-max_total_time=3600`) when a parser changes; CI does not fuzz.

## Out of scope

Side channels beyond constant-time comparison, fault injection, hardware key storage, protection of the process memory, TLS / IKEv2 / IPsec stacks (this repository derives keys and computes the IKEv2
AUTH value; it does not run the protocols).
