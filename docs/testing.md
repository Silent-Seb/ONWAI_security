# How this repository is tested

| layer | what | where | run |
|---|---|---|---|
| unit tests | one function, a hand-built expectation (S strings written out octet by octet, layouts of containers, header bits) | `src/**` and `tests/rules.rs` of each crate | `cargo test --workspace` |
| **spec vectors** | test data copied from a specification: TS 35.207 / 35.208 (Milenage), TS 35.233 (TUAK), TS 33.401 Annex C (EEA2, EIA2, EIA1), ETSI SAGE Document 3 (SNOW 3G, UEA2, UIA2, ZUC, 128-EEA3, 128-EIA3), TS 33.501 C.4 (SUCI), RFC 5448 Appendix C | `vectors/*.json` made by `tools/extract_*.py` | same |
| **independent oracles** | a second implementation written from the specification text in Python, sharing no code with the Rust; it produces the vectors (all KDFs of TS 33.401 and 33.501, EAP-AKA' packets, SUCI, mobility scenarios, non-3GPP keys, IKEv2 AUTH, NAS protection, SNOW 3G / ZUC on random lengths, which first reproduces every SAGE test set) | `tools/gen_*.py` → `vectors/*.json` | `python3 -I tools/gen_<x>_vectors.py` (the files are committed; Python is never needed to test) |
| **foreign implementation** | a real N2 capture from a UE simulator and a 5G core: its AUTN, RES*, KAMF, NAS keys and 7 NAS MACs verify | `crates/sec-tool/tests/data/5g_attach.pcap`, `tests/pcap_cli.rs` | `cargo test -p sec-tool --features pcap-ngap` |
| cross-role tests | UE and network derive identical keys; changing the serving network or a COUNT changes every key | `tests/*.rs` of `sec-eps`, `sec-5gs` | `cargo test` |
| negative tests | each "shall reject": bad MAC, truncated or over-long input, wrong network name, replay, flipped bit anywhere | everywhere | `cargo test` |
| **properties** (proptest) | round trips (SUCI in every encoding, NAS protect / unprotect, EAP codec, capture files), cipher involution, MAC sensitivity, COUNT estimate minimality, parsers never panic on arbitrary or mutated input, the whole pcap pipeline on corrupted captures | `crates/*/tests/properties.rs`, `crates/sec-tool/tests/pcap_properties.rs` | `cargo test` (set `PROPTEST_CASES=10000` for a long run) |
| **fuzzing** (libFuzzer) | the same invariants with coverage guidance on the EAP, SUCI, NAS and pcap parsers | `fuzz/` (own workspace, nightly) | `python3 -I fuzz/seed.py; cargo +nightly fuzz run <target>` |
| **self-test** | every committed vector through the public API, as a conformance table (skipped ≠ passed) | `sec_tool::selftest` | `onwai-sec selftest` |
| CLI tests | each subcommand end to end against the vectors; exit codes; `--explain` output | `crates/sec-tool/tests/*_cli.rs` | `cargo test` |
| browser | the wasm page in headless Chrome: self-test, SUCI C.4.3.1, random keys, NAS, errors | `tools/web_smoke.py` | `crates/sec-web/build.sh && python3 -I tools/web_smoke.py` |
| examples | complete runs of 4G AKA, 5G AKA, SUCI, NAS, handover | `crates/*/examples/` | `cargo run -p <crate> --example <name>` |

## What a vector means

A vector from a **specification** says "the standard says this". A vector from an **oracle** says "a second reading of the standard, by different code, says
this", which catches slips in either reading but not a misreading shared by both; the oracles are therefore written from the specification text only, and
where a clause leaves a choice open (for example the coding of an IMSI in A.17 of TS 33.401) the code marks the rule **verify** instead of pretending.
The capture is the only vector from software that neither of us wrote.

## Gates before every commit

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check
cargo run --release -p sec-tool --all-features -- selftest
```

CI (`.github/workflows/ci.yml`) runs these, the examples, and a `web` job that builds the wasm module and runs the browser smoke test.
