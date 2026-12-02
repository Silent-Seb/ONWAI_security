# ONWAI_security — notes for Claude Code

Rust library for the 3GPP 4G/5G authentication and key management (TS 33.501, 33.401, 33.402, 33.102, TS 35) plus the `onwai-sec` verification tool.
**Read `README.md` first**: scope, crate layout, planned API and the step checklist (keep it ticked). `docs/specs.md` says which specs are local.

## Rules of the repo
- **Commit after every step** of the README checklist (same habit as ONWAI_sctp). Do not push unless asked.
- Every crate is `#![forbid(unsafe_code)]` (workspace lint `unsafe_code = "forbid"`). No logging or `Debug` of key material; key types zeroize on drop and compare
  in constant time (`subtle`). Never print keys in test failure messages beyond what a known-answer vector needs.
- Primitives (SHA-256, HMAC, AES, CMAC, X25519, P-256) come from RustCrypto crates. All 3GPP logic, Milenage, TUAK, the X9.63 KDF, SNOW 3G and ZUC are our own code
  written from the specifications. Do not copy or translate other 5G/4G core implementations and do not name other 5G core projects in code, docs or commits
  (say "other public traces" if needed).
- The specs live in `/home/sebastian/workspace/specs/TS_spec/` and are **not vendored**. Convert with a small `python3 -I` script (docx → text) into the git-ignored
  `/specs-text/` or the session scratchpad; never commit extracted spec text. Rules from documents that are not local (TS 24.301, 24.502, 24.302, 23.003, RFCs)
  are marked **verify** in code docs and in the README.
- **TS 35.215-217 and 35.221-223 are stubs** (they only point to ETSI SAGE documents). SNOW 3G and ZUC in `sec-ciphers` are written from the SAGE documents in the spec
  folder (`SAGE-*.pdf`, listed in `docs/specs.md`), never from memory, and are tested with their Document 3 data (`vectors/sage.json`, `tools/extract_sage_vectors.py`) and by
  an independent oracle (`tools/gen_snow_zuc_vectors.py`). The S-box tables are generated from the document text (`tools/extract_sage_tables.py`); do not edit `tables.rs` by hand.
  TS 33.401 Annex C has test data for EEA2, EIA2 and EIA1 only.
- Known-answer vectors: committed JSON in `vectors/`, one source for unit tests, `onwai-sec selftest` and the web page. Vectors from the specs are copied by hand/script
  with the clause reference; vectors from an independent oracle (`tools/*.py`, Python stdlib or `cryptography`, sharing no code with the Rust) say so in the file. Tests need no Python.
- Each new derivation gets: the function with a doc comment quoting the clause and FC value, a typed input/output, a unit test with an independent expectation,
  a `onwai-sec` subcommand with `--explain` (prints `S = FC‖P0‖L0‖…` and the key), and an entry in `vectors/`.
- KDF facts: `HMAC-SHA-256(Key, FC‖P0‖L0‖P1‖L1…)`, L = 2 octets; truncation rules differ per function (least significant bits for RES*, HRES*, MACs and algorithm keys;
  CK'/IK' are the most/least significant 128 bits of the 256-bit output). Check each clause, do not generalise.
- Before each commit: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`,
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`. The host has 30 GB / 14 cores, so no `-j2`.
- CI (`.github/workflows/ci.yml`): `permissions: contents: read`, third-party actions pinned to a commit hash (look up with `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`).
- `sec-nas` and `pcap nas` never modify input files; pcap output is a new file with SCTP CRC32c recomputed. `pcap nas` for NGAP uses ONWAI_ngap as a git dependency pinned by `rev`
  behind a cargo feature (same convention as ONWAI_sctp).
- Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
