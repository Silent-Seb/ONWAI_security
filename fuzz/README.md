# Coverage-guided fuzzing of the parsers

Needs a nightly toolchain and `cargo-fuzz` (neither is part of the pinned stable toolchain):

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
```

Seed the corpora from the committed vectors and the real capture, then run a target from the repository root:

```sh
python3 -I fuzz/seed.py
cargo +nightly fuzz run eap_parse   -- -max_total_time=300
cargo +nightly fuzz run suci_parse  -- -max_total_time=300
cargo +nightly fuzz run nas_parse   -- -max_total_time=300
cargo +nightly fuzz run pcap_nas    -- -max_total_time=300
cargo +nightly fuzz run container_parse -- -max_total_time=300
```

| target | what it checks |
|---|---|
| `eap_parse` | `Eap::parse` never panics; accepted packets are a fixed point of encode / parse; the AT_MAC functions never panic |
| `suci_parse` | the binary, LV-E, `suci-0-` and NAI parsers and de-concealment never panic; accepted SUCIs re-encode and parse back |
| `nas_parse` | the header parsers, `unprotect` (both generations and directions, all four algorithms), the EPS SERVICE REQUEST check never panic |
| `container_parse` | the SOR and UE parameters update transparent container parsers (both directions) never panic; accepted containers re-encode and parse back unchanged |
| `pcap_nas` | the capture reader, the SCTP walk, NGAP decoding, NAS verification and packet rewriting never panic on arbitrary files, and the rewritten capture reads back |

A crash is saved in `fuzz/artifacts/`; reproduce it with `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`, fix the parser and
add the input as a unit test. Do not weaken the property. The fuzz crate has its own workspace, so `cargo test --workspace` never builds it.
