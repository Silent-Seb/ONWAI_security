# NOTICE

ONWAI_security
Copyright 2026 the ONWAI_security contributors. The code in this repository is licensed under the
Apache License, Version 2.0 (see [`LICENSE`](LICENSE)).

## Referenced material (not vendored, not copied)

This repository implements behaviour described in the documents below. None of their text is included here; they are
named so that readers can check the code against them.

- 3GPP TS 33.501 (Rel-20), TS 33.401, TS 33.402, TS 33.220, TS 33.102 (Rel-19), TS 33.535 (optional)
- 3GPP TS 35.205-35.208 (Milenage), TS 35.231-35.233 (TUAK)
- 3GPP TS 24.501 (5GS NAS); TS 24.301, TS 24.502, TS 24.302, TS 23.003 are **not in the local spec folder**, so rules taken
  from them are marked "verify" in code and docs
- ETSI SAGE specifications of SNOW 3G (UEA2/UIA2) and ZUC (EEA3/EIA3): TS 35.215-217 and TS 35.221-223 only point to them
  (see `docs/specs.md`); the algorithms in `sec-ciphers` are written from them and are tested with their implementors' test data
- IETF RFC 5448, 9048, 4187, 3748, 7296, 7748, 5216, 9190; SECG SEC 1 and SEC 2; FIPS 197, NIST SP 800-38A/38B

> © 2026, 3GPP Organizational Partners (ARIB, ATIS, CCSA, ETSI, TSDSI, TTA, TTC). All rights reserved. IETF documents are
> © IETF Trust.

Those documents are not covered by this repository's Apache-2.0 licence. Where this repository and a specification
disagree, the specification wins.

## Test capture

`crates/sec-tool/tests/data/5g_attach.pcap` is a capture of one UE registration and PDU session set-up on the N2 interface of a lab network
(a UE and gNB simulator and a 5G core AMF; PLMN 999/70, test subscriber), taken 2025-02-12. It is the same file the sibling repository ONWAI_ngap
publishes, with the owner's agreement; the AMF name in it was replaced by text of the same length and the SCTP checksum of that packet recomputed,
and nothing else was changed. It is used to check this repository against foreign implementations (`onwai-sec selftest --suite foreign-capture`,
`crates/sec-tool/tests/pcap_cli.rs`). The subscriber credentials used with it are the well-known default test values of public simulators.
