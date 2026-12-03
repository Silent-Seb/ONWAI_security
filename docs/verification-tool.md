# The verification tool `onwai-sec`

`cargo run -p sec-tool -- <command>` (or the installed binary `onwai-sec`). It runs any derivation, algorithm or procedure of the library with
explicit inputs and shows the intermediate values, so a mismatch with a core implementation, a UE or a trace can be traced to **one input**.

## Conventions (every command)

| | |
|---|---|
| inputs | hex for octet strings, decimal or `0x` hex for counters; a value that starts with `-` needs `--option=value` |
| `--json` | the result as one JSON object (`"title"` plus one member per field; `selftest` adds structured counts) |
| `--explain` | the intermediate values: the KDF input string `S = FC ‖ P0 ‖ L0 ‖ …` and the HMAC key, the counter block / MAC input of the NAS and cipher algorithms, the Milenage and TUAK internals, SUCI keys (Z, EK, ICB, MK), the IKEv2 signed octets. `aka` and `eap` print their intermediate values always |
| exit code | 0 success, 1 invalid input **or a failed check** (MAC mismatch, AUTN failure, failed self-test), 2 usage error |
| secrets | keys are printed only where the command's purpose is to show them (a derivation, `--explain`); they are never logged |

## Commands

| command | what it does | spec |
|---|---|---|
| `kdf` | the raw KDF: any key, FC and parameters | TS 33.220 B.2.0 |
| `milenage`, `tuak` | f1, f1*, f2-f5, f5*, OPc / TOPc, with `--explain` internals | TS 35.206, 35.231 |
| `aka vector\|autn\|auts\|resync` | AuC vector, USIM check of an AUTN, AUTS, re-synchronisation | TS 33.102 6.3 |
| `eps …` | every Annex A derivation of 4G: `kasme`, `kenb`, `nh`, `kenb-star`, `alg-key`, `nas-keys`, `as-keys`, `ck-ik`, `nas-token`, `kasme-mapped`, `secondary-key`, `iops-kn` | TS 33.401 A |
| `5g …` | every Annex A derivation of 5G: `kausf`, `ck-ik-prime`, `res-star`, `hres-star`, `kseaf`, `kamf`, `alg-key`, `nas-keys`, `as-keys`, `access-key` (KgNB, KN3IWF, KTNGF, KTWIF, KWAGF), `nh`, `kng-ran-star`, `kamf-prime`, `kamf-from-kasme`, `ksn`, `kasme-srvcc`, `sor-mac-iausf`, `sor-mac-iue`, `upu-mac-iausf`, `upu-mac-iue`, `tnap-key`, `kiab` | TS 33.501 A |
| `eap keys\|decode\|run\|kausf\|wlcp-key\|emergency-msk` | EAP-AKA': keys, packet decode with AT_MAC check, a whole exchange | RFC 5448, TS 33.402 A.2-A.4, 33.501 F |
| `akma anchor\|kaf\|akid` | AKMA: KAKMA, A-TID, A-KID (CBOR) from KAUSF and the SUPI, KAF per application function | TS 33.535 |
| `suci conceal\|deconceal\|decode\|keygen\|x963` | SUCI: null, profiles A and B; binary, `suci-0-…` and NAI forms | TS 33.501 C |
| `mobility n2\|register\|to-eps\|to-5g\|container` | handover and interworking key handling, NAS transparent containers with MAC check | TS 33.501 6.9, 8.x |
| `n3gpp keys\|ike-auth\|aun3-pmk\|eap5g` | non-3GPP access keys, the IKEv2 AUTH value | TS 33.501 7, 7A, 7B |
| `sor-upu sor-build\|sor-decode\|upu-build\|upu-decode` | the SOR and UE parameters update transparent containers (both directions) with SoR-MAC / UPU-MAC and the expected acknowledgement MAC | TS 24.501 9.11.3.51, 9.11.3.53A, TS 33.501 A.17-A.20 |
| `cipher`, `mac` | 128-EEA/NEA and 128-EIA/NIA 0-3 on any data (null, SNOW 3G, AES, ZUC; `--explain` shows the SNOW 3G / ZUC key words and IVs) | TS 33.401 B, 33.501 D |
| `nas decode\|decrypt\|protect` | security header, MAC check and deciphering of a NAS PDU, or building one | TS 24.501, 24.301, 33.501 6.4 |
| `chain --gen 4g\|5g` | K, OPc, RAND, SQN, AMF, PLMN to every key, network and UE side compared | TS 33.102, 33.401, 33.501 |
| `selftest` | every committed known-answer vector, as a conformance table | this repository |

`onwai-sec <command> --help` lists the options. `pcap nas` is built with `--features pcap-ngap` (next section).

## `selftest`

```
$ onwai-sec selftest
onwai-sec self-test: known-answer vectors through the public API
  kdf        45 pass                      TS 33.220 B.2.0 KDF …                       [oracle tools/gen_kdf_vectors.py]
  milenage   20 pass                      MILENAGE f1, f1*, f2-f5, f5*, OPc            [spec TS 35.207 / 35.208 test sets]
  ciphers    21 pass                      128-EEA2/NEA2, 128-EIA2/NIA2 (AES), 128-EIA1/NIA1 …  [spec TS 33.401 Annex C (= TS 33.501 D.4)]
  sage       29 pass                      SNOW 3G, UEA2, UIA2, ZUC, 128-EEA3, 128-EIA3 …       [spec ETSI SAGE Document 3 test data]
  snow-zuc   80 pass                      128-EEA1/EIA1, 128-EEA3/EIA3 on random inputs        [oracle tools/gen_snow_zuc_vectors.py]
  …
  total      967 pass, 0 fail, 0 skipped
```

* The vector files in `vectors/` are **embedded in the binary**, so the tool proves itself without the repository. CI runs it after the tests.
* Each suite is a vector file: **spec** (copied from a 3GPP test-data clause or an RFC appendix: TS 33.501 C.4, TS 33.401 Annex C, TS 35.207/208/233, RFC 5448 Appendix C) or **oracle**
  (produced by an independent implementation in `tools/*.py` that shares no code with the Rust; the file names the script).
* **Skipped** is not passed: a check that cannot run is listed as skipped. Nothing is skipped at present (the seven 128-EIA1 sets of TS 33.401 Annex C were until SNOW 3G existed).
* A failure is printed as `FAIL <suite>  <case>: <quantity>: got …, expected …`, the exit code is 1, and `--json` carries the counts per suite.
  A panic inside a check (a malformed vector) is a failed check, not a crash.
* `--suite NAME` (repeatable) runs some suites, `--list` shows them, `--explain` lists every case.

## `pcap nas`: NAS in a 5G N2 capture (feature `pcap-ngap`)

```
cargo run -p sec-tool --features pcap-ngap -- pcap nas --in trace.pcapng --keys keys.toml --out trace.plain.pcapng
```

It reads a classic pcap or pcapng (Ethernet, Linux cooked, raw IP), finds the SCTP DATA chunks with PPID 60, decodes the NGAP messages with
ONWAI_ngap (a git dependency pinned by revision, which is why the command is behind a feature and not in the WebAssembly build), takes every NAS-PDU
(InitialUEMessage, Uplink / DownlinkNASTransport, NASNonDeliveryIndication, InitialContextSetup, PDUSessionResource Setup / Modify / Release), checks the
NAS MAC and deciphers it with the keys of the file. With `--out` it writes a **new** file (never the input; an existing file needs `--force`) in which those
NAS-PDUs are the plain messages, with NGAP re-encoded, SCTP and IP lengths and the IPv4 checksum fixed and the SCTP CRC32c recomputed, so Wireshark
decodes them. Exit code 1 if any MAC fails; the report is printed anyway.

```toml
[[context]]                    # one table per security context; ran_ue_ngap_id / amf_ue_ngap_id are optional selectors
ran_ue_ngap_id = 1
kamf = "9ac6b961…"             # NAS keys are derived with the algorithms of the SECURITY MODE COMMAND in the capture

[[context]]
knas_int = "…32 hex digits…"   # or explicit keys (and int_alg / enc_alg, default 2)
knas_enc = "…"
```

* **COUNT**: estimated per UE and direction from the sequence number and the largest COUNT accepted; a message that does not verify is retried with the
  overflow of the largest accepted COUNT (a NAS retransmission). A SECURITY MODE COMMAND starts a new context: both COUNTs restart. At most one SQN wrap
  between two captured messages is assumed.
* **NAS message container**: an uplink REGISTRATION REQUEST, DEREGISTRATION REQUEST or SERVICE REQUEST of a valid context hides its non-cleartext IEs in
  a ciphered NAS message container (TS 24.501 4.4.6). Once its MAC verifies, the container is deciphered with the message's NAS COUNT and the **full
  inner message** is reported and written, so Wireshark shows the requested NSSAI and the rest (the report says "NAS message container deciphered").
* **Plain messages after security**: a plain NAS message that appears after the SECURITY MODE COMPLETE of that UE verified is reported as such (a receiver
  discards it, TS 24.501 4.4.4.2 / 4.4.4.3); it is informational and does not change the exit code.
* **Left unchanged and reported**: messages that fail their MAC, UEs without keys, plain messages, other NAS messages nested inside other IEs,
  fragmented SCTP messages (verified and reported, but not rewritten: re-fragmenting would change the TSNs), retransmitted DATA chunks, IP-fragmented
  and truncated packets.
* **Checked against another implementation**: `crates/sec-tool/tests/data/5g_attach.pcap` was captured between a UE simulator and a 5G core. With the
  KAMF derived from the subscriber's K and OPc (`onwai-sec chain --gen 5g`) all 7 protected NAS messages of it verify: our Milenage, the RES* the UE
  returned, KAMF, the NAS keys, NIA2, NEA2 and the COUNT handling agree with the other software. `onwai-sec selftest` has the `foreign-capture` suite for this.
  The only change to the capture is that the two node-name strings in the NG Setup messages (RAN node name and AMF name) were replaced by neutral ones of the same
  length and the SCTP CRC32c of every SCTP packet was recomputed (checked beforehand: the original checksums were all correct); the NAS and keys are untouched.

* Not covered: S1AP (EPS) captures, which need an S1AP decoder.

## Regenerating the vectors

All generators run with `python3 -I` and need only the standard library, plus the `cryptography` package for the ones that use AES, X25519 or P-256:

| file | script | needs |
|---|---|---|
| `kdf.json`, `eps.json`, `5gs.json` | `tools/gen_kdf_vectors.py`, `gen_eps_vectors.py`, `gen_5gs_vectors.py` | stdlib |
| `milenage.json`, `tuak.json`, `ciphers.json` | `tools/extract_*_vectors.py` | the spec folder |
| `eap_aka_prime_rfc.json` | `tools/extract_rfc5448_vectors.py` | the RFC text |
| `eap_aka_prime.json`, `mobility.json`, `n3gpp.json`, `nas.json`, `suci.json` | `tools/gen_*_vectors.py` | `cryptography` for AES / curves |
| `suci_spec.json` | `tools/extract_suci_vectors.py` | the spec folder |

The committed files are what the tests and `selftest` read; Python is never needed to build or test.

## Typical uses

```
# Why does my AMF's KAMF differ? Look at S and the key.
onwai-sec --explain 5g kamf --kseaf <hex> --supi 001010000000001 --abba 0000

# Is this NAS MAC right, and what was in the message? (overflow unknown: search it)
onwai-sec nas decrypt --gen 5g --knas-int <hex> --knas-enc <hex> --int-alg 2 --enc-alg 2 --dir ul --pdu <hex> --search-overflow 100

# A Registration Request that hides its NSSAI in a NAS message container (TS 24.501 4.4.6): decrypt shows the inner message
# when --knas-enc is given; `nas protect --container` builds such a message
onwai-sec nas decrypt --gen 5g --knas-int <hex> --knas-enc <hex> --int-alg 2 --enc-alg 2 --dir ul --pdu <hex>

# What does this SUCI hide?
onwai-sec suci decode --suci suci-0-001-01-0-1-1-<hex>
onwai-sec suci deconceal --suci … --hn-private <hex>

# Do handover keys agree between source AMF, RAN and UE?
onwai-sec mobility n2 --kamf <hex> --ul-count 10 --dl-count 20 --chain-ul-count 3 --mode horizontal --pci 7 --arfcn 632628
```

## The browser calculator (`crates/sec-web`)

The same tool, compiled to WebAssembly, as a static page: one tab per command, one form per subcommand, the output of `--explain`, a
"Fill example" button (specification data such as TS 33.501 C.4 and RFC 5448), the equivalent command line, and the self-test.

```
crates/sec-web/build.sh                              # builds crates/sec-web/www/pkg (needs the wasm32 target and wasm-bindgen-cli, see the script)
python3 -m http.server -d crates/sec-web/www 8000    # then open http://localhost:8000/
python3 -I tools/web_smoke.py                        # drives it in headless Chrome: self-test, SUCI C.4.3.1, random keys, NAS, error path
```

* **No duplicate logic.** The module exports three functions on JSON strings: `run(args)` is `sec_tool::cli::run`, `describe()` lists every command
  and option (the forms are generated from it, so they cannot drift from the CLI), `version()`. An example that stops working fails
  `cargo test -p sec-web` (every entry of `www/examples.json` is run).
* **Offline and private.** The page has a Content-Security-Policy with no network access beyond its own files; random numbers for SUCI
  concealment come from `crypto.getRandomValues`. Serve it from a local copy; do not paste production keys into a page you did not build.
* The module is about 2.5 MB (release build, no `wasm-opt`). `URL?example&run#/suci/conceal` fills the example and runs it.
