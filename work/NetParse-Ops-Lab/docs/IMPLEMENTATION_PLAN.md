# Implementation Plan and Current Status

Product baseline v0.3.1 Preview. Updated 2026-11-30. Current package NP-M1-01. Status IN_PROGRESS; no release tag or version bump.

## Product workflow
Load one or more PCAP/PCAPNG files, assign capture points/roles, inspect packet list/protocol stack/TCP fields, select an operational scenario and review evidence, expected signaling, RFC/IANA basis, confidence, caveats and verification steps. Keep raw packet facts, session-derived values and heuristic candidates distinct. Current web UI is a local review demo; do not expose unauthenticated.

## Frozen milestone sequence
1. M1 TCP field contract: fixed header, flags, AE/Reserved, full IANA Kind inventory, stable field IDs, raw/value/offset/bit-width contract, negative cases and Golden checks.
2. M2 TCP stream semantics: phase 1 delivered; full state machine and larger/real-corpus validation remain open gates for M3/M4/M6.
3. M3 TCP application framing: HTTP/1.1 first; TLS record-boundary identification only, no decryption; preserve packet/stream offsets and incomplete/ambiguous states.
4. M4 authorized corpus with provenance, SHA-256, real/synthetic marker, capture point, authorization, anonymization and redistribution rights.
5. M5 compare Python reference, PcapPlusPlus and GoPacket on identical corpus with TShark/Wireshark as oracle; compare fidelity, malformed safety, PCAPNG, reassembly, speed, memory, platform and license.
6. M6 TCP production acceptance: resource bounds, broad corpus, clean install, cross-platform tests, evidence-qualified diagnostics and operator task acceptance.

Only after M6 may DNS→DHCP→SNMP→OSPF→BGP proceed. Do not select a production engine before M5.

## NP-M1-01 work completed this session
- AccECN Kind 172/174 24-bit counter ordering, abbreviated lengths, noncanonical remainder padding and initial-SYN diagnostic.
- Fast Open Length=2 empty-cookie request and even cookie lengths 6–18; invalid lengths and non-SYN placement warn.
- Malformed option Kind/Length/value bytes retained.
- EOL remainder preserved as padding, with non-zero padding diagnostic.
- Crafted tests for AccECN, Fast Open, malformed lengths, overrun and EOL padding.
- Explicit Starlette >=0.40,<1.0 test dependency.
- TCP Field Schema v1.0.0 with 54 stable field-type IDs; runtime, machine-readable JSON mirror and API output version are aligned.

## Verification 2026-11-30
- pytest: 98 passed, 1 skipped; skipped test is live TShark invocation, unavailable in this environment.
- compileall: passed.
- TShark 4.6.6 committed Golden CLI: 10 frames; 0 value mismatch, 0 byte-position mismatch, 0 frame mismatch; 22 engine-only coverage fields.
- pip check: unrelated ambient conflict, moviepy 2.2.1 requires pillow<12 but installed pillow is 12.3.0. No unrelated package changed.

## Dependency risk K1
FastAPI <1 currently resolves Starlette <1.0; active test extra explicitly declares Starlette >=0.40,<1.0 with HTTPX >=0.27,<1. Prior CI addition of httpx2 was removed because it masked the dependency contract. K1 is MITIGATED_PENDING_CLEAN_ENV_MATRIX, not closed; clean venv and Python 3.10–3.13 matrix remain. Historical releases untouched.

## Active-worktree source integrity
Active GitHub blobs for README, TCP_FIELD_COVERAGE, IMPLEMENTATION_PLAN and requirements did not decode as UTF-8 and did not match readable v0.3.1 distribution contents. This update restores readable copies under work/NetParse-Ops-Lab only; immutable src/ snapshots and published packages are untouched. This is repository repair, not product release.

## Remaining gates
Expanded authorized Golden corpus; live TShark run; clean dependency matrix; further API/UI/doc consistency review. The IANA Kind×Length/status matrix is now implemented and locally verified. Stable TCP field-ID/schema v1.0.0 is implemented but is not an M1 acceptance shortcut. CI bootstrap remains blocked and not green. GitHub Issues are disabled, and private rulesets are not configured. M1 remains IN_PROGRESS.

## Next action
Expand versioned Golden inputs and authorized corpus evidence; independently run TShark and clean Python 3.10–3.13 dependency matrices. Keep M1 open until every gate is proven. Do not begin other protocol analyzers.


## IANA TCP Option registry and exhaustive boundary matrix — 2026-11-30

- Added `netparse/protocols/tcp_option_registry.py` as a versioned mapping of the complete Kind space against the IANA snapshot last updated 2026-11-12, including IANA deployment notes for RFC 3692 experimental, unauthorized reserved, and incompatible assigned codepoints.
- Added `docs/TCP_OPTION_REGISTRY_2026-11-12.json` with all 256 Kind records, names, registration classes and IANA length rules.
- Parser registry name/status lookup and explicit numeric fixed-length checks now use the central mapping rather than inline ad-hoc range branches. Parsed Option records carry `iana_note` where IANA publishes material deployment cautions.
- Added independent all-256 status assertions, JSON mirror parity, exhaustive 65,024 Kind×Length cases, representative truncation cases across every length-coded Kind, plus EOL/NOP/padding tests.
- Local active-workspace validation: 99 passed / 1 skipped; `compileall` passed; committed TShark 4.6.6 Golden comparison remains 10 frames / 0 value differences / 0 byte-position differences / 0 frame differences (22 engine-only coverage fields).
- These tests prove the tested mapping and structural boundary behavior; unsupported option semantics remain raw-only. M1 remains IN_PROGRESS.


### IANA deployment-note refinement

- The IANA footnote for Kinds 253/254 is preserved in each parsed Option record: explicit experiments only, not implementation defaults, and IANA notes improper use in shipping products.
- Reserved Kinds with known unauthorized use and Kind 28's incompatible deployment note are also exposed as `iana_note` in the parsed Option record.
- This communicates registry context only; it does not label an observed packet as malicious or establish root cause.
