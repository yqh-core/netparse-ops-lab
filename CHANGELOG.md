# Changelog

## Unreleased — 2026-11-30

### Product direction
- Reset the active work package to MARKET-01: research real operator problems in communities, forums and GitHub, then integrate mature open-source capabilities before defining new feature work.
- The previous eight-scenario TCP list is unvalidated and no longer a fixed backlog. Existing TCP parser/schema work remains available as internal technical foundation.

### Research
- Added an initial, evidence-graded market signal extract covering community reports, GitHub field cases and a direct open-source product reference.
- Distinguished user demand evidence from repository capability, competitor product claims, standards and analyst inference.

### Previously added engineering assets
- Versioned IANA TCP Option Kind registry snapshot and exhaustive 65,024 Kind × Length boundary cases remain archived.
- Local active workspace baseline: 99 passed / 1 skipped; compileall passed. This is not GitHub Actions evidence.
- No product version bump or tag created. GitHub Actions bootstrap remains blocked before readable job steps/logs.


## Unreleased — 2026-11-30 (research only)

- Added TCP-focused market/problem and competitor source audit.
- Recorded PcapPlusPlus FIN-order and memory-copy reports, plus GoPacket high-rate memory and stream-framing reports.
- Audited NetParse's current 100 MiB / 100,000 packet in-memory pipeline and TShark differential adapter.
- Defined TCP-SCALE-POC-01 as the next gated benchmark; no production engine, dependency, product code, or release tag selected.

## 2026-11-30 · Repository integrity (no change to product behaviour)

- Restored 52 tracked files that enterprise transparent encryption had turned into
  ciphertext before they were committed; the repository content on GitHub is readable again.
- Added `docs/22_仓库明文与WSL工作纪律.md` with the hard discipline (D1-D6) and the
  detection/recovery references.
- Added `scripts/check_encrypted_artifacts.py` as a pre-commit and CI gate, and wired it into
  `.github/workflows/project-integrity.yml`.
- Development now happens in the WSL working tree (`~/work/netparse-ops-lab`); the
  Windows-side copy is read-only.

## 2026-11-30 · TCP finding-level parity (TCP-FINDING-PARITY-01)

- Added `work/NetParse-Ops-Lab/tools/tcp_finding_parity.py`: compares NetParse and TShark
  TCP findings on the same capture. Hard facts (connection set, packet count, payload bytes,
  RST/FIN, zero window) must agree; engine-rule differences are reported as attributed soft
  deltas; claims the capture cannot support are listed as blind spots.
- Added `work/NetParse-Ops-Lab/tests/test_tcp_finding_parity.py` (10 tests).
- Measured on 1667 connections (133 synthetic + 1534 from authorized field captures):
  **0 hard mismatches**, 197 attributed soft deltas, 30 blind spots.
- Recorded K3 in `docs/08_已知问题与修复建议.md`: the duplicate-ACK rule requires an identical
  (seq, ack, window) triple, so a window update ends the duplicate run and field captures show
  duplicate ACKs that NetParse does not report. Rule change awaits an ADR.


## Unreleased — 2026-12-01 · TCP selected-packet detail mode (PR #11 draft)

- Added source frame byte offsets for classic PCAP, PCAPNG Enhanced Packet Blocks and Simple Packet Blocks.
- Added opt-in packet_detail_mode=on_demand: compact per-packet summaries for the first report and stateless single-frame detail decoding when selected.
- Browser slices the original local File and uploads only the selected frame; server does not persist or cache the uploaded capture.
- Existing REST inline response remains the default for compatibility. Full vs diagnostics_only TCP analysis semantics remain unchanged.
- Added round-trip tests for field IDs, raw hex, Window Scale-derived effective window, pre-session FieldNode release and PCAPNG EPB/SPB offsets.
- 10 MiB PR benchmark (input SHA d69f5ec1…, 8,270 packets / 66 sessions): full inline → on-demand JSON 271,127,156 → 11,903,806 B (-95.61%), peak RSS 1,317,879,808 → 132,763,648 B (-89.93%); diagnostics_only JSON 245,618,516 → 11,121,886 B (-95.47%), RSS 1,204,191,232 → 124,338,176 B (-89.67%). Packet/session/TCP and per-mode finding parity all true; retained FieldNode 380,416 → 0. Run 46615103109 / job 142530305778. No product version bump yet.
- Added a competitor architecture note covering Wireshark, Zeek, PcapPlusPlus, GoPacket, Arkime and Suricata, plus a protocol-tool integration method reusable for the next protocol.
