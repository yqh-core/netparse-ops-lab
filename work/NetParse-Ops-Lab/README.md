# NetParse Ops Lab — Active Development

Current product baseline: v0.3.1 Preview. Historical release snapshots under src/ remain immutable.

## Product direction

Build an integrated network-protocol and PCAP troubleshooting platform from real operator problems and mature open-source capabilities. Research comes first; integration comes before rewriting parsers.

## Current work package: TCP-SCALE-POC-01

The current evidence-backed slice is a deterministic scale/reassembly POC. The market-research gate remains active: user cases and mature-tool evidence control the scope; do not expand the TCP feature list independently.

- Executed deterministic scale runs at 10 / 100 / 500 MiB. Packet/session count parity is verified only at 10 / 100 MiB; Python failed with MemoryError under a 6 GB address-space cap at 500 MiB while TShark completed.
- Executed finding-level comparison on 1,667 connections: 0 hard mismatches, 197 soft deltas, 30 blind spots. This is not full semantic parity.
- Current branch corrects the duplicate-ACK base predicate per RFC 5681 `2, adds frame/ACK/window/SACK evidence and bounds TShark output via temporary disk spool + timeout. SACK alternative and post-change field-capture rerun remain pending.
- Next: run PR CI; re-run the four authorized field captures in their local corpus; attribute duplicate-ACK deltas frame-by-frame; add FIN/RST lifecycle oracle and soak/cancellation tests.

## Existing technical assets

The current TCP parser, stream reassembly phase 1, field schema v1.0.0, IANA registry snapshot and test suite remain available. They are reusable foundations, not a mandate to keep expanding TCP protocol completeness.

## Working rule

Every new feature must point to a user problem, source evidence, an existing tool/workaround and the gap our integration will fill. No fixed protocol order or scenario list is approved before that research is complete.

See docs/20_市场调研驱动的数通工具整合原则.md and docs/research/market_signal_evidence_2026-11-30.md.

TCP-focused audit: [competitor source review and problem/tool/gap matrix](../../../docs/research/tcp_tool_competitor_audit_2026-11-30.md). Scale POC: [TCP_SCALE_POC_01.md](docs/TCP_SCALE_POC_01.md). Finding parity: [TCP_FINDING_PARITY.md](docs/TCP_FINDING_PARITY.md). Reusable method: [market-driven protocol integration](../../../docs/21_数通协议工具市场驱动整合方法论.md). PR #2 merged as 737b012. Its Parser CI passed on Python 3.10–3.13 (119 passed, 2 skipped per matrix); TShark golden value/position/frame diffs were all 0; Project integrity and plaintext guard passed. The original field-capture post-change rerun is still pending. No production parser engine has been selected.


### New TCP correctness increment (2026-12-01)

Branch `feat/tcp-sack-and-fin-reassembly-oracles-2026-12-01` implements the RFC 5681 negotiated-SACK duplicate-ACK alternative, updates every ACK-bearing segment baseline, bounds the per-direction SACK scoreboard (4,096 disjoint ranges), and adds session-level regressions for SACK negotiation, new/repeated/overlapping/wrapped blocks, ACK advancement, plus FIN/RST-late-payload reassembly oracles. CI is pending; the original authorized field captures remain local and must be rerun after CI.
