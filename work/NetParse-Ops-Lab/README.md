# NetParse Ops Lab — Active Development

Current product baseline: v0.3.1 Preview. Historical release snapshots under src/ remain immutable.

## Product direction

Build an integrated network-protocol and PCAP troubleshooting platform from real operator problems and mature open-source capabilities. Research comes first; integration comes before rewriting parsers.

## Current work package: TCP-SCALE-POC-01

The current evidence-backed slice is a deterministic scale/reassembly POC. The market-research gate remains active: user cases and mature-tool evidence control the scope; do not expand the TCP feature list independently.

- Run the committed deterministic PCAP harness at 10 MiB, then 100 MiB and 500 MiB.
- Compare current in-memory NetParse processing with TShark -T ek streaming for packet count, throughput and peak RSS.
- Extend to TCP event/session/frame semantic parity, FIN/RST edge cases, cancellation and cleanup before any production engine decision.

## Existing technical assets

The current TCP parser, stream reassembly phase 1, field schema v1.0.0, IANA registry snapshot and test suite remain available. They are reusable foundations, not a mandate to keep expanding TCP protocol completeness.

## Working rule

Every new feature must point to a user problem, source evidence, an existing tool/workaround and the gap our integration will fill. No fixed protocol order or scenario list is approved before that research is complete.

See docs/20_市场调研驱动的数通工具整合原则.md and docs/research/market_signal_evidence_2026-11-30.md.

TCP-focused audit: [competitor source review and problem/tool/gap matrix](../../../docs/research/tcp_tool_competitor_audit_2026-11-30.md). POC harness: [TCP_SCALE_POC_01.md](docs/TCP_SCALE_POC_01.md). Reusable method: [market-driven protocol integration](../../../docs/21_数通协议工具市场驱动整合方法论.md). Status: HARNESS_ADDED / EXECUTION_PENDING; GitHub Actions jobs currently fail before exposing any steps/logs. No production parser engine has been selected.
