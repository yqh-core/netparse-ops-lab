# NetParse Ops Lab — Active Development

Current product baseline: v0.3.1 Preview. Historical release snapshots under src/ remain immutable.

## Product direction

Build an integrated network-protocol and PCAP troubleshooting platform from real operator problems and mature open-source capabilities. Research comes first; integration comes before rewriting parsers.

## Current work package: MARKET-01

- Reconcile the existing research register (389 mixed research/design records; not 389 user requirements).
- Collect independent problem reports from Reddit, specialist forums, Server Fault and GitHub.
- Audit mature projects by source code, tests, recent maintenance, license, privacy and deployment.
- Map each proven problem to existing tool capabilities and the remaining integration gap.
- Select one small, evidence-backed integration slice before coding.

## Existing technical assets

The current TCP parser, stream reassembly phase 1, field schema v1.0.0, IANA registry snapshot and test suite remain available. They are reusable foundations, not a mandate to keep expanding TCP protocol completeness.

## Working rule

Every new feature must point to a user problem, source evidence, an existing tool/workaround and the gap our integration will fill. No fixed protocol order or scenario list is approved before that research is complete.

See docs/20_市场调研驱动的数通工具整合原则.md and docs/research/market_signal_evidence_2026-11-30.md.

TCP-focused audit: [competitor source review and problem/tool/gap matrix](../../../docs/research/tcp_tool_competitor_audit_2026-11-30.md). Next gated step: TCP-SCALE-POC-01. No production parser engine has been selected.
