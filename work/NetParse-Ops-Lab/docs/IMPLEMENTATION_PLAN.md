# Market Research & Open-Source Integration — Current Plan

Product baseline: v0.3.1 Preview. Current work package: **TCP-SCALE-POC-01**. Status: **IN_PROGRESS**. The market-research gate remains mandatory; the current slice is now a bounded TCP scale/reassembly POC backed by the evidence and source audits.

## Goal

Create a practical network-protocol and PCAP troubleshooting platform by combining mature open-source capabilities around real operator problems. Research must determine what to integrate; the project must not invent an arbitrary feature list or rewrite mature parsers without a proven gap.

## Work order

1. Reconcile the 2026-11-27 research register (389 mixed research/design records) and classify its rows. It is not a count of user requests or independent competitors.
2. Gather recent, independent user problems from Reddit, Wireshark communities, Server Fault, network-operation forums and GitHub.
3. Deep-audit a small shortlist of mature projects: source, tests, maintenance, license, privacy, deployment, supported workflows and known limits.
4. Map each user problem to current tools, manual workarounds and our smallest remaining integration gap.
5. Select one evidence-backed integration slice, then implement and test it with an appropriate public or authorized PCAP and an operator task.

## Evidence record

Every item records source URL, date, user symptom, environment, actual troubleshooting steps, existing tool/workaround, evidence strength, candidate open-source component and unresolved limits.

Evidence classes:
- USER-PAIN: direct report from an operator or support user.
- OSS-CAPABILITY: verified source code, tests, docs, issues or release activity.
- PRODUCT-PATTERN: feature/workflow demonstrated by a competitor.
- STANDARD: RFC/IANA/vendor reference used to validate technical correctness.
- INFERENCE: our interpretation, clearly labelled.

Do not promote a feature based on stars, marketing copy or standards coverage alone.

## Initial shortlist

Wireshark/TShark, Zeek, Suricata, Arkime, Malcolm, PcapPlusPlus, GoPacket and PcapAnalyzer. This is a research shortlist, not a set of approved dependencies.

## Acceptance

- A traceable evidence register distinguishes real user problems from product claims and technical references.
- Candidate repositories are verified beyond README level.
- A problem/tool/gap matrix demonstrates why the first integration is needed and what existing projects already solve.
- License, maintenance, privacy and deployment risks are recorded.
- The first development slice is small, reusable and tied to a reproducible operator task.

## Latest competitor audit (2026-11-30)

See `docs/research/competitor_source_audit_2026-11-30.md` and `docs/research/tcp_tool_competitor_audit_2026-11-30.md`. PcapAnalyzer demonstrates one-pass TShark `-T ek` streaming; large-pcap-analyzer demonstrates filter-first large-file extraction but is GPL-3.0; Wireshark documents ambiguity in TCP classification. These are benchmarks, not approved dependencies.

A newly found PCAP anonymization issue is recorded separately as a research lead; it is not a TCP fault-diagnosis requirement.

## Current evidence slice

See docs/research/market_signal_evidence_2026-11-30.md. It contains recent and historical community/GitHub cases and a direct product reference. The sample is not statistically representative and does not yet establish a final priority order.

## Retained technical foundation

Existing PCAP/TCP parsing, stream reassembly phase 1, field schema, IANA snapshot and tests remain available as internal capabilities. Continue using them when they close a research-backed integration gap; do not expand them for completeness alone.

## Next action

Reconcile the existing 389-record register with the fresh evidence slice, audit the strongest open-source candidates, and produce the problem/tool/gap matrix before starting the next feature implementation.

## TCP-focused audit update (2026-11-30)

See [TCP tool market/problem and source audit](../../../docs/research/tcp_tool_competitor_audit_2026-11-30.md). The current implementation has a 100 MiB / 100,000 packet limit and materializes both capture packets and parsed packets in memory. The existing TShark adapter collects full PDML output and is a differential oracle, not a production streaming engine. PcapAnalyzer demonstrates a single-pass TShark `-T ek` pipeline; Arkime demonstrates indexed session search and PCAP drill-down. PcapPlusPlus and GoPacket issue reports provide concrete FIN-order and memory-pressure regression cases.

Current POC: **TCP-SCALE-POC-01**. Build and run a deterministic corpus covering short/long flows, both directions, retransmission, gap, reordering, FIN-before-later-payload, RST, tuple reuse and sequence wraparound. Compare current Python path with TShark 4.6.6 `-T ek` streaming; use PcapPlusPlus/GoPacket only for targeted reassembly cross-checks. Record wall time, packets/s, peak RSS, semantic parity, frame evidence, cancellation and cleanup. Do not select a production engine until the POC and license/deployment review pass.


## TCP-SCALE-POC-01 execution update (2026-11-30)

The first reproducible harness is now committed:
- `tools/tcp_scale_poc.py`: deterministic classic-PCAP generator plus isolated current-Python in-memory vs TShark `-T ek` ingestion benchmark; reports bytes, packet count, SHA-256, wall time, packets/s and peak RSS.
- `tests/test_tcp_scale_poc.py`: validates checksums, FIN-before-later-sequence-payload sample ordering, deterministic output and current NetParse decode/session path.
- `docs/TCP_SCALE_POC_01.md`: exact run commands, acceptance gates and explicit limitations.

Status is **HARNESS_ADDED / EXECUTION_PENDING**. No measured performance result is available yet. The first run must be 10 MiB, then 100 MiB and 500 MiB only after the smaller run is sound. Current harness packet-count parity is not full TCP diagnostic semantic parity; do not select a production engine from this benchmark alone.
