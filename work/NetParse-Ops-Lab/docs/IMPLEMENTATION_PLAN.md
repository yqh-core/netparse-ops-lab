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

Status: **SCALE POC EXECUTED / FINDING PARITY PARTIAL / ENGINE UNDECIDED**.

Measured scale results (WSL2 Ubuntu 24.04, 16 vCPU, 8 GB RAM, Python 3.12.3, TShark 4.2.2):
- 10 MiB: 8,270 packets / 66 sessions; Python 4.85 s, 300.0 MiB RSS; TShark 1.19 s, 18.7 MiB RSS; packet/session counts agree.
- 100 MiB: 82,579 packets / 66 sessions; Python 55.93 s, 2.74 GiB RSS; TShark 18.59 s, 18.5 MiB RSS; packet/session counts agree.
- 500 MiB: 412,839 packets / 66 sessions; Python MemoryError under a 6 GB address-space cap; TShark 472.0 s, 18.7 MiB RSS. No Python-side parity result exists for this size.

Finding-level comparison baseline: 1,667 connections, 0 hard mismatches, 197 soft deltas and 30 blind spots. The 78 duplicate-ACK deltas were previously attributed to window updates, but that attribution was withdrawn after RFC 5681 Section 2 and Wireshark documentation review. PR #2 removed the unrequired SEG.SEQ equality condition and retained the RFC unchanged-advertised-window base rule. The new branch implements the negotiated-SACK alternative, ACK-bearing baseline semantics and an ACK-relative bounded SACK scoreboard. The parity tool now records frame/time/SEQ/ACK/window/SACK/Window Update evidence and spools TShark output to temporary disk with a 900-second default timeout.

The correction was merged in PR #2 as `737b01202077f6e6e8f1b4731ca8bf3f225e3929`. CI passed on Python 3.10–3.13 (119 passed, 2 skipped per matrix); TShark golden value/position/frame diffs were 0; Project integrity and plaintext guard passed. The authorized field PCAPs remain local and must be re-run post-change. Do not describe 197 soft deltas as already causally attributed, 500 MiB as parity-passed, or choose a production engine.

Next actions:
1. CI validation is complete (Parser CI run 46456512446; Project integrity run 46456512371).
2. Re-run the same four authorized field captures with the enhanced parity tool. Attribute each duplicate-ACK delta by frame evidence; unknown cases remain UNATTRIBUTED.
3. SACK new-information alternative is implemented on the current feature branch; verify it under CI and run the same four authorized field captures.
4. Build FIN/RST late-payload, delayed close-state cleanup, tuple-reuse, out-of-order buffer/global flow cap and long-running soak oracles from the PcapPlusPlus/GoPacket evidence.
5. Test timeout, cancellation, child process termination and temp-file cleanup.
6. Only then decide whether a streaming adapter is warranted and compare deployment/license implications. No production engine selection or PRODUCTION_PASS at this stage.


## TCP SACK and FIN/RST oracle update (2026-12-01, branch pending CI)

The next evidence-backed correctness increment is implemented on branch `feat/tcp-sack-and-fin-reassembly-oracles-2026-12-01`:

- RFC 5681 SACK alternative: only when both endpoints negotiated SACK Permitted in SYNs; a duplicate ACK may use previously unseen SACK sequence-space information when the advertised window changed.
- ACK state: every ACK-bearing segment updates greatest cumulative ACK and last incoming ACK/window baseline; only pure ACK segments can be counted as duplicate ACK.
- SACK scoreboard stores offsets relative to the cumulative ACK. On ACK advancement, it shifts surviving SACKed ranges forward and drops ranges now cumulatively acknowledged; old still-unacknowledged blocks must not be re-counted as new. Blocks below the cumulative ACK (DSACK/history) are excluded from new-data inference.
- Sequence wrap is handled by TCP serial-number arithmetic. Per-direction scoreboard is bounded at 4,096 disjoint intervals; overflow disables SACK inference with a warning until cumulative ACK advances and creates a fresh scoreboard.
- New tests cover bilateral negotiation, window-change/new-SACK, repeated blocks, partial extensions, wrap, malformed/ambiguous SACK, scoreboard overflow, payload-bearing ACK baseline, prior ACK number reordering with unchanged advertised window, the RFC-permitted unchanged zero-window case, and preservation of old SACK coverage across cumulative ACK advancement.
- Added offline stream oracles where FIN or RST appears before lower-sequence payload frames arrive later; the analyzer must preserve captured bytes rather than truncate evidence.

Test inventory in this branch: duplicate-ACK rules 21 tests; stream reassembly 19 tests; parity tests 12 tests. Against the PR #2 green baseline (119 passed, 2 skipped), the feature branch is expected to add 17 test cases; actual totals must be read from Actions rather than inferred from this inventory. This is a static inventory only until GitHub Actions completes.

Open gates remain: branch CI, same four authorized field captures post-change (local corpus only), attribution of the historical 78 duplicate-ACK deltas, full FIN/RST state lifecycle/resource policy, TShark cancellation/cleanup, and production engine/license/deployment decision. Do not claim production readiness.
