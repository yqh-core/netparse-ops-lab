# Market Research & Open-Source Integration — Current Plan

Product baseline: v0.3.1 Preview. Current work package: **TCP-OPS-02**. Status: **IN_PROGRESS**.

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

## Current evidence slice

See docs/research/market_signal_evidence_2026-11-30.md. It contains recent and historical community/GitHub cases and a direct product reference. The sample is not statistically representative and does not yet establish a final priority order.

## Retained technical foundation

Existing PCAP/TCP parsing, stream reassembly phase 1, field schema, IANA snapshot and tests remain available as internal capabilities. Continue using them when they close a research-backed integration gap; do not expand them for completeness alone.

## Next action

Reconcile the existing 389-record register with the fresh evidence slice, audit the strongest open-source candidates, and produce the problem/tool/gap matrix before starting the next feature implementation.


## Selected TCP integration slice — TCP-OPS-02

**Problem evidence:** PcapPlusPlus #1979 documents 14 incomplete FTP extractions in 355 transfers when FIN frames appeared early in capture-file order while later-recorded payload sequence ranges were still before FIN. PcapPlusPlus #1333 and #1450 are same-project corroborating engineering cases, not independent market samples. Wireshark already has TCP sequence analysis and out-of-order reassembly; we should not replace it.

**Gap:** our session layer records FIN events but does not explicitly compare FIN sequence position with payload sequence ranges and capture-file order.

**Implementation:** add conservative, evidence-linked TCP_FIN_CAPTURE_ORDER_REVERSED and TCP_DATA_AFTER_FIN_CANDIDATE findings. Never infer endpoint violation or physical root cause from one capture.

**Acceptance:** unit tests cover (1) FIN file-order before earlier sequence-space data, (2) payload beyond FIN, (3) FIN carrying payload, sequence wrap, and (4) no false-positive for payload ending exactly at FIN. Then run the full Python matrix and differential TShark checks. Real field reproduction remains UNKNOWN because the reporter cannot publish the original PCAP.

**Reusable rule:** keep capture order, TCP sequence-space order, and endpoint delivery order as three distinct concepts. This protocol-neutral rule belongs in the reusable protocol-analysis SOP.
