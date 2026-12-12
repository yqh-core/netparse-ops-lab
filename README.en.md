# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG analysis workbench for network and wired-dispatch communications operations.**

The product reuses a proven TCP/PCAP foundation and integrates mature SIP/media/telemetry tools around the operator's real workflow: capture quality → access and transport → registration → SIP call transactions → SDP negotiation → RTP/RTCP media → in-call control → release. It does not aim to reimplement Wireshark, sngrep, VoIPmonitor or HOMER.

## Current status — 2026-12-12

- Product baseline: v0.3.1 local Preview. Main: `7456c7f7cc57e6292f94d969dd87572eb2709afc`; PR #89 D2.4.3-B1.1 is merged.
- PR #89 exact head `c3abd0b1772b335855db2764e492505ca097f86d`: Parser CI `48930827883` and Project Integrity `48930827904` succeeded. Python 3.10–3.13 each passed 435 tests with 2 skipped; TShark 5.0.0 and all 10/100 MiB, paging/export, same-run A/B, adversarial and high-cardinality gates passed.
- Main post-merge Parser CI `48931585818` and Project Integrity `48931585834` also succeeded.
- **D2.4.3-A**: SIP transaction strong identity requires Call-ID, top Via branch, top Via sent-by, CSeq number and method. Conflicting method/sent-by responses do not cross-match; an orphan final response remains `response_without_request_observed`.
- **D2.4.3-B1/B1.1**: Opt-in cross-observation SIP transaction candidates preserve both-side capture/Section/interface/frame evidence. B1.1 adds bounded evidence previews/output budgets, PCAPNG and SIP-over-TCP provenance fixtures, ambiguity negatives and a default-off bilingual operator view. Time remains `NOT_COMPARABLE`; no delay/jitter/loss inference.
- **Next package — D2.4.3-B2**: Candidate-only cross-observation SIP Dialog/fork relations, reusing `calls.groups[].dialogs[]`. Identity uses Call-ID + initiating tag + responding tag; fork branches with different To-tags stay separate, and B2BUA-rewritten legs are not heuristically merged.
- D1-A authorized field-PCAP parity remains BLOCKED; D1-C production decoder remains NOT_SELECTED. The knowledge base has 20 rules (12 active, 8 planned); field-confirmed and production-verified counts remain zero.

## Architecture and handoff

- [Product requirements and end-to-end workflow](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [Protocol matrix and staged acceptance](docs/28_有线调度协议分析矩阵与验收计划.md)
- [Fault knowledge base and risk model](docs/27_通信运维故障知识库与风险诊断规范.md)
- [HOMER HEP runtime evidence](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md)
- [D2 capture/link/transport roadmap](docs/43_D2抓包链路与承载层扩展计划.md)
- [D2 coverage research](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [Session handoff](docs/conversations/2026-12-11_通信运维工具架构与D2接续纪要.md)
- [Machine-readable state](PROJECT_STATE.json) · [Engineering console](docs/11_长期研发总控台.md)

## Analysis principles

1. Capture point, direction, LinkType, snaplen, VLAN, drops, filters and clock quality are checked before protocol diagnosis.
2. SIP responses are interpreted by transaction, CSeq method, branch, tags and direction. 180 is not proof of physical ringing; 183 may establish early media; PRACK applies to reliable provisional responses; 200 OK is method-specific.
3. Each SDP revision and media section is independent. RTP is associated per media leg, direction, SSRC and negotiated contract.
4. Packet visibility is not the same as host socket receipt, application consumption or endpoint playback.
5. Severity, confidence and capture completeness are separate. Findings link back to frames and offer only 1–3 prioritized next checks.
6. UDP datagrams, TCP byte streams and SCTP associations/user messages retain distinct reassembly semantics.
7. External tools are integrated by role: TShark for field/offset oracle, sngrep for SIP call flows, VoIPmonitor for CDR/RTP/RTCP semantics, HOMER for HEP ingestion/search, SIPp for deterministic scenario generation.
8. GitHub is the durable project memory. Each session updates PROJECT_STATE.json, the document index and a dated handoff. Continue with: **“按 GitHub 的项目计划和工作方法进行推进。”**
