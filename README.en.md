# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG troubleshooting platform built around real network and communications operations workflows.**

The project combines a reusable TCP/PCAP foundation with a wired-dispatch IMS profile. It correlates capture quality, network transport, SIP registration and transactions, SDP revisions, RTP/RTCP media, SCTP/Diameter evidence, and release into an evidence-backed operator workflow. It is not intended to duplicate Wireshark, sngrep, HOMER or VoIPmonitor.

## Current status — 2026-12-11

- **Product baseline:** v0.3.1 local Preview; no production release is claimed. The product and execution baseline is [docs/39](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md); latest D1-B handoff is [docs/42](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md).
- **Merged foundation:** TCP/PCAP shared pipeline, IMS multi-protocol POC, sngrep offline SIP ladder comparison and PR #46 connected-audio-media synthetic scenario.
- **Connected media evidence:** D1-B combined corpus is 248 frames; the new answered-call scenario is 211 frames with 200 bidirectional PCMU RTP packets and 4 RTCP datagrams. VoIPmonitor reported 1 connected CDR with 4.0 seconds. Synthetic evidence only; it does not prove endpoint playback.
- **HOMER HEP comparison:** PR #48's previous exact head b33173e9 passed the real HOMER 11.0.367 + heplify 2.1.2 path: 7 SIP call rows, 1 INVITE 200 row, 2 BYE-related rows, 4 REGISTER rows and 6 RTCP rows. A later change only improves transient SQL retry telemetry; all checks must be read again on current exact head b01a3f7a.
- **Current PR:** [PR #48](https://github.com/yqh-core/netparse-ops-lab/pull/48), latest recorded head b01a3f7a027f64bf9051e5cdcd6304249f2dcfb4.
- **Tool roles:** TShark for selected field/offset oracle; sngrep for SIP call flow; VoIPmonitor for CDR/RTP/RTCP quality semantics; HOMER for HEP multi-observation ingest/query; heplify for PCAP-to-HEP replay. HOMER/heplify are not default NetParse runtime dependencies.
- **D1-A:** authorized sanitized field-PCAP frame/field/value/offset parity remains blocked.
- **D1-C:** production decoder remains NOT_SELECTED pending license, platform, privacy, performance, cancellation and fallback gates.
- **Knowledge base:** v1.5.0 has 20 rules (12 active / 8 planned); all 12 active rules remain synthetic-only; field-confirmed = 0 and production-verified = 0.
- **Capture safety:** do not commit original captures containing SIP authentication material, cleartext SNMP communities, real identities, sensitive AVPs or audio to public GitHub, CI artifacts or ordinary logs.

## Wired-dispatch architecture and handoff

- [End-to-end analysis architecture and next implementation plan](docs/37_有线调度IMS端到端分析实施计划与架构更新.md)
- [D1-B tool comparison plan and protocol coverage gaps](docs/38_D1-B同语料工具对照执行计划与覆盖边界.md)
- [Global review baseline](docs/35_有线调度通信运维全局复核与项目执行基线.md)
- [End-to-end architecture and workflow (L0–L7)](docs/26_有线调度通信运维总体架构与端到端流程.md)
- [Troubleshooting knowledge base and risk model](docs/27_通信运维故障知识库与风险诊断规范.md)
- [Protocol matrix and staged acceptance](docs/28_有线调度协议分析矩阵与验收计划.md)
- [Mature-tool semantics review](docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md)
- [Decoder Adapter ADR-36](docs/36_Decoder_Adapter候选评估与集成决策ADR.md)
- [Latest session handoff](docs/conversations/2026-12-10_有线调度IMS架构增量复核与下一阶段路线.md)
- [Project state](PROJECT_STATE.json) · [Engineering console](docs/11_长期研发总控台.md)

## Analysis principles

1. Start by checking capture point, direction, VLAN, truncation, drops and clock quality.
2. Explain SIP responses in transaction context (CSeq method, branch, tags and direction); 180 is not proof of physical ringing, and a 200 response is not generically “call answered.”
3. Keep each SDP revision and m-line/MID independent; associate RTP per media leg, direction, SSRC and current negotiated contract.
4. Distinguish packet visibility from host socket receipt, application consumption and endpoint playback.
5. Keep severity, confidence, capture completeness and evidence type separate. Each finding links to frames and gives only 1–3 prioritized next checks.
6. Preserve UDP datagram, TCP byte-stream and SCTP association semantics. Never infer application protocols from port numbers alone.
7. Use mature tools according to their actual roles. Do not copy GPL/AGPL code or bundle external binaries without a separate license and distribution decision.
8. GitHub is the durable project memory. Every session updates PROJECT_STATE.json, the document index and a dated handoff. The continuation phrase is: **“按 GitHub 的项目计划和工作方法进行推进。”**

## Reusable TCP foundation

Existing TCP parsing, stream reassembly, PCAP/PCAPNG reading, resource budgets and server-side report paging remain shared infrastructure. Do not interpret those milestones as proof that the IMS workflow is production-ready.
