# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG troubleshooting platform built around real network and communications operations workflows.**

The project combines a reusable TCP/PCAP foundation with a wired-dispatch IMS profile. It correlates capture quality, network transport, SIP registration and transactions, SDP revisions, RTP/RTCP media, SCTP/Diameter evidence, and release into an evidence-backed operator workflow. It is not intended to duplicate Wireshark, sngrep, HOMER or VoIPmonitor.

## Current status — 2026-12-10

- **Product baseline:** v0.3.1 local Preview; no production release is claimed.
- **Main documentation baseline:** PR #40 merged at `03746f7cd0bf6e0d1b5d71c93ba4b2519480ff1a`; PR #39 code and synthetic corpus baseline: `4191a64e60080a24ce91f3b46ff528733b4ea7a5`.
- **Current work package:** DISPATCH-IMS-D1.
- **PR #39 corpus boundary:** five deterministic SIP/SDP/media scenarios currently use Ethernet + IPv4 + UDP/5060. They do not validate SIP/TCP framing, SCTP/Diameter, VLAN/SLL2, IPv6/fragments or multi-sensor capture quality.
- **D1-A:** authorized sanitized field-PCAP frame/field/value/offset parity remains blocked until controlled authorized input is available.
- **D1-B:** the sngrep 1.10.0 offline comparison has passed on the PR #42 exact head and main post-merge. VoIPmonitor Sniffer 2026.11.0 offline comparison has passed against the same 37-frame synthetic PCAP: 4 CDR rows, 1 RTP stream row and 1 CDR row with non-zero RTCP loss; connected_calls=0, so connected-media quality semantics still need a dedicated established-call scenario. HOMER HEP ingest/query remains open.
- **D1-C:** Decoder Adapter ADR remains proposed; production decoder is NOT_SELECTED.
- **Knowledge base:** v1.5.0 has 20 rules (12 active / 8 planned); all 12 active rules remain synthetic-regression-only; field-confirmed = 0 and production-verified = 0.
- **Capture safety:** the analyzed field capture contained SIP authentication material and a cleartext SNMP community. Never commit raw captures, credentials, real identities, sensitive AVPs or audio to the public repository, CI artifacts or ordinary logs.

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
