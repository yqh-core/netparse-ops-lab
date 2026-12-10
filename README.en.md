# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG analysis workbench for network and wired-dispatch communications operations.**

The product reuses a proven TCP/PCAP foundation and integrates mature SIP/media/telemetry tools around the operator's real workflow: capture quality → access and transport → registration → SIP call transactions → SDP negotiation → RTP/RTCP media → in-call control → release. It does not aim to reimplement Wireshark, sngrep, VoIPmonitor or HOMER.

## Current status — 2026-12-11

- Product baseline: v0.3.1 local Preview. Current implementation work package: **DISPATCH-IMS-D2.1** (capture/link metadata regressions).
- PR #50 merged HOMER 11.0.367 + heplify 2.1.2 HEP ingest/query runtime at `06b8898fc152796b3673de1ce33819c329b2c84e`. On that main merge, HOMER runtime run #11, Parser CI #616 and Project Integrity #792 all passed.
- PR #49 merged the D2 capture/link/transport roadmap at `105c95f8d801c61d766e8c5ef0379dba5fac605e`.
- PR #53 is the clean-base D2.1 implementation PR: [Linux SLL v1 metadata and VLAN/SLL regression](https://github.com/yqh-core/netparse-ops-lab/pull/53), head `6dd791cb200ea379c2accdb267794b52f31f399d`. Parser CI #618 and Project Integrity #796 were still running at last read.
- VoIPmonitor synthetic connected-call output: 5 CDRs, 1 connected CDR (4.0 s), 3 RTP stream rows and 2 RTCP nonzero rows. This is not endpoint playback or field-quality proof.
- D1-A authorized sanitized field-PCAP parity remains BLOCKED. D1-C production decoder remains NOT_SELECTED.
- Knowledge catalog v1.5.0: 20 rules (12 active, 8 planned); all 12 active rules are synthetic-only; field-confirmed=0 and production-verified=0.
- Privacy: never publish original captures with SIP Digest, SNMP communities, real subscriber identities, sensitive AVPs, media keys or audio.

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
