# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG analysis workbench for network and wired-dispatch communications operations.**

The product reuses a proven TCP/PCAP foundation and integrates mature SIP/media/telemetry tools around the operator's real workflow: capture quality → access and transport → registration → SIP call transactions → SDP negotiation → RTP/RTCP media → in-call control → release. It does not aim to reimplement Wireshark, sngrep, VoIPmonitor or HOMER.

## Current status — 2026-12-12

- Product baseline: v0.3.1 local Preview. Main: `59314e505835cd4fedbef7331241cf8550b55a67` (PR #88 project-state/handoff sync).
- **D2.4.3-A** is merged: SIP strong transaction identity requires Call-ID, top Via branch, top Via sent-by, CSeq number and method. Conflicting method/sent-by responses do not cross-match; an orphan final response remains `response_without_request_observed`.
- **D2.4.3-B1** is merged in PR #87: batch opt-in `include_sip_correlations` emits candidate-only edges using exact five-field strong identity and preserves both-side capture/Section/interface/frame evidence. The existing TCP correlator is unchanged; time comparability remains `NOT_COMPARABLE`.
- **Current package — B1.1:** [PR #89](https://github.com/yqh-core/netparse-ops-lab/pull/89) is open for exact-head validation. It adds PCAPNG multi-Section/interface scope fixtures, SIP-over-TCP contributing-frame tests, weak-identity and same-observation ambiguity negatives, bounded edge/evidence output, and a default-off bilingual candidate view. Branch head: `837ebbe463057e7b680de8215da01422e5fcacd1`. Exact-head CI has not yet been verified; do not treat B1.1 as accepted.
- Output limits: at most 16 evidence references per request/response type per observation, 64 frame previews, 2,000 candidate edges and 40,000 aggregate evidence references. Count/truncation metadata is explicit. Candidate links do not imply confirmation, clock alignment, delay, jitter or loss.
- Next: complete all PR #89 gates, then build B2 Dialog/fork candidate relations before SDP revision/m-line and RTP/RTCP media-leg correlation.
- D1-A authorized field-PCAP parity remains BLOCKED; D1-C production decoder remains NOT_SELECTED. The knowledge base has 20 rules (12 active, 8 planned); field-confirmed and production-verified counts remain zero.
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
