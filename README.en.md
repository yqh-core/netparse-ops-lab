# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG troubleshooting platform built around real network and communications operations workflows.**

The project combines a reusable TCP analysis foundation with a wired-dispatch IMS profile. The product goal is not to duplicate Wireshark, sngrep, HOMER or VoIPmonitor. It is to correlate mature protocol facts into a complete operator workflow: network access → IMS registration → SIP call setup → SDP negotiation → RTP/RTCP media → call release, with traceable evidence and plain-language next checks.

## Current status — 2026-12-10

- **Baseline:** v0.3.1 local Preview, primarily the existing TCP analysis foundation.
- **Current work package:** DISPATCH-IMS-D1 — authorized field-PCAP parity, mature-tool semantic comparison, and decoder-adapter ADR.
- **Architecture and KB:** The L0–L7 architecture, protocol matrix, fault-rule schema and staged acceptance are documented in `docs/26`–`docs/35`. The 1.5.0 rule catalog contains 20 rules (12 active / 8 planned); all 12 active rules remain synthetic-only.
- **POC boundary:** The IMS multi-protocol POC was merged through PR #30 (`e94898f`). Its PR-head and post-merge Parser CI / Project Integrity checks passed. This is not field-PCAP parity or production acceptance.
- **Capture safety:** the original field capture contains SIP authentication material and a cleartext SNMP community. It must not be committed to this public repository or public CI artifacts.
- **No public hosted service or production release is claimed.** Keep local Preview in a controlled environment; do not expose it to the public internet.

## Wired-dispatch architecture references

- [End-to-end architecture and workflow (L0–L7)](docs/26_有线调度通信运维总体架构与端到端流程.md)
- [Troubleshooting knowledge base and risk model](docs/27_通信运维故障知识库与风险诊断规范.md)
- [Protocol matrix and staged acceptance plan](docs/28_有线调度协议分析矩阵与验收计划.md)
- [IMS requirements and protocol inventory](docs/23_有线调度IMS通信运维需求与协议清单.md)
- [Target architecture](docs/24_有线调度通信运维工具目标架构.md)
- [Market and open-source audit](docs/research/ims_dispatch_open_source_market_audit_2026-12-10.md)
- [Field PCAP analysis](docs/research/ims_dispatch_field_capture_analysis_2026-12-10.md)
- [Project state](PROJECT_STATE.json) · [Engineering console](docs/11_长期研发总控台.md)

## Engineering and repository rules

1. Use evidence from real operator cases, community reports, GitHub issues, mature tool behavior and authorized captures before expanding product scope.
2. Keep facts, derived measurements and root-cause hypotheses separate. Every diagnostic must link to evidence and state capture limitations.
3. Preserve UDP datagram, TCP stream and SCTP association semantics independently; never infer an application protocol from a port alone.
4. Do not claim receiver-side RTP loss, jitter or MOS without applicable RTCP feedback and validated direction/SSRC mapping.
5. Every feature change goes through a short-lived branch and PR with exact-head Parser CI, Project Integrity, privacy/plaintext checks and relevant parity/performance tests.
6. GitHub is the durable project memory. Each work session updates `PROJECT_STATE.json`, the engineering console and a dated handoff memo. The continuation phrase is: **“按 GitHub 的项目计划和工作方法进行推进。”**

## Reusable TCP foundation

Existing TCP parsing, stream reassembly, resource budgets, PCAP/PCAPNG file-backed reading and server-side report paging remain reusable shared infrastructure. Do not interpret these historical TCP milestones as proof that the new IMS workflow is already complete.


### 2026-12-10 PR #36 merge and D1 handoff

PR #36 was merged to main at e9f7a7ea after exact-head Python 3.10–3.13, strict TShark 5.0.0 selected-field synthetic oracle, TCP 10 MiB benchmark and Project Integrity passed. This is not authorized field-PCAP parity or production acceptance. D1-B source/version/license research: [mature-tool semantics review](docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md). D1-C proposed decision: [Decoder Adapter ADR-36](docs/36_Decoder_Adapter候选评估与集成决策ADR.md). Production decoder remains NOT_SELECTED.
