# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG troubleshooting platform built around real network and communications operations workflows.**

The project combines a reusable TCP/PCAP foundation with a wired-dispatch IMS profile. It correlates capture quality, network transport, SIP registration and transactions, SDP revisions, RTP/RTCP media, SCTP/Diameter evidence, and release into an evidence-backed operator workflow. It is not intended to duplicate Wireshark, sngrep, HOMER or VoIPmonitor.

## Current status — 2026-12-11

- **Product baseline:** v0.3.1 local Preview; no production release is claimed. Current work package: DISPATCH-IMS-D1.
- **Merged comparisons:** sngrep 1.10.0 SIP ladder/Dialog; VoIPmonitor Sniffer 2026.11.0 CDR/RTP/RTCP; TShark 5.0.0 synthetic oracle. PR #43 and #46 are merged.
- **HOMER HEP runtime:** PR #48 head 1fb6f8a2716b822f5df588fdd8c99a3f6ce93a02 has a successful HOMER 11.0.367 + heplify 2.1.2 synthetic runtime. HOMER SQL returned 7 SIP call rows, 1 INVITE/200, 2 BYE, 4 REGISTER and 6 RTCP rows; the first query happened before the first Parquet flush and was retried once successfully.
- **HOMER evidence boundary:** This used writer-only HEP ingest and DuckLake SQL CLI. Coordinator/Web UI, multi-sensor clock correlation and RTP packet-level sequence analysis were not tested. HOMER is not treated as a raw-PCAP parser or a NetParse runtime dependency.
- **PR #48 remaining gate:** Python 3.10–3.13, TShark 5.0.0 and Project Integrity passed; the TCP 10 MiB benchmark was still running at the latest exact-head readback. The PR is not yet merged.
- **D1-A:** authorized sanitized field-PCAP frame/field/value/offset parity remains blocked.
- **D1-C:** production decoder remains NOT_SELECTED pending license, distribution, platform, privacy, resource, timeout/cancellation/cleanup and fallback gates.
- **Knowledge base:** v1.5.0 has 20 rules (12 active / 8 planned); all 12 active rules remain synthetic-regression-only; field-confirmed = 0 and production-verified = 0.
- **Capture safety:** never commit original captures containing SIP authentication material, cleartext SNMP communities, real identities, sensitive AVPs or audio to public GitHub, CI artifacts or ordinary logs.

## Wired-dispatch architecture and handoff

- [Productization and execution baseline](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [HOMER HEP runtime result and limits](docs/41_D1B_HOMER_HEP摄取与查询实测计划.md)
- [HOMER/HEP tool-chain research](docs/research/ims_dispatch_hep_tool_chain_and_homer_data_model_2026-12-11.md)
- [D1-B tool comparison plan](docs/38_D1-B同语料工具对照执行计划与覆盖边界.md)
- [Troubleshooting knowledge base and risk model](docs/27_通信运维故障知识库与风险诊断规范.md)
- [Protocol matrix and staged acceptance](docs/28_有线调度协议分析矩阵与验收计划.md)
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
