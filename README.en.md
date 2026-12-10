# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG troubleshooting platform built around real network and communications operations workflows.**

The project combines a reusable TCP/PCAP foundation with a wired-dispatch IMS profile. It correlates capture quality, network transport, SIP registration and transactions, SDP revisions, RTP/RTCP media, SCTP/Diameter evidence, and release into an evidence-backed operator workflow. It is not intended to duplicate Wireshark, sngrep, HOMER or VoIPmonitor.

## Current status — 2026-12-11

- **Product baseline:** v0.3.1 local Preview; no production release is claimed. Current main state is authoritative.
- **Current work package:** DISPATCH-IMS-D1. See the [productization baseline](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md) and [HOMER HEP runtime plan](docs/41_D1B_HOMER_HEP摄取与查询实测计划.md).
- **Merged mature-tool comparisons:** sngrep 1.10.0 SIP ladder/Dialog; VoIPmonitor Sniffer 2026.11.0 CDR/RTP/RTCP; TShark 5.0.0 synthetic field oracle.
- **PR #43:** merged at b7fb5934d2c9380baca40799889a632eee9365ed. Python 3.10–3.13, TShark, VoIPmonitor, Project Integrity and TCP/scale gates passed.
- **PR #46:** merged at 0e59c7e71525062e1a651f5d1c43682e7bb2481f. Added the sustained connected-audio synthetic scenario and a mandatory connected CDR count. VoIPmonitor found 5 CDRs, 1 connected CDR with 4.0 s duration, 3 RTP stream rows and 2 RTCP nonzero rows; sngrep and TShark checks also passed.
- **TCP/scale evidence:** both PRs completed 100 MiB on-demand details, server-side paging, same-SHA A/B and high-cardinality interval tests with parity true. Post-merge main Parser Python 3.10–3.13, TShark, sngrep, VoIPmonitor and Project Integrity have passed; the main TCP mode benchmark run 48593152143 was still running at the latest readback.
- **HOMER:** HEP ingest/query runtime comparison has not yet run. The next task is to replay synthetic PCAP through heplify into HOMER HEP ingest and verify REGISTER / Call-ID queries; HOMER is not a raw-PCAP parser.
- **D1-A:** authorized sanitized field-PCAP frame/field/value/offset parity remains blocked.
- **D1-C:** production decoder is NOT_SELECTED pending license, distribution, platform, privacy, resource, timeout/cancellation/cleanup and fallback gates.
- **Knowledge base:** v1.5.0 has 20 rules (12 active / 8 planned); all 12 active rules remain synthetic-regression-only; field-confirmed = 0 and production-verified = 0.
- **Capture safety:** do not commit original captures containing SIP authentication material, cleartext SNMP communities, real identities, sensitive AVPs or audio to public GitHub, CI artifacts or ordinary logs.

## Wired-dispatch architecture and handoff

- [Productization and execution baseline](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [HOMER 11 HEP ingest/query runtime plan](docs/41_D1B_HOMER_HEP摄取与查询实测计划.md)
- [2026-12-11 research update](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md)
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
