# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG troubleshooting platform built around real network and communications operations workflows.**

The project combines a reusable TCP/PCAP foundation with a wired-dispatch IMS profile. It correlates capture quality, network transport, SIP registration and transactions, SDP revisions, RTP/RTCP media, SCTP/Diameter evidence, and release into an evidence-backed operator workflow. It is not intended to duplicate Wireshark, sngrep, HOMER or VoIPmonitor.

## Current status — 2026-12-11

- **Product baseline:** v0.3.1 local Preview; current work package: DISPATCH-IMS-D1. Latest main HEAD: `5cef7c60c2ee52d789930d603f41810cdd4a217a`.
- **Merged:** PR #44 productization baseline, PR #43 VoIPmonitor runtime, PR #46 connected-media corpus, and PR #47 HOMER HEP plan/session handoff.
- **VoIPmonitor:** Sniffer 2026.11.0 identified 5 CDRs, 1 connected call with `connected_seconds=4.0`, 3 RTP stream rows and 2 RTCP-nonzero rows from the 248-frame synthetic corpus.
- **Mainline gates:** On code baseline `0e59c7e71525062e1a651f5d1c43682e7bb2481f`, Python 3.10–3.13, TShark 5.0.0, sngrep 1.10.0, VoIPmonitor 2026.11.0, TCP 10 MiB benchmark and Project Integrity all passed. The subsequent documentation-only main commit `5cef7c6` also passed Project Integrity.
- **HOMER/HEP:** HOMER 11.0.367 + heplify 2.1.2 completed PCAP replay → HEP → HOMER DuckLake SQL queries on PR #48 code head `7db471c`: SIP call rows=7, INVITE 200=1, BYE=2, REGISTER=4, RTCP=6; all five thresholds passed. The first SQL poll occurred before Parquet flush; retry 2 succeeded (attempts=2, transient failures=1). PR #48 later became dirty against updated main due overlapping documentation/state edits. The workflow, comparator, tests and evidence are being re-run from a clean branch based on latest main: `feat/d1b-homer-hep-runtime-rebased-2026-12-11`. Prior-head PASS is not a substitute for new exact-head gates.
- **D1-A:** authorized sanitized field-PCAP frame/field/value/offset parity remains blocked.
- **D1-C:** production decoder remains NOT_SELECTED pending license, distribution, platform, privacy, resource, timeout/cancel/cleanup and fallback gates.
- **Knowledge base:** 20 rules (12 active / 8 planned); 12 active rules remain synthetic-only; field-confirmed=0 and production-verified=0.
- **Privacy:** never commit original captures containing SIP Digest, SNMP communities, real subscriber identities, sensitive AVPs or audio to public GitHub, CI artifacts, ordinary logs or external SaaS.

Current handoff: [productization baseline](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md), [HOMER HEP acceptance](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md), [D1-B handoff](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md), and [HEP research](docs/research/ims_dispatch_hep_tool_chain_and_homer_data_model_2026-12-11.md).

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
