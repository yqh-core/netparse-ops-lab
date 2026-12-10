# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG troubleshooting platform built around real network and communications operations workflows.**

The project combines a reusable TCP/PCAP foundation with a wired-dispatch IMS profile. It correlates capture quality, network transport, SIP registration and transactions, SDP revisions, RTP/RTCP media, SCTP/Diameter evidence, and release into an evidence-backed operator workflow. It is not intended to duplicate Wireshark, sngrep, HOMER or VoIPmonitor.

## Current status — 2026-12-11

- **Product baseline:** v0.3.1 local Preview. Current engineering line: DISPATCH-IMS-D2.
- **D1-B synthetic tool comparisons:** TShark 5.0.0, sngrep 1.10.0, VoIPmonitor 2026.11.0 and HOMER 11.0.367 + heplify 2.1.2 have successful runtime evidence.
- **HOMER result:** a 248-frame synthetic PCAP was replayed through HEP ingest; DuckLake SQL returned 7 SIP call rows, 1 INVITE/200, 2 BYE, 4 REGISTER and 6 RTCP rows. One pre-Parquet-flush query was retried successfully. Coordinator/Web UI, multi-sensor correlation and RTP packet-level sequence were not tested.
- **PR #52 / D2.1:** adds full Linux SLL v1 (LinkType 113) metadata and regression cases for VLAN/QinQ, truncated VLAN, SLL/SLL2, raw IP, and PCAPNG interface_id vs SLL2 kernel interface_index. Exact-head CI is running; not merged yet.
- **D2 boundary:** existing VLAN/QinQ, SLL2, IPv4/IPv6 fragment detection remain; do not rewrite them. Build deterministic tests/field-offset evidence first. Defer IP fragment reassembly and SCTP I-DATA until requirements and resource budgets are justified.
- **D1-A:** authorized sanitized field-PCAP parity remains blocked.
- **D1-C:** production decoder remains NOT_SELECTED.
- **Knowledge base:** v1.5.0 has 20 rules (12 active / 8 planned); all active rules remain synthetic-regression-only; field-confirmed = 0 and production-verified = 0.

## Wired-dispatch architecture and handoff

- [Productization baseline](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [D2 capture/link/transport roadmap](docs/43_D2抓包链路与承载层扩展计划.md)
- [D2 mature-tool coverage research](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [HOMER HEP runtime result](docs/41_D1B_HOMER_HEP摄取与查询实测计划.md)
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
