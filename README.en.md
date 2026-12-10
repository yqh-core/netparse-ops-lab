# NetParse Ops Lab — evidence-first network and communications troubleshooting

NetParse Ops Lab is a lightweight, local-first PCAP/PCAPNG analysis project. Product direction is driven by real operator problems and verified capabilities from mature open-source tools. The goal is not to recreate Wireshark, HOMER or VoIPmonitor; it is to connect protocol facts into a clear, evidence-linked troubleshooting workflow.

## Current status — 2026-12-10

| Area | Status |
| --- | --- |
| Local preview | v0.3.1 Preview; not a production deployment |
| Existing foundation | PCAP/PCAPNG ingestion, packet decoding, TCP sessions/reassembly, resource budgets, server-side report paging, API and UI |
| Wired dispatch / IMS requirements | D0 field-capture review and target architecture documented |
| SIP / SDP / RTP / RTCP business analysis | Planned; production-level protocol/state-machine implementation not yet delivered |
| SCTP / Diameter Base, Cx and Sh | Observed in the authorized field capture; D1 decoder comparison is pending |
| Decoder selection | Not selected; fixed-version TShark parity and mature-tool workflow comparison are the next gate |
| TCP lifecycle | First offline-EOF slice merged; cleanup, late FIN/RST data, tuple reuse, slow-consumer and soak work remain paused, not complete |

The field capture showed REGISTER challenge/retry/200, SUBSCRIBE/NOTIFY, INVITE/100/180/200/ACK, multiple GroupAS-related SIP Dialogs, two SDP-associated RTP media legs, RTCP SR/SDES, and Diameter Cx/Sh over SCTP. It contained 2,019 RTP packets and six SR/SDES compound RTCP datagrams; no RR/XR was observed, so the capture does not support receiver-side loss, jitter or MOS conclusions.

The original capture contains SIP Digest material and a cleartext SNMP community. It is not committed to this public repository. Shared regression fixtures must be synthetic or sanitized.

## Wired dispatch workflow

The target workflow covers:

1. Capture completeness, interfaces, direction, timestamps and observation points.
2. Link/network access and service discovery: Ethernet/VLAN, ARP/ND, IPv4/IPv6, ICMP, DHCP/DNS when present.
3. Transport: UDP, TCP and SCTP, with distinct semantics.
4. IMS registration and subscription: REGISTER, 401/407 challenge/retry, 200, SUBSCRIBE/NOTIFY.
5. SIP call control: INVITE, 100 Trying, 180 Ringing, 183 Session Progress, PRACK/RAck, final 2xx, ACK, CANCEL and BYE.
6. Versioned SDP offer/answer and per-media-section negotiation.
7. SDP-linked RTP/RTCP analysis by media leg, direction, SSRC and payload type.
8. Conditional core-network and dispatch extensions only when supported by the capture and topology.

A SIP 401/407 challenge is not automatically a registration failure. A 180 or 183 response does not prove that media is flowing. An INVITE 200 OK does not prove ACK completion or bidirectional RTP. A Call-ID alone is not the identity of an entire dispatch business call.

## Architecture and research

- [IMS requirements and protocol inventory](docs/23_有线调度IMS通信运维需求与协议清单.md)
- [Target architecture and module boundaries](docs/24_有线调度通信运维工具目标架构.md)
- [Protocol state machines and troubleshooting knowledge base](docs/26_有线调度协议状态机与故障知识库规范.md)
- [DISPATCH-IMS-02 decoder comparison POC plan](docs/27_DISPATCH-IMS-02成熟解码器对照POC实施计划.md)
- [Field-capture review and evidence limits](docs/research/ims_dispatch_field_capture_analysis_2026-12-10.md)
- [Market/user problem and open-source audit](docs/research/ims_dispatch_open_source_market_audit_2026-12-10.md)
- [Long-term R&D control tower](docs/11_长期研发总控台.md)

The initial comparison roles are: Wireshark/TShark as a structured decoder oracle; sngrep as a SIP ladder/workflow reference; HOMER as a multi-source call-correlation and QoS workflow reference; VoIPmonitor sniffer as an RTP/RTCP metric reference; and SIPp as a deterministic traffic/test generator. No production decoder or bundled third-party executable has been selected.

## Next milestone: DISPATCH-IMS-02 / D1

The next task is to compare a fixed TShark version against sanitized or synthetic fixtures for SIP, SDP, RTP, RTCP, SCTP and Diameter; validate SIP dialog/ladder behavior with sngrep; compare media-quality workflow and metric boundaries with HOMER/VoIPmonitor; and review licenses, privacy, Windows deployment, performance and failure behavior. Only after that gate will the project freeze the minimal business-fact schema and decoder-adapter decision.

No SIP/SDP/RTP/RTCP/SCTP/Diameter production parser should be described as delivered before its code, tests, oracle comparison and GitHub CI gates pass.

## Repository structure

- docs/ — product requirements, architecture, ADRs, research, roadmap and handoff records
- work/NetParse-Ops-Lab/ — active application source, tests, web UI and local-preview instructions
- src/ — immutable source snapshots for published preview versions
- releases/ — versioned packages and checksums
- tools/i18n/ — bilingual terminology resources
- PROJECT_STATE.json — machine-readable current project state

## Working rules

1. Keep main as the canonical baseline; use short-lived branches and PRs for changes.
2. At each session start, read the current repository state, control tower and referenced work package.
3. At each session close, sync code, tests, reports, decisions, PROJECT_STATE and a dated handoff memo to GitHub.
4. Read back changed files and report exact commits and actual CI status. Never claim a test or integration ran when it did not.
5. Do not use WSL for the current GitHub-native remote workflow.
6. Do not upload original field captures or credentials to the public repository.
7. Separate implemented, planned, unverified and not-observed capabilities.

To resume the project in a new conversation, say: **“按 GitHub 的项目计划和工作方法进行推进”**.
