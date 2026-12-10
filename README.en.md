# NetParse Ops Lab

**An evidence-driven PCAP/PCAPNG analysis workbench for network and wired-dispatch communications operations.**

The product combines a proven TCP/PCAP foundation with mature SIP, media and telemetry tools. It follows the operator's full workflow: capture quality → L2/L3 → transport → registration → SIP transactions and Dialogs → SDP offer/answer → RTP/RTCP media → in-call control → release. It complements rather than replaces Wireshark/TShark, sngrep, VoIPmonitor and HOMER.

## Current status — 2026-12-11

**Current work package: DISPATCH-IMS-D2.1.** Main HEAD: e5a65e371d299f7bec2de2662d90bb3eb9eef997. Product baseline: v0.3.1 local Preview, not a production release.

- PR #50 merged HOMER 11.0.367 + heplify 2.1.2 HEP ingest/query runtime. HOMER run #11, main Parser CI #616 and Project Integrity #792 passed.
- PR #49 merged the D2 capture/link/transport roadmap.
- PR #53 merged SLL v1 packet/hardware/address metadata and truncation diagnostics, plus QinQ/VLAN/SLL/SLL2 regressions. Exact-head Parser CI #618 and Integrity #796 passed.
- Post-merge Project Integrity #806 passed. Main Parser CI #622 was still running at last check: Python 3.10–3.13 passed; the TShark IMS oracle passed; TCP benchmark was still running.
- The existing TShark CI job validates the IMS corpus, not the new L2 fields. A dedicated D2.1.1 LinkType/VLAN/SLL/SLL2/Raw-IP/PCAPNG field/value/PDML-offset oracle is the next task; full D2.1 is not yet complete.
- D1-A authorized sanitized field-PCAP parity remains BLOCKED. D1-C production decoder remains NOT_SELECTED.
- Knowledge catalog v1.5.0 has 20 rules (12 active / 8 planned); all active rules are synthetic-only, field-confirmed=0 and production-verified=0.

## Architecture and handoff

- [Product requirements and end-to-end workflow](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [Protocol stage matrix and fault KB](docs/28_有线调度协议分析矩阵与验收计划.md)
- [Fault and risk rule specification](docs/27_通信运维故障知识库与风险诊断规范.md)
- [HOMER HEP runtime evidence](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md)
- [D2 capture/link/transport roadmap](docs/43_D2抓包链路与承载层扩展计划.md)
- [D2.1.1 LinkType/TShark and PCAPNG acceptance plan](docs/44_D2.1.1_LinkType_TShark对拍与PCAPNG多接口验收计划.md)
- [Mature-tool and operator evidence research](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md)
- [D2 coverage review](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [Machine-readable project state](PROJECT_STATE.json) · [Engineering console](docs/11_长期研发总控台.md)
- [Session handoff](docs/conversations/2026-12-11_D2.1链路层对拍与项目状态同步纪要.md)

## Analysis principles

1. Check capture point, LinkType, snaplen, VLAN stack, interface metadata, timestamp quality and truncation before application diagnosis.
2. Correlate SIP responses by transaction, CSeq method, branch, tags and direction. 180 does not prove physical ringing; 183 may carry early media; PRACK is only required for reliable provisional responses.
3. Track every SDP revision and media section independently. Associate RTP per media leg, direction and SSRC.
4. Packet visibility is not proof of host socket receipt, application consumption or endpoint playback.
5. Keep severity, confidence and capture completeness separate; findings cite frames/fields and suggest only 1–3 next checks.
6. UDP datagrams, TCP streams and SCTP association/user messages retain distinct reassembly semantics.
7. Synthetic regression, field-confirmed evidence and production verification are separate acceptance levels.
8. Every session synchronizes PROJECT_STATE, README, document index and dated handoff. Continue with: “按 GitHub 的项目计划和工作方法进行推进。”
