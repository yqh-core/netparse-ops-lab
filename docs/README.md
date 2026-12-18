{
  "schema_version": 1,
  "last_updated": "2026-12-18",
  "project": {
    "name": "NetParse Ops Lab",
    "repository": "yqh-core/netparse-ops-lab",
    "default_branch": "main",
    "visibility": "public",
    "purpose": "An evidence-driven network and communications protocol analysis platform that integrates mature open-source capabilities around complete operator workflows, including wired dispatch/IMS registration-to-call-to-media-to-release analysis."
  },
  "product_strategy": {
    "primary_goal": "Build simple, evidence-linked network and communications operations analysis workflows by researching real operator problems, integrating mature open-source decoders/analyzers, and correlating protocols into complete service/business timelines.",
    "primary_audience": "Network and communications operations teams, NOC/support staff, voice/dispatch operations, network engineers and technical staff troubleshooting PCAPs and service communication failures.",
    "product_shape": "A lightweight local-first PCAP/PCAPNG analyzer with mature decoder adapters, normalized protocol facts, cross-protocol business/session correlation, evidence-first diagnostics, and plain-language next checks.",
    "research_sources": [
      "Reddit and specialist networking communities",
      "Wireshark and packet-analysis forums",
      "Server Fault and technical Q&A forums",
      "GitHub Issues, Discussions, source code, tests, pull requests and project activity",
      "Existing 2026-11-27 nine-sheet / 389-record research register",
      "Public PCAP samples and user-authorized field captures",
      "VoIP/SIP specialist communities and operator forums",
      "GitHub issues/discussions/source/tests for sngrep, HOMER/SIPCAPTURE, Asterisk, Kamailio, VoIPmonitor and SIPp",
      "3GPP IMS specifications and IETF SIP/SDP/RTP/RTCP RFCs (technical validation, not standalone market demand)",
      "User-authorized complete wired dispatch registration/call/media/release PCAP or PCAPNG traces",
      "docs/research/ims_dispatch_operator_workflow_research_2026-12-10.md"
    ],
    "engineering_principles": [
      "Market/user problem evidence precedes feature design and implementation.",
      "Reuse mature open-source parsers, analyzers and workflows before writing replacements.",
      "Keep user reports, repository capabilities, product claims, standards and analyst inference as separate evidence classes.",
      "Do not infer market demand from GitHub stars, feature counts or RFC coverage alone.",
      "Implement only the smallest integration gap that improves a validated operator workflow.",
      "Always link findings to the source, date, tool/version and a repeatable validation case.",
      "Explain what a capture proves and what extra host/device/capture-point evidence is still needed."
    ],
    "evidence_policy": {
      "A": "At least two independent, traceable user cases plus corroborating mature-tool/code evidence.",
      "B": "One detailed real-world user case with independent technical/tool corroboration.",
      "C": "Competitor feature, search hit, standard or analyst hypothesis alone; research lead only, not an implementation requirement."
    },
    "integration_candidates": [
      "Wireshark/TShark",
      "Zeek",
      "Suricata",
      "Arkime",
      "Malcolm",
      "PcapPlusPlus",
      "GoPacket",
      "PcapAnalyzer",
      "sngrep",
      "HOMER / SIPCAPTURE",
      "VoIPmonitor sniffer",
      "SIPp",
      "Kamailio (reference/test system)",
      "Asterisk (reference/test system)"
    ],
    "integration_rule": "Candidate list only. Audit current code, tests, maintenance, license, privacy, performance and deployment before adoption. Prefer decoder adapters and evidence-linked workflow integration. Do not copy or bundle GPL/AGPL/commercial components without explicit license and distribution review.",
    "scope_rule": "Use the existing TCP/PCAP implementation as shared foundation and the wired-dispatch workflow as a business Profile. Keep UDP datagrams, TCP sequence-space stream reassembly and SCTP association/chunk semantics distinct. Confirm additional protocols from real captures and operator problems; do not blanket-implement the candidate list.",
    "engine_selection_status": "NOT_SELECTED — no production decoder approved; D1-C awaits runtime evidence and license, distribution, platform, privacy, resource, timeout/cancellation and fallback review.",
    "product_profiles": {
      "wired_dispatch_ims": {
        "status": "B2-A/B, PR #105 and PR #108 merged; B3-1 PR #110 section-aware RTP/RTCP matching and RTCP report-target scoping under final exact-head TCP A/B/adversarial validation. Next B3-1 MID/BUNDLE membership validation, B3-2 RTP MediaLeg, B3-3 RTCP relation, B3-4 cross-observation media candidate, B4 lifecycle, then D2.5-A transport Findings and D2.5-B KB. D1-A field parity blocked; D1-C decoder not selected; active KB synthetic only; HOMER security compatibility pending.",
        "goal": "Analyze a complete wired dispatch endpoint communication lifecycle from network access/registration through SIP call setup, SDP negotiation, RTP/RTCP media and release.",
        "initial_protocol_candidates": [
          "Ethernet",
          "802.1Q VLAN",
          "ARP",
          "IPv4",
          "IPv6",
          "ICMP",
          "DHCP",
          "DNS",
          "UDP",
          "TCP",
          "SIP",
          "SDP",
          "RTP",
          "RTCP",
          "RTP telephone-event"
        ],
        "conditional_protocol_candidates": [
          "TLS",
          "IPsec ESP",
          "SRTP",
          "RTCP-XR",
          "Diameter Cx/Rx/Sh",
          "SCTP",
          "H.248/Megaco",
          "MGCP",
          "ISUP/SIGTRAN",
          "SIPREC",
          "MCPTT",
          "IGMPv2/v3",
          "MLDv1/v2",
          "PIM",
          "VLAN IGMP Snooping"
        ],
        "implementation_gate": "PR #30 merged to main at e94898f087950bc507730e3f1e73ec4db68daf53. Exact PR-head Parser CI 48547575016 and Project Integrity 48547575059 passed; post-merge main Parser CI 48548833393 and Project Integrity 48548833267 passed. These checks validate the POC and selected-field synthetic TShark 5.0.0 oracle only. Authorized field-PCAP frame/field/value/offset parity, mature-tool semantic comparison, decoder-adapter license/deployment/privacy/performance ADR, field-confirmed KB rules and production acceptance remain pending. Incremental architecture review: docs/34_有线调度通信运维架构优化审查与执行路线.md.",
        "reference_documents": [
          "docs/23_有线调度IMS通信运维需求与协议清单.md",
          "docs/24_有线调度通信运维工具目标架构.md",
          "docs/research/ims_dispatch_open_source_market_audit_2026-12-10.md",
          "docs/research/ims_dispatch_field_capture_analysis_2026-12-10.md",
          "docs/25_有线调度完整通话抓包交接模板.md",
          "docs/26_有线调度通信运维总体架构与端到端流程.md",
          "docs/27_通信运维故障知识库与风险诊断规范.md",
          "docs/28_有线调度协议分析矩阵与验收计划.md",
          "docs/conversations/2026-12-10_通信运维架构知识库与协议矩阵推进.md",
          "docs/29_有线调度IMS解码POC与数据合同.md",
          "docs/30_有线调度协议精细分析与故障知识库执行计划.md",
          "docs/31_有线调度运维分析工作流与首批故障规则.md",
          "docs/research/ims_dispatch_open_source_market_update_2026-12-10.md",
          "docs/conversations/2026-12-10_有线调度SIP生命周期状态机与界面证据推进.md",
          "docs/32_有线调度通信运维架构复核与下一阶段执行基线.md",
          "docs/conversations/2026-12-10_有线调度通信运维架构复核与计划同步.md",
          "docs/conversations/2026-12-10_IMS解码POC干净分支重建进度交接.md",
          "docs/33_有线调度IMS合并后基线与D1执行计划.md",
          "docs/34_有线调度通信运维架构优化审查与执行路线.md",
          "docs/37_有线调度IMS端到端分析实施计划与架构更新.md",
          "docs/conversations/2026-12-10_有线调度IMS架构增量复核与下一阶段路线.md",
          "docs/38_D1-B同语料工具对照执行计划与覆盖边界.md",
          "docs/conversations/2026-12-10_D1-B工具运行对照与下一阶段执行交接.md",
          "docs/conversations/2026-12-10_D1B-sngrep工具运行对照第一切片.md",
          "docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md",
          "docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md",
          "docs/conversations/2026-12-11_有线调度通信运维全局复核与PR43执行记录.md",
          "docs/41_D1B_HOMER_HEP摄取与查询实测计划.md",
          "docs/40_D1B已接通媒体场景与VoIPmonitor验收切片.md",
          "docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md",
          "docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md",
          "docs/research/ims_dispatch_hep_tool_chain_and_homer_data_model_2026-12-11.md",
          "docs/conversations/2026-12-11_D1B-HOMER-HEP运行对照与接续纪要.md",
          "docs/43_D2抓包链路与承载层扩展计划.md",
          "docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md",
          "docs/conversations/2026-12-11_通信运维工具架构与D2接续纪要.md",
          "docs/45_有线调度通信运维架构复核与协议工作包执行基线.md",
          "docs/conversations/2026-12-11_有线调度通信运维架构复核_协议工作包与市场调研纪要.md"
        ],
        "field_capture_confirmed_protocols": [
          "Linux SLL2 (LinkType 276; mixed Loopback and Ethernet observations)",
          "IPv4",
          "IPv6",
          "ARP",
          "ICMP",
          "TCP",
          "UDP",
          "SCTP",
          "SIP over UDP",
          "SDP",
          "RTP",
          "RTCP",
          "Diameter Base",
          "Diameter Cx (Application-ID 16777216)",
          "Diameter Sh (Application-ID 16777217)",
          "SNMPv1",
          "SNMPv2c",
          "DNS",
          "NTP",
          "mDNS",
          "NBNS",
          "SSDP",
          "TIPC",
          "LLC"
        ],
        "field_capture_not_observed": [
          "DHCP",
          "SIP over TCP",
          "TLS/SIPS",
          "IPsec ESP",
          "SRTP",
          "RTCP-XR",
          "IGMP/MLD",
          "MCPTT"
        ],
        "observed_but_unclassified": [
          "TCP application traffic on ports 9999/8503; protocol not classified and must not be inferred from port"
        ],
        "capture_analysis": {
          "report": "docs/research/ims_dispatch_field_capture_analysis_2026-12-10.md",
          "conversation_memo": "docs/conversations/2026-12-10_有线调度真实PCAP复盘与实施路线更新.md",
          "privacy": "Original capture contains SIP Digest material and cleartext SNMP community; original PCAP and credentials are not committed to the public repository.",
          "independent_oracle_status": "PARTIAL — fixed TShark 5.0.0 synthetic IMS selected-field strict match passed on PR #30 code. Full authorized sanitized field-PCAP frame/field/offset parity remains pending.",
          "key_facts": {
            "frame_count": 45825,
            "duration_seconds": 51.523658,
            "link_type": 276,
            "loopback_frames": 28252,
            "ethernet_frames": 17573,
            "sip_udp_datagrams": 149,
            "sctp_packets": 80,
            "diameter_data_chunks": 62,
            "rtp_packets": 2019,
            "rtcp_compound_datagrams": 6,
            "correlated_sip_dialog_groups": 3,
            "media_legs": 2
          }
        },
        "code_modularity": {
          "status": "REFACTOR_DECISION_DOCUMENTED",
          "file": "work/NetParse-Ops-Lab/netparse/communications.py",
          "approximate_lines": 3980,
          "approximate_bytes": 223000,
          "decision": "Keep the current entry as a compatibility facade. Freeze JSON/golden/frame contracts and gradually extract SIP transactions, Dialogs, RegistrationBinding, SDP timeline, media mapping, SCTP/Diameter correlation, DispatchCall lifecycle and diagnostics one responsibility per PR. Do not rewrite wholesale."
        },
        "knowledge_catalog_status": {
          "version": "1.5.0",
          "total_rules": 20,
          "active": 12,
          "planned": 8,
          "active_validation_status": "synthetic_regression_only",
          "field_confirmed_rules": 0,
          "production_verified_rules": 0,
          "note": "Verified directly from work/NetParse-Ops-Lab/netparse/knowledge/ims_rules_v1.json on 2026-12-10. Active means enabled in the POC rule directory, not field-confirmed or production-verified."
        },
        "mature_tool_snapshot": {
          "as_of": "2026-12-11",
          "tshark": "5.0.0 fixed synthetic oracle; PR #43 and PR #46 exact-head synthetic runs SUCCESS",
          "sngrep": "1.10.0 (2026-11-25; offline runtime comparison merged; PR #46 exact-head replay SUCCESS)",
          "homer": "11.0.367 (official release 2026-10-20); HOMER HEP runtime PASS on PR #48 code head 7db471ca4b6c08c818c8e477dd4b6ef3218e83e2 using heplify 2.1.2 (2026-11-25)",
          "voipmonitor_sniffer": "2026.11.0 (2026-11-06; PR #43 and #46 offline runtime; #46 connected-call CDR gate SUCCESS)",
          "pcapplusplus": "v26.07 (2026-07-23)",
          "sipp": "v3.8.0 (official GitHub release page marked Latest; published 2026-10-13; direct release-page verification completed 2026-12-11; deterministic scenario generator only)",
          "production_engine": "NOT_SELECTED",
          "runtime_status": "TShark 5.0.0 synthetic oracle SUCCESS; sngrep 1.10.0 runtime SUCCESS on main; VoIPmonitor 2026.11.0 connected-call CDR runtime SUCCESS on main; HOMER 11.0.367 + heplify 2.1.2 HEP ingest/query runtime SUCCESS on main merge 06b8898 (run #11); main Parser CI #616 SUCCESS; Project Integrity #792 SUCCESS. Synthetic workflow evidence only; not field parity or production acceptance.",
          "sngrep_runtime_status": "COMPLETE_MERGED_TO_MAIN; post-merge main run 48593152153 SUCCESS",
          "voipmonitor_runtime_status": "COMPLETE_MERGED_TO_MAIN; PR #46 runtime SUCCESS; 5 CDR / 1 connected / 3 RTP streams / 2 RTCP nonzero rows; connected duration 4.0 s; synthetic only; post-merge main run 48593152158 SUCCESS",
          "homer_runtime_status": "PR #50 merged to main at 06b8898fc152796b3673de1ce33819c329b2c84e. Main post-merge HEP workflow run #11 / 48597849682 SUCCESS (HOMER 11.0.367 + heplify 2.1.2; deterministic synthetic PCAP -> HEP -> local HOMER DuckLake queries; privacy cleanup passed). Parser CI #616 / 48597849501 SUCCESS across Python 3.10–3.13, TShark 5.0.0 oracle and TCP 10 MiB benchmark; Project Integrity #792 / 48597849591 SUCCESS. HEP counters from the earlier identical comparator run: SIP call rows 7, INVITE 200=1, BYE=2, REGISTER=4, RTCP=6; keep these as synthetic comparator evidence, not field proof.",
          "sngrep_source_review": {
            "version": "1.10.0",
            "source_commit": "3b5a62b27b1851784a9bd8d358828164f46d1793",
            "source_commit_date": "2026-11-25",
            "public_todo_areas": [
              "IP fragment reassembly ordering/memory",
              "TCP SIP message framing and multiple messages per segment",
              "long-run memory",
              "RTP direction association",
              "RTCP parsing/presentation"
            ],
            "boundary": "Useful call-flow comparator; not a defect-free parser oracle."
          },
          "source_review_notes": {
            "as_of": "2026-12-11",
            "sngrep": "1.10.0 source commit 3b5a62b27b1851784a9bd8d358828164f46d1793; public TODO still notes IP fragmentation ordering, TCP SIP framing, long-run memory, RTP direction and RTCP display issues.",
            "sipp": "Official v3.8.0 release page verified as Latest on 2026-12-11; search-index result showing v3.7.9 was stale.",
            "voipmonitor": "Capture troubleshooting calls out mirrored ingress/egress, VLAN/snaplen, sensor id, bond/physical interfaces, offload, drops and packet ordering as diagnostic prerequisites.",
            "evidence_boundary": "These public cases and TODO items are design evidence, not representative frequency or market-share statistics."
          }
        },
        "merge_status": {
          "pr_number": 30,
          "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/30",
          "merged_at": "2026-12-10T12:45:01Z",
          "merge_commit": "e94898f087950bc507730e3f1e73ec4db68daf53",
          "pr_head": "968d8525cd980ff1ec6bfaf9143aabb9e981ae31",
          "pr_parser_ci_run": 48547575016,
          "pr_project_integrity_run": 48547575059,
          "post_merge_parser_ci_run": 48548833393,
          "post_merge_project_integrity_run": 48548833267,
          "status": "MERGED_AND_POST_MERGE_CI_GREEN",
          "acceptance_boundary": "Synthetic oracle and automated tests pass. Authorized field-PCAP parity, mature-tool semantic review, license/deployment ADR, field-confirmed KB and production validation remain open.",
          "pr50": {
            "number": 50,
            "status": "MERGED",
            "merge_commit": "06b8898fc152796b3673de1ce33819c329b2c84e",
            "main_homer_runtime_run": 48597849682,
            "main_parser_ci_run": 48597849501,
            "main_project_integrity_run": 48597849591,
            "acceptance": "HOMER HEP synthetic runtime, Parser CI and Project Integrity all SUCCESS on main merge. No authorized field PCAP parity or production decoder approval implied."
          },
          "pr49": {
            "number": 49,
            "status": "MERGED",
            "merge_commit": "105c95f8d801c61d766e8c5ef0379dba5fac605e",
            "scope": "D2 capture/link/transport roadmap and research, documentation only."
          },
          "pr53": {
            "number": 53,
            "status": "OPEN",
            "head_branch": "feat/d2-link-layer-metadata-clean-2026-12-11",
            "head_sha": "6dd791cb200ea379c2accdb267794b52f31f399d",
            "scope": "SLL v1 metadata + VLAN/QinQ/SLL/SLL2 deterministic tests; exact-head CI pending."
          }
        },
        "architecture_baseline_document": "docs/37_有线调度IMS端到端分析实施计划与架构更新.md",
        "latest_merged_scenario_pr": 39,
        "latest_verified_checks": {
          "main_commit": "06b8898fc152796b3673de1ce33819c329b2c84e",
          "parser_ci": {
            "run": 48597849501,
            "run_number": 616,
            "conclusion": "success",
            "coverage": "Python 3.10–3.13; TShark 5.0.0 oracle; TCP 10 MiB/adversarial interval benchmarks"
          },
          "homer_hep_runtime": {
            "run": 48597849682,
            "run_number": 11,
            "conclusion": "success",
            "toolchain": "HOMER 11.0.367 + heplify 2.1.2",
            "scope": "synthetic PCAP replay -> HEP -> DuckLake queries"
          },
          "project_integrity": {
            "run": 48597849591,
            "run_number": 792,
            "conclusion": "success"
          },
          "d2_pr53": {
            "head": "6dd791cb200ea379c2accdb267794b52f31f399d",
            "parser_ci_run": 48598691448,
            "project_integrity_run": 48598691571,
            "status": "IN_PROGRESS_AT_LAST_READ"
          }
        },
        "next_gate": "D2.1 PR #53 exact-head gates: Python 3.10–3.13, TShark link-layer oracle, Project Integrity/plaintext guard and TCP/10 MiB regression. PR #53 branch is clean-based on main 105c95f; do not merge until all required checks pass. Then complete raw-IP and PCAPNG multi-interface corpus; next D2.2 adds IPv4/IPv6 fragment facts only (no reassembly yet). In parallel, D1-A stays BLOCKED until an authorized sanitized field PCAP is available; D1-C stays NOT_SELECTED until license/distribution/platform/privacy/resource/cancel/fallback ADR.",
        "reviewed_base_main_sha": "5cef7c60c2ee52d789930d603f41810cdd4a217a",
        "architecture_review_2026_12_11": {
          "status": "REVIEWED_AND_BASELINED; NEXT_CODE_PACKAGE_D2_2_READY_P0",
          "reference": "docs/45_有线调度通信运维架构复核与协议工作包执行基线.md",
          "code_snapshot": {
            "communications_py_bytes_approx": 226312,
            "communications_py_shape": "Large aggregation/facade module; incrementally extract transaction, dialog, registration, SDP, media, correlation and diagnostics only after contract-preserving tests; no wholesale rewrite.",
            "separate_protocol_modules": [
              "SIP",
              "SDP",
              "RTP",
              "RTCP",
              "SCTP",
              "Diameter"
            ],
            "sctp_i_data": "Interleaving remains explicitly unsupported; do not misdecode as complete user message."
          },
          "knowledge_base": {
            "version": "1.5.0",
            "total_rules": 20,
            "active": 12,
            "planned_or_draft": 8,
            "active_validation": "synthetic_regression_only",
            "field_confirmed": 0,
            "production_verified": 0,
            "policy": "Do not promote rules without explicit independent evidence and negative/boundary cases."
          },
          "evidence_boundaries": [
            "PCAP visibility is not proof of kernel socket receipt, application consumption/decode or endpoint playback.",
            "A one-sided capture or missing packet is not proof of remote non-transmission or network device loss.",
            "Public issues and tool TODO items are engineering signals, not market-frequency statistics."
          ],
          "next_code_package": "DISPATCH-IMS-D2.2"
        }
      }
    }
  },
  "baseline": {
    "product_version": "0.3.1",
    "release_track": "Preview",
    "release_source_snapshot": "src/NetParse-Ops-Lab-v0.3.1",
    "active_source_path": "work/NetParse-Ops-Lab",
    "active_source_baseline_version": "0.3.1",
    "prior_release_snapshots": [
      "src/NetParse-Ops-Lab-v0.3.0",
      "src/NetParse-Ops-Lab-v0.3.1"
    ],
    "tshark_reference_version": "4.6.6",
    "committed_golden_capture_frames": 10,
    "historical_independent_verification": "78 passed / 0 skipped; zero value, byte-position and frame mismatches for the committed 10-frame corpus",
    "production_engine_selected": false,
    "production_ready": false,
    "current_active_worktree_verification": {
      "date": "2026-11-30",
      "python": "3.13.5",
      "pytest": "99 passed / 1 skipped (local active workspace; live TShark unavailable)",
      "option_kind_length_matrix": "65,024 combinations: Kind 2..255 × Length 0..255; plus representative truncation boundaries for every length-coded Kind",
      "iana_tcp_option_registry": "Complete 0..255 snapshot; IANA Last Updated 2026-11-12; reviewed 2026-11-30",
      "golden_tshark_4_6_6": "10 frames; 0 value mismatches; 0 byte-position mismatches; 0 frame mismatches; 22 engine-only coverage fields",
      "compileall": "passed",
      "pip_check": "unrelated environment conflict: moviepy 2.2.1 requires pillow<12 while environment has pillow 12.3.0",
      "iana_registry_notes": "Parsed Option records carry deployment notes for experimental Kinds 253/254, reserved known-unauthorized Kinds 31-33/70/76-78 and Kind 28 known incompatible deployment."
    },
    "latest_actions_diagnostic": {
      "commit": "092c36c3c294cbf7902c5782cdae5264ff7cad45",
      "parser_ci_run": 46341298953,
      "parser_ci_jobs": [
        {
          "id": 141593354957,
          "name": "parser-tests (Python 3.10)",
          "conclusion": "failure",
          "steps": [],
          "annotations_count": 1
        },
        {
          "id": 141593355301,
          "name": "parser-tests (Python 3.12)",
          "conclusion": "failure",
          "steps": [],
          "annotations_count": 1
        },
        {
          "id": 141593355327,
          "name": "parser-tests (Python 3.13)",
          "conclusion": "failure",
          "steps": [],
          "annotations_count": 1
        },
        {
          "id": 141593355557,
          "name": "parser-tests (Python 3.11)",
          "conclusion": "failure",
          "steps": [],
          "annotations_count": 1
        }
      ],
      "project_integrity_run": 46341298605,
      "project_integrity_job": {
        "id": 141593353767,
        "name": "project-state",
        "conclusion": "failure",
        "steps": [],
        "annotations_count": 1
      },
      "started_at": "2026-11-30T02:30:28Z",
      "completed_at": "2026-11-30T02:30:31Z",
      "logs_url": null,
      "step_endpoint": "empty arrays for all 5 jobs",
      "job_logs_download": "404 BlobNotFound (verified for parser Python 3.10 and project-state jobs)",
      "annotation_content": "One annotation exists per job; check-run annotations content is not exposed by the connected GitHub integration (summary/text null).",
      "diagnosis": "Unknown pre-step failure; no evidence that pytest or project-state validator ran; root cause remains unknown."
    },
    "field_schema_version": "1.0.0",
    "iana_tcp_option_registry": {
      "source": "https://www.iana.org/assignments/tcp-parameters",
      "registry": "TCP Option Kind Numbers",
      "iana_last_updated": "2026-11-12",
      "snapshot_reviewed": "2026-11-30",
      "kind_count": 256,
      "snapshot_path": "work/NetParse-Ops-Lab/docs/TCP_OPTION_REGISTRY_2026-11-12.json"
    },
    "product_strategy_status": "Wired-dispatch IMS POC and D1-B sngrep/VoIPmonitor/HOMER synthetic runtime comparisons are merged. PR #53 completed the initial SLL/VLAN slice; PR #57 completed D2.1.1 and merged at 3324bea4272c7b3faa24f0c2398aeb1b53cbe995 (PR head 339f3a5636f4d0d6f88eaa8088ba947ebcce8d4f). Fixed TShark 5.0.0 LinkType oracle: 8 synthetic captures, 70 field comparisons, 0 mismatches. Exact-head Parser CI 48711257966 and Project Integrity 48711257923 passed, including Python 3.10–3.13, 100 MiB analysis/paging, same-runner A/B, adversarial and high-cardinality TCP tests. D2.1.1 is complete; next package is D2.2 IPv4/IPv6 fragment facts only (no reassembly yet). D1-A authorized field parity remains BLOCKED; D1-C production decoder NOT_SELECTED. KB v1.5.0 has 20 rules (12 active/8 planned); active 12 remain synthetic-only; field-confirmed=0 and production-verified=0.",
    "dispatch_tshark_oracle_version": "5.0.0",
    "dispatch_linktype_oracle_status": "D2.1.1 COMPLETE: 8 deterministic synthetic PCAP/PCAPNG captures; 70 selected field/value/offset comparisons; 0 mismatches. PDML bitmask omitted by TShark for some PCP/DEI bit fields is reported explicitly as unavailable while value and absolute byte offset are compared."
  },
  "execution": {
    "current_milestone": "02B.7 end-to-end integration acceptance and UI-visible Finding; after Stage 02B close start D2.5-B1 failure-domain Finding/KB",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION",
    "current_work_package_status": "02B.6 PR #244 merged at b9e0c2a8fdcff0cfe4de70a278bd19a67e0369d6. Exact-head Parser CI 49543814851 and Project Integrity 49543814833 SUCCESS. Main post-merge Project Integrity 49545586994 SUCCESS; main post-merge Parser CI 49545586981 was IN_PROGRESS at last check. 02B.7 is the sole next package: end-to-end host trusted runtime → exact Dialog/Fork/SDP/MediaLeg → transport-finding.v1 → bilingual UI → evidence-frame navigation, with fail-closed trust/clock/collector/scope/identity/media-state/batch/privacy/resource gates. Current UI shows rtp_stop_assessments but not normalized media_lifecycle.transport_findings; close this visibility gap before Stage 02B closes.",
    "next_action": "Implement one full synthetic Service positive case with host-bootstrap trusted runtime, exact Dialog/Fork/SDP/MediaLeg, signed clock/policy/continuity and exactly one RTP-stop candidate Finding; then render the same media_lifecycle.transport_findings in bilingual per-Dialog UI with clickable last-RTP frame. Add negative matrix for trust/signature/key/clock/collector/scope/direction/filter/drop/truncation/Dialog/Fork/SDP revision/MID/BUNDLE/hold/release/threshold, batch isolation, API/export parity, privacy/XSS/resource caps. No new protocol or external NOC.",
    "active_work_packages": [
      {
        "id": "MARKET-01",
        "title": "Validate network troubleshooting demand and map it to mature open-source tool integrations",
        "status": "IN_PROGRESS_RESEARCH_REGISTER_UPDATED",
        "priority": "P0",
        "acceptance_reference": "docs/20_市场调研驱动的数通工具整合原则.md",
        "current_session_result": "2026-12-15: Added docs/research/dispatch_oss_market_signal_refresh_2026-12-15.md: HOMER #1162/#1160 (WAL/compaction recovery), heplify #422/#411 (filter/fragment), VoIPmonitor #142/#143/#117 (exporter length/storage queue/sensor-vs-business discrepancy), PcapPlusPlus #1979 (late FIN/RST), sngrep #466 (multi-message SIP stream) and Reddit operator workflow signals. Evidence is qualitative, not frequency statistics. GitHub Issues API is disabled (410); tracked via docs/PR."
      },
      {
        "id": "TCP-OPS-01",
        "title": "Build a simple TCP common-issues troubleshooting tool and plain-language knowledge base",
        "status": "SUPERSEDED_MARKET_REBASE",
        "priority": "REFERENCE",
        "acceptance_reference": "docs/19_TCP常见问题排查与知识库产品原则.md",
        "current_session_result": "The proposed eight-scenario TCP backlog was not independently market-validated and is superseded. Do not implement it as a locked plan. Reassess any such scenario only when supported by community/forum/GitHub evidence and a clear integration gap."
      },
      {
        "id": "ARCH-BASE-01",
        "title": "Establish canonical baseline, active worktree and session synchronization control plane",
        "status": "COMPLETED"
      },
      {
        "id": "NP-M1-01",
        "title": "Freeze TCP field contract and verify coverage matrix",
        "status": "PAUSED_MARKET_REBASE",
        "priority": "REFERENCE",
        "acceptance_reference": "docs/11_长期研发总控台.md",
        "current_session_result": "Existing field schema, IANA registry and parser work are retained as technical assets. Further protocol-completeness work is paused; resume only where market research identifies a specific integration gap."
      },
      {
        "id": "ARC-BACKFILL-01",
        "title": "Import remaining historical binary artifacts",
        "status": "BACKLOG",
        "priority": "P1",
        "acceptance_reference": "docs/09_历史资料与制品追溯索引.md"
      },
      {
        "id": "ARC-CHAT-01",
        "title": "Import original QwenWork/ChatGPT conversation exports when available",
        "status": "BLOCKED",
        "blocker": "Original conversation export is not currently accessible; summaries must not be presented as raw transcripts."
      },
      {
        "id": "TCP-SCALE-POC-01",
        "title": "Benchmark current TCP/PCAP pipeline against streaming mature-tool options",
        "status": "IN_PROGRESS",
        "priority": "P0",
        "acceptance_reference": "docs/research/tcp_tool_competitor_audit_2026-11-30.md Sections 10–12; work/NetParse-Ops-Lab/docs/TCP_FINDING_PARITY.md Section 8; work/NetParse-Ops-Lab/docs/IMPLEMENTATION_PLAN.md; docs/conversations/2026-12-01_TCP逐帧ACK归因与重组模式复核.md",
        "scope": "Measure wall time, peak RSS, packets/s, conversation/TCP finding parity and stream edge-case correctness on deterministic public/synthetic PCAP corpus; compare current Python path with TShark -T ek streaming and targeted PcapPlusPlus/GoPacket reassembly cases.",
        "non_goals": [
          "No production engine selection yet",
          "No bundled GPL binary",
          "No unvalidated eight-scenario expansion",
          "No rewrite of mature dissectors"
        ],
        "current_session_result": "2026-12-02: PR #13 merged to main as 7dc83690389594c17d48f2bd43d8b01d6b2f5035 (PR head 4b2b4dab8818ab3cca0416a1dac33c6d839922e6). The API no longer reads every upload into bytes; classic PCAP record and PCAPNG block reader consumes seekable file handles, while SHA256 is computed in that same parser read pass (format peek excluded from digest). Per-file 100MiB, batch 200MiB, 8-file and packet ceilings retained. Tests: Python 3.10–3.13 full suite passed, TShark Golden 4.6.6 sample replay passed, Project Integrity/plaintext guard passed, bytes/file parity includes classic PCAP, PCAPNG little/big endian EPB/SPB, truncation/cursor restore and API 413. Final 100MiB same SHA f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0: 82,578 packets, 66 sessions, 141 findings, response 97,977,988B unchanged, peak RSS 928,370,688B (old main 1,033,506,816B; -105,136,128B / -10.17%), runtime 21.699772s vs 21.544068s (+0.72%), 3,805.48 vs 3,832.98 pps. TShark unavailable for 100MiB benchmark; no large-capture TShark parity claim. Key residual P0: ParsedPacket list/session/payload retention, 80,589,778B packet summary JSON, DOM-only pager, and per-flow/global reassembly resource caps. No 500MiB support."
      },
      {
        "id": "TCP-FACTS-01",
        "title": "Reduce on-demand TCP working set with compact session facts",
        "status": "ACCEPTED",
        "priority": "P0",
        "acceptance_reference": "docs/research/tcp_session_facts_architecture_review_2026-12-02.md; PR #14",
        "current_session_result": "PR #14 merged at 58b447905ef24fce0b32b57630c60262d7403093. Same-runner/same-SHA 100 MiB A/B: peak RSS 928,575,488→835,481,600 B (-10.0255%), elapsed 25.466646→25.103797 s (-1.4248%), report JSON 97,978,387 B unchanged; all packet/session/findings/stream/correlation parity true. Parser CI and Project Integrity both green."
      },
      {
        "id": "TCP-PAGE-01",
        "title": "Implement true server-side packet paging and bounded temporary report store",
        "status": "ACCEPTED — CODE, LIFECYCLE, 100 MiB BENCHMARK AND SAME-RUN A/B PASS; FINAL STATE SYNC CHECK PENDING",
        "priority": "P0",
        "acceptance_reference": "docs/11_长期研发总控台.md §9.27; docs/21_数通协议工具市场驱动整合方法论.md G8; docs/research/tcp_session_facts_architecture_review_2026-12-02.md",
        "scope": "Stable analysis ID/cursor, server-side filtering/search, TTL/storage/concurrency limits, cleanup, complete report export, multi-point parity, preserve client-side original File slice and selected-frame detail.",
        "current_session_result": "Latest tested head cb6fd7a: Parser CI 46908537510 and Project Integrity 46908537590 all green; each Python 3.10–3.13 182 passed/2 skipped. 100 MiB input SHA f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0; 82,578 packets/66 sessions; analysis 17.285527s; first response 17,582,894B; DB 136,196,096B; page median 4.808ms; full JSON 97,978,831B in 1.529344s / 1,480 chunks (bound 6,081; gate 60s); RSS 599,293,952B. Same-run A/B two repeats: baseline RSS 855,308,288B/16.904024s; PR RSS 835,383,296B/16.944871s; RSS -2.3296%, elapsed +0.2416% within 15%, report bytes unchanged, all parity true. Active-export pin/TTL/close test included. Final state-only commit must pass CI/Integrity before PR merge."
      },
      {
        "id": "TCP-RESOURCE-01",
        "title": "Bound per-flow/global TCP stream state and preserve explicit incomplete evidence",
        "status": "ACCEPTED — adversarial benchmark and semantic contract merged; production list retained",
        "priority": "P0",
        "acceptance_reference": "docs/11_长期研发总控台.md §9.32; docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md §7.3; docs/21_数通协议工具市场驱动整合方法论.md G9–G12",
        "scope": "Use high-cardinality adversarial results and mature-tool source audit to implement conservative per-flow/per-analysis/per-batch TCP reassembly limits; preserve TCP header/session findings and emit machine-readable incomplete evidence. Do not replace the production list interval index or add a runtime sortedcontainers dependency without stronger field-capture evidence.",
        "current_session_result": "PR #16 merged at 6addfde987cc97e37ff3fdf5098528748e1f5aa5. 64k reverse-disjoint list vs SortedContainers: Full 1.022590s vs 0.538433s; Diagnostics-only 0.937397s vs 0.471597s. Random Full 0.978977s vs 0.905060s; Diagnostics-only 0.801037s vs 0.774289s. The candidate's benefit is workload-specific, so no runtime dependency or production index replacement."
      },
      {
        "id": "TCP-RESOURCE-02",
        "title": "Implement bounded TCP reassembly budgets and explicit incomplete evidence",
        "status": "ACCEPTED — merged",
        "priority": "P0",
        "acceptance_reference": "docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md §8; docs/21_数通协议工具市场驱动整合方法论.md G13; docs/11_长期研发总控台.md §9.37",
        "scope": "Per-flow/generation retained payload, out-of-order bytes, segments and intervals; per-analysis active flow and aggregate budgets; one shared batch-global ledger across capture points. Preserve TCP header/session facts while making affected stream evidence explicitly incomplete.",
        "current_session_result": "PR #17 merged at 0719797470206a0fd47bf7bff4d8217756804a80. Exact PR head fdfde6239e56ece37aac35716291c7aa884e8470 passed Parser CI 47072077690 (Python 3.10–3.13 each 198 passed/2 skipped) and Project Integrity 47072077671. Post-merge main Project Integrity 47073301864 passed; main Parser CI 47073301746 post-merge rerun in progress at last state sync. 100 MiB A/B parity true, RSS -2.3419%, elapsed +2.8739%; report bytes unchanged. Default limits remain provisional preview guardrails, not a field-distribution optimum."
      },
      {
        "id": "TCP-LIFECYCLE-01",
        "title": "Harden offline TCP stream finalization, FIN/RST late data, tuple reuse and subprocess cleanup",
        "status": "PAUSED_BY_USER_SCOPE_EXPANSION — unfinished shared TCP foundation work retained",
        "priority": "SHARED_FOUNDATION",
        "acceptance_reference": "docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md §§2, 3.3, 3.4; docs/21_数通协议工具市场驱动整合方法论.md G14; docs/11_长期研发总控台.md §9.38",
        "scope": "Separate offline EOF from future live idle expiry; preserve late payload after FIN/RST; validate connection generations/tuple reuse; make TShark cancel/timeout/terminate/reap and cleanup deterministic; fault-injection and long soak.",
        "current_session_result": "PR #19 merged at 15bf2d5dce454aa7eb2d5ccc37dee1af93201f6d. Exact PR head ee48fa0 Parser CI 47076242607 + Integrity 47076243527 passed; Python 3.10–3.13 each 204 passed/2 skipped. 100MiB A/B report delta +30,175B equals session_json delta; old semantic/report parity true; RSS -2.3267%; elapsed -0.2141%. Lifecycle counts: 64 no-close, 1 half-close, 1 RST. Remaining: cleanup ownership, FIN/RST late data/tuple reuse fault injection, report close/TTL/LRU cleanup, slow-consumer and long-soak. Do not add live idle timers without a live capture mode. Scope note 2026-12-10: user expanded product direction to full wired dispatch communication analysis. Remaining cleanup/closed-flow/late FIN-RST/tuple-reuse/slow-consumer/soak acceptance is preserved and paused; not marked complete. Reprioritize when dispatch workflow depends on these TCP lifecycle semantics."
      },
      {
        "id": "DISPATCH-IMS-01",
        "title": "Confirm wired dispatch end-to-end registration/call/media/release workflow and establish cross-protocol business architecture",
        "status": "ACCEPTED_D0_CAPTURE_REVIEW",
        "priority": "P0",
        "acceptance_reference": "docs/23_有线调度IMS通信运维需求与协议清单.md; docs/24_有线调度通信运维工具目标架构.md; docs/research/ims_dispatch_open_source_market_audit_2026-12-10.md; docs/25_有线调度完整通话抓包交接模板.md",
        "scope": "Confirm the actual field protocol/transport inventory and call lifecycle from user-authorized PCAP/PCAPNG; correlate SIP transactions/dialogs, registration, SDP revisions/media sections, RTP/RTCP flows, capture points and time; then select one minimal mature-tool integration POC.",
        "non_goals": [
          "No SIP/SDP/RTP/RTCP parser implementation before field PCAP analysis",
          "No assumption that all IMS/Diameter/SCTP/IPsec/MCPTT/H.248 protocols appear in this deployment",
          "No production decoder/dependency selected",
          "No complete HOMER/VoIPmonitor clone",
          "No audio payload playback or decryption absent explicit authorization and separate privacy design"
        ],
        "current_session_result": "2026-12-10: D0 user-PCAP review completed. Evidence report records SLL2 dual-interface capture, REGISTER challenge/retry/200, SIP multi-Dialog GroupAS call, SDP two media legs, RTP/RTCP, Diameter Cx/Sh over SCTP and privacy limits. Independent TShark parity remains pending in D1."
      },
      {
        "id": "DISPATCH-IMS-02",
        "title": "Compare mature SIP/media/Diameter decoders and freeze the smallest production adapter/data-contract POC",
        "status": "COMPLETED_POC_MERGED_MAIN_CI_GREEN_FIELD_PARITY_PENDING",
        "priority": "P0",
        "acceptance_reference": "docs/26_有线调度通信运维总体架构与端到端流程.md; docs/27_通信运维故障知识库与风险诊断规范.md; docs/28_有线调度协议分析矩阵与验收计划.md; docs/29_有线调度IMS解码POC与数据合同.md; docs/30_有线调度协议精细分析与故障知识库执行计划.md; docs/31_有线调度运维分析工作流与首批故障规则.md; docs/32_有线调度通信运维架构复核与下一阶段执行基线.md",
        "current_session_result": "2026-12-10: PR #30 merged to main as e94898f...; PR-head Parser CI 48547575016 and Project Integrity 48547575059 passed; post-merge Parser CI 48548833393 and Project Integrity 48548833267 passed. This completes POC integration gates only, not field parity or production readiness."
      },
      {
        "id": "DISPATCH-IMS-03",
        "title": "Maintain the wired-dispatch architecture, protocol matrix and evidence-based knowledge-base baseline",
        "status": "COMPLETED — MERGED_TO_MAIN",
        "priority": "P0",
        "acceptance_reference": "docs/26_有线调度通信运维总体架构与端到端流程.md; docs/27_通信运维故障知识库与风险诊断规范.md; docs/28_有线调度协议分析矩阵与验收计划.md",
        "current_session_result": "Canonical architecture, fault knowledge/risk and protocol analysis/acceptance documents merged via PR #26 at d5447346db3efbcc7171faef2687624492549158; exact final-head Project Integrity run 48539992518 succeeded."
      },
      {
        "id": "DISPATCH-IMS-D1",
        "title": "Validate wired-dispatch multi-protocol POC against authorized field captures and mature SIP/media tools; decide decoder adapter",
        "status": "D1-B SYNTHETIC RUNTIME COMPARISON MERGED; D1-A FIELD PARITY BLOCKED; D1-C PRODUCTION DECODER NOT_SELECTED",
        "priority": "P0",
        "acceptance_reference": "docs/33_有线调度IMS合并后基线与D1执行计划.md; docs/26_有线调度通信运维总体架构与端到端流程.md; docs/27_通信运维故障知识库与风险诊断规范.md; docs/28_有线调度协议分析矩阵与验收计划.md",
        "scope": "Authorized sanitized field-PCAP frame/field/value/offset parity; mature-tool workflow and semantic comparison; decoder adapter license, distribution, deployment, privacy, performance and cancellation ADR.",
        "non_goals": [
          "No blanket protocol expansion",
          "No production engine selection before D1 ADR passes",
          "No field-confirmed knowledge claims from synthetic tests",
          "No raw sensitive PCAP, credentials, phone numbers, cleartext SNMP communities or audio in public repo/CI"
        ],
        "current_session_result": "2026-12-11: PR #50 merged at 06b8898fc152796b3673de1ce33819c329b2c84e; main HOMER HEP runtime run #11 SUCCESS, Parser CI #616 SUCCESS (Python 3.10–3.13, TShark 5.0.0, TCP benchmark), Project Integrity #792 SUCCESS. The D1-B synthetic tool runtime slices (sngrep, VoIPmonitor, HOMER) are integrated; this does not close D1-A authorized field-PCAP frame/field/value/offset parity or prove production readiness. Production decoder remains NOT_SELECTED. Knowledge rules remain synthetic-only.",
        "next_action": "D1-A: obtain an authorized sanitized field capture and perform frame/field/value/offset parity; D1-C: complete license/distribution/platform/privacy/resource/timeout/cancel/cleanup/fallback ADR. Do not block D2.1 implementation on unavailable field capture, but never elevate synthetic evidence to field-confirmed."
      },
      {
        "id": "DISPATCH-IMS-D2.1",
        "title": "Complete D2.1 L2/LinkType metadata and deterministic regression coverage",
        "status": "COMPLETED_INITIAL_SLICE",
        "priority": "P0",
        "acceptance_reference": "docs/43_D2抓包链路与承载层扩展计划.md; PR #53",
        "scope": "Accepted first slice only: SLL v1 fields/diagnostics and deterministic VLAN/QinQ/SLL/SLL2 tests. Follow-up D2.1.1 adds fixed TShark LinkType/VLAN/SLL/SLL2 field/offset oracle, Raw IP, and PCAPNG multi-interface regressions.",
        "non_goals": [
          "No IPv4/IPv6 fragment reassembly",
          "No SCTP I-DATA reassembly",
          "No production decoder choice",
          "No field-confirmed claims"
        ],
        "current_session_result": "PR #53 merged at e5a65e371d299f7bec2de2662d90bb3eb9eef997; Parser CI 48600353724 and Project Integrity 48600353661 SUCCESS. SLL v1 metadata/diagnostics, VLAN/QinQ, SLL/SLL2 initial deterministic regression accepted.",
        "next_action": "D2.1.1 completed in PR #57; continue to D2.2 IPv4/IPv6 fragment facts."
      },
      {
        "id": "DISPATCH-IMS-D2.1.1",
        "title": "Complete TShark-oracled LinkType/VLAN/SLL/SLL2, Raw IP and PCAPNG multi-interface regression",
        "status": "COMPLETED_MERGED",
        "priority": "P0",
        "acceptance_reference": "docs/44_有线调度通信运维统一架构与协议诊断模型.md §12; docs/43_D2抓包链路与承载层扩展计划.md; docs/conversations/2026-12-11_有线调度通信运维全局架构复核与D2.1.1接续纪要.md",
        "scope": "Build deterministic synthetic captures across Ethernet, 802.1Q/QinQ, Linux SLL v1/v2, raw IPv4/IPv6 and PCAPNG multi-interface. Compare NetParse field values and byte/bit offsets with fixed TShark 5.0.0 selected fields; preserve interface_id vs SLL2 interface_index. Include positive, negative, truncation and unknown LinkType cases.",
        "current_session_result": "PR #57 merged at 3324bea4272c7b3faa24f0c2398aeb1b53cbe995 (exact PR HEAD 339f3a5636f4d0d6f88eaa8088ba947ebcce8d4f). Parser CI run 48711257966 and Project Integrity run 48711257923 SUCCESS. Python 3.10–3.13 all pass; fixed TShark 5.0.0 IMS and D1-B oracles pass; new LinkType oracle passes 8 synthetic captures / 70 field comparisons / 0 mismatches; TCP resource gates including 100 MiB analysis/paging, same-runner base/PR A/B, adversarial and high-cardinality reverse/shuffled interval tests pass.",
        "next_action": "Completed. Next: DISPATCH-IMS-D2.2 IPv4/IPv6 fragment facts; no IP fragment reassembly in this package."
      },
      {
        "id": "DISPATCH-IMS-D2.2",
        "title": "IPv4/IPv6 fragment facts and bounded fragment-quality diagnostics (no reassembly)",
        "status": "COMPLETED_MERGED_MAIN_POST_MERGE_CI_GREEN",
        "priority": "P0",
        "acceptance_reference": "docs/44_有线调度通信运维统一架构与协议诊断模型.md §7–§12; docs/43_D2抓包链路与承载层扩展计划.md; docs/conversations/2026-12-11_D2.1.1_LinkType_TShark_PCAPNG验收与D2.2接续纪要.md",
        "scope": "Decode IPv4 Identification, flags, fragment offset, total/header/payload lengths and IPv6 Fragment Header Identification, offset, M flag, next-header/payload metadata. Classify fragment roles and observed duplicate/overlap/gap/truncation facts within capture/sensor namespaces and bounded time/resource windows. Do not implement IP fragment reassembly and do not pass incomplete fragment payloads to upper-layer parsers.",
        "current_session_result": "2026-12-11: DISPATCH-IMS-D2.2 was merged to main via clean-base PR #62 at 42d48c6234e2ebbed35ab699b2261ff6d96da1d8. Exact PR HEAD 9dce0548ba883bc25b9e88ef1fc2f88d47f1fc33 passed Parser CI #48724461689 (Python 3.10–3.13, TShark 5.0.0 IMS/D1-B/LinkType/PCAPNG/IPv4-IPv6 fragment oracle, 10 MiB TCP modes, 100 MiB analysis/paging, TCP A/B and adversarial/high-cardinality interval tests) and Project Integrity #48724461499. PR same-run 100 MiB A/B: all core/report parity true; additive fragment metadata 1,057 B fully accounted; RSS improved 2.3357%; elapsed +0.8455% within 15%. Main post-merge Parser CI #48725862761 and Project Integrity #48725862763 both SUCCESS. Main TCP push job passed 10 MiB, inline/on-demand, 100 MiB analysis/paging and adversarial/high-cardinality interval steps; PR-only same-run A/B correctly skipped on push because it had passed on exact PR head. Old PR #61 and duplicate PR #63 closed without merge as superseded by #62.",
        "next_action": "Closed. Preserve the no-IP-reassembly boundary. Continue with DISPATCH-IMS-D2.3 CaptureObservation and capture-quality/coverage."
      },
      {
        "id": "DISPATCH-IMS-D2.3",
        "title": "CaptureObservation provenance, capture quality and coverage diagnostics",
        "status": "FIRST_SLICE_MERGED_AND_ACCEPTED",
        "priority": "P0",
        "acceptance_reference": "docs/43_D2抓包链路与承载层扩展计划.md §12–§13; docs/45_有线调度通信运维架构复核与协议工作包执行基线.md §13–§14; docs/44_有线调度通信运维统一架构与协议诊断模型.md",
        "scope": "Create a normalized per-capture/per-interface observation contract for file hash, format, LinkType, PCAPNG interface metadata, timestamp resolution, capture start/end, packet counts, captured/original lengths, snaplen/filters/point/role/direction and available drop/error counters. Emit explicit completeness/coverage findings (single-sided/unknown direction, truncation, metadata gaps, timestamp anomalies, missing interface/sensor provenance) with confidence/caveats/next checks. Missing packets or one-sided capture are not proof of network loss.",
        "non_goals": [
          "No IP/TCP/SIP/RTP parser expansion in this work package",
          "No cross-sensor clock alignment or correlation (D2.4)",
          "No network-loss conclusion from single-point PCAP absence",
          "No raw field PCAP, secrets, subscriber identifiers or audio in public CI"
        ],
        "current_session_result": "CaptureObservation first slice merged via PR #66; D2.3.1 timestamp validity and scope isolation merged via PR #72. Next: D2.3.2 Capture Quality first-screen (docs/49).",
        "next_action": "Start DISPATCH-IMS-D2.3 CaptureObservation and capture-quality/coverage first slice. Audit current PCAP/PCAPNG reader/model and mature capture workflow evidence (TShark/Wireshark, VoIPmonitor, HOMER HEP). Freeze an observation contract for file hash, capture format, link type, interface ID/name, timestamp resolution/accuracy, snaplen, captured/original lengths, capture interval, packet counts, interface/RX-drop metadata when available, capture point/role/direction, VLAN and filter provenance. Separate observed facts from unavailable metadata; do not infer network loss from absent packets or a single capture. Build synthetic positive/negative fixtures for single-sided SPAN, missing direction, truncation/snaplen, missing interface/sensor metadata, timestamp anomalies and unsupported metadata; attach evidence completeness/confidence and 1–3 next checks. Keep D2.4 multi-sensor clock alignment separate; no protocol expansion until CaptureObservation boundaries are stable."
      },
      {
        "id": "DISPATCH-IMS-D2.3.1",
        "title": "Timestamp validity, capture-scope isolation and compact serialization across wired-dispatch protocols",
        "status": "CLOSED_ACCEPTED_MERGED_AND_MAIN_POSTMERGE_CI_GREEN",
        "priority": "P0",
        "acceptance_reference": "docs/47_D2.3验收状态、时间戳有效性缺口与后续工作包.md; docs/48_有线调度通信运维全局架构与协议执行计划.md; clean-base PR from main",
        "current_session_result": "PR #72 merged at 22e71a86. Exact PR-head Parser CI 48766432094 and Integrity 48766432111 passed; main post-merge Parser CI 48817512161 and Project Integrity 48817512088 both SUCCESS.",
        "next_action": "Open a clean-base PR from latest main; run exact-head Python 3.10–3.13, TShark 5.0.0, Project Integrity, TCP 10/100 MiB, same-run base-vs-PR A/B and adversarial/high-cardinality gates. Fix measured failures without weakening gates. Only merge after every required check passes; close original dirty PR #71 after clean-base PR is accepted. Next package is D2.3.2 Capture Quality first-screen."
      },
      {
        "id": "DISPATCH-IMS-D2.3.2",
        "title": "Build operator-friendly Capture Quality first-screen and expert evidence drilldown",
        "priority": "P0",
        "status": "CLOSED_ACCEPTED_MERGED_PR74_EXACT_HEAD_ALL_GATES_GREEN",
        "acceptance_reference": "docs/49_D2.3.2_Capture_Quality首屏与证据下钻实施设计.md",
        "scope": "Summarize capture evidence completeness, direction, interface/Section scope, timestamp validity, truncation, snaplen, drop metadata provenance and filters; surface frame-linked findings and 1–3 plain-language next checks. Keep unknown separate from zero and never infer network loss from absent packets.",
        "non_goals": [
          "No D2.4 multi-sensor clock alignment",
          "No blanket protocol expansion",
          "No production decoder selection",
          "No raw customer PCAP, credentials, subscriber identities, IPs or audio in public repo/CI"
        ],
        "current_session_result": "PR #74 merged at 88abe566368b14c5ae9da903cbaa40998bad99a1. Exact-head Parser CI 48820776827 and Project Integrity 48820776685 succeeded. Python 3.10–3.13, TShark 5.0.0, 10/100 MiB TCP, paging/export, same-run A/B, adversarial/high-cardinality intervals all passed. A/B: baseline RSS 829,630,464 B; head RSS 828,327,936 B; reduction 1,302,528 B (0.1570%); elapsed +0.2177%; report byte delta 0 and all parity true. Main post-merge Project Integrity 48822807187 succeeded; main Parser CI 48822807290 was still in progress at last check.",
        "next_action": "Accept only final-head run 48820664219 and 48820664198; then mark ready and merge if all required checks pass. Verify post-merge main checks."
      },
      {
        "id": "DISPATCH-IMS-D2.4",
        "title": "Multi-observation capture, sensor/interface provenance and clock model",
        "priority": "P0",
        "status": "COMPLETED_MERGED_MAIN_POST_MERGE_GREEN",
        "acceptance_reference": "docs/48_有线调度通信运维全局架构与协议执行计划.md §14",
        "scope": "Model capture_id, sensor_id, interface/Section, interface role, clock source/accuracy/offset provenance, timestamp availability and safe inter-capture correlation. Preserve untrusted/unknown clock state and avoid cross-capture protocol correlation without explicit trusted context.",
        "non_goals": [
          "No inferred clock synchronization from traffic alone without confidence bounds",
          "No cross-capture SIP Call-ID correlation without sensor/time/provenance scope",
          "No protocol expansion in the same work package",
          "No raw customer captures or identifiers in public fixtures"
        ],
        "current_session_result": "PR #77 merged at e97253c5b4f1019e2015631620da24090bfc0ba4. Exact-head Parser CI 48828873530 and Project Integrity 48828873381 SUCCESS; main post-merge Parser CI 48833337137 and Project Integrity 48833337024 SUCCESS. Clock/observation evidence contracts are in main.",
        "next_action": "Continue into D2.4.2 independent observation timelines; D2.4 first-slice contract remains stable."
      },
      {
        "id": "DISPATCH-IMS-D2.4.1",
        "title": "Integrate CaptureContext and ClockEvidence as optional backward-compatible CaptureObservation/API metadata",
        "status": "COMPLETED_MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_GREEN",
        "priority": "P0_COMPLETE",
        "acceptance_reference": "docs/50_D2.4_Multi_Observation与Clock_Evidence设计与实施计划.md §15; docs/48 §18; docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md",
        "scope": "Add typed optional observation/sensor/interface/clock metadata while retaining the legacy single-capture response contract. Preserve unknown metadata, per-Section/interface scope and raw timestamp provenance.",
        "non_goals": [
          "No automatic clock estimation or drift fitting",
          "No cross-observation one-way delay until clock evidence is valid",
          "No large protocol parser expansion",
          "No rewrite of communications.py or CaptureObservationBuilder wholesale",
          "No default null/empty fields when metadata is absent"
        ],
        "current_session_result": "CaptureContext/ClockEvidence optional metadata wired through service, CaptureObservation, single and batch APIs and report. Legacy JSON shape unchanged when metadata absent; capture_id derived from actual content SHA; batch context isolated per capture; no automatic clock fitting. All exact-head and main post-merge gates passed.",
        "pr": 79,
        "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/79",
        "exact_head": "8b1cee9874f6c065a4cb752412caf553277a7ab2",
        "merge_commit": "eed4f5e9138d46b0620b8610348dd6ef0a21f560",
        "parser_ci_pr_run": 48836444172,
        "parser_ci_pr_status": "SUCCESS",
        "project_integrity_pr_run": 48836444190,
        "project_integrity_pr_status": "SUCCESS",
        "main_post_merge_parser_ci_run": 48838075360,
        "main_post_merge_parser_ci_status": "SUCCESS",
        "main_post_merge_project_integrity_run": 48838075308,
        "main_post_merge_project_integrity_status": "SUCCESS",
        "next_action": "Closed. Start DISPATCH-IMS-D2.4.2 independent observation timelines."
      },
      {
        "id": "DISPATCH-IMS-D2.4.2",
        "title": "Independent Observation Timelines by capture, PCAPNG Section and interface scope",
        "status": "COMPLETED_MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_CI_GREEN",
        "priority": "P0",
        "scope": "Implement independent timeline tracks for each capture and each PCAPNG Section/interface scope. Retain raw timestamps, capture IDs, sensor/role provenance, frame references and clock evidence. Keep unknown/expired clocks unaligned.",
        "acceptance": [
          "Stable ObservationTrack, TimelineScope and TimelineEvent typed contracts with deterministic serialization",
          "Separate track per capture; PCAPNG Section/interface remains an isolated scope",
          "Every event links capture_id, original frame number, raw timestamp and interface/Section provenance",
          "Unknown role/sensor/clock remains explicit Unknown; no inferred synchronization",
          "No cross-capture delay unless ClockEvidence is validated, time scales compatible and validity window covers the event",
          "Positive, negative, unknown, same-timestamp-different-scope, repeated interface and expired-clock golden fixtures",
          "Legacy single-capture JSON remains unchanged when no multi-observation metadata exists",
          "Python 3.10–3.13, TShark 5.0.0, Project Integrity, TCP 10/100 MiB, paging/export, A/B, adversarial and high-cardinality gates pass"
        ],
        "non_goals": [
          "No D2.4.3 SIP transaction/Dialog/SDP/RTP candidate association",
          "No automatic clock offset estimation or drift fitting",
          "No inferring network loss from packet absence at one capture point",
          "No protocol parser expansion or all-protocol UI expansion"
        ],
        "current_session_result": "PR #81 merged at d9bc130384c0e287127b596f280af1fba5e8ccfb. Exact-head Parser CI 48844095716 and Project Integrity 48844095709 SUCCESS; main post-merge Parser CI 48904870811 and Project Integrity 48904870725 SUCCESS. Opt-in independent raw timelines per capture/PCAPNG Section/interface; legacy API unchanged by default.",
        "next_action": "Audit UI/report insertion point; define track/scope/event contract and golden fixtures before building the simple independent-timeline view."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3",
        "title": "Evidence-bound cross-observation SIP transaction/Dialog, SDP revision and RTP/RTCP media correlation",
        "status": "B3-1 through B3-4 and B4-3-A/B/C COMPLETE; RTP-stop Stage 02B Service trust integration ACTIVE",
        "priority": "P0",
        "acceptance_reference": "docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md",
        "scope": "Separate REGISTER binding, SIP transaction, Dialog/fork, SDP revision/m-line, RTP media-leg and RTCP reporter/report-target objects; build candidate cross-observation edges with both-side frame provenance and valid scope/clock evidence.",
        "non_goals": [
          "No unverified clock alignment or cross-point delay/jitter",
          "No packet-loss attribution from absence at one observation point",
          "No broad protocol expansion or whole communications.py rewrite",
          "No knowledge rule promotion without field evidence"
        ],
        "current_session_result": "B3 Dialog/SDP/media lifecycle projections and bilingual NOC view are on main. The remaining RTP-stop assessment is not a parser rewrite: its pure helper and signed-envelope verifier exist; PR #224 and PR #228 trust-input foundations are merged. Protected Service trust wiring and NOC integration remain open. See docs/79 and docs/78.",
        "next_action": "Continue DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION; do not reopen B3 or create duplicate RTP/SIP parser logic.",
        "next": "Implement B3-4 ClockEvidence-gated cross-observation correlation using existing CaptureContext/ClockEvidence/timelines. Then D2.5-A UDP/TCP/SCTP transport Findings, B4 REGISTER-to-release, D2.5-B cross-protocol KB."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B1",
        "title": "Opt-in batch SIP transaction candidate correlation with evidence provenance",
        "status": "COMPLETED_MERGED_AND_MAIN_POST_MERGE_CI_GREEN",
        "priority": "P0",
        "acceptance_reference": "docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md#15-d243-b-implementation-design-refined-against-the-existing-batch-pipeline-2026-12-12",
        "scope": "Add per-message capture/Section/interface/frame evidence only when opt-in; correlate exact strong SIP transaction identity across distinct batch capture observations; candidate-only and NOT_COMPARABLE time status; default API/report remains unchanged.",
        "non_goals": [
          "Do not replace or modify the existing TCP multi-point correlator",
          "Do not merge local REGISTER/Dialog/call objects",
          "Do not infer delay, jitter, packet loss, or endpoint playback",
          "Do not treat identical file bytes as independent sensors without distinct explicit scope metadata"
        ],
        "current_session_result": "PR #87 merged at 4dc53806. Exact-head Parser CI 48911735897 and Project Integrity 48911735891 SUCCESS. Main post-merge Parser CI 48912592983 and Project Integrity 48912593036 also SUCCESS, including TCP 10/100 MiB, paging/export, A/B, adversarial/high-cardinality.",
        "next_action": "Proceed to D2.4.3-B1.1 PCAPNG multi-Section/interface and SIP-over-TCP frame provenance, weak/missing/ambiguous identity tests, resource bounds and compact candidate UI. Then B2 Dialog/fork relations."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B1.1",
        "title": "SIP transaction candidate correlation scope validation, resource hardening and compact operator display",
        "status": "COMPLETED_MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_CI_GREEN",
        "priority": "P0",
        "acceptance_reference": "docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md#17-d243-b11-next-slice",
        "scope": "Add PCAPNG multi-Section/interface and SIP-over-TCP evidence provenance fixtures; verify weak/missing identity and same-observation duplicate ambiguity; enforce high-cardinality/edge-output resource caps; add compact operator display for candidate edges and NOT_COMPARABLE caveat.",
        "non_goals": [
          "No confirmed edges",
          "No time normalization/delay/jitter/loss inference",
          "No Dialog/fork or SDP/RTP/RTCP cross-observation edges yet",
          "No TCP correlator rewrite"
        ],
        "current_session_result": "D2.4.3-B1.1 merged via PR #89 at 7456c7f7cc57e6292f94d969dd87572eb2709afc. Exact head c3abd0b1772b335855db2764e492505ca097f86d passed Parser CI 48930827883 and Project Integrity 48930827904. Python 3.10–3.13 each passed 435 tests with 2 skipped; TShark/Wireshark 5.0.0 oracle passed; TCP 10 MiB full/diagnostics and inline/on-demand, 100 MiB full analysis, paging/export, same-run base-vs-PR A/B, adversarial interval and high-cardinality reverse/shuffled tests all passed. Main post-merge Parser CI 48931585818 and Project Integrity 48931585834 also SUCCESS. Candidate time remains NOT_COMPARABLE.",
        "next_action": "Closed. Next: DISPATCH-IMS-D2.4.3-B2 Dialog/fork candidates; see docs/52 §19."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B2",
        "title": "Evidence-bound cross-observation SIP Dialog and fork candidate relations",
        "status": "COMPLETED_B2_A_AND_B_CORE_MERGED",
        "priority": "P0",
        "acceptance_reference": "docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md#19-d243-b2-dialog-fork-candidate-plan; docs/54_D2.4.3-B2_Dialog_Fork_Correlation_Code_Audit.md",
        "scope": "Reuse the existing per-capture SIP Dialog model. Build candidate-only links from exact Call-ID + initiating tag + responding tag, preserve fork branches, both-side capture/Section/interface/frame evidence and local Dialog state. Reject incomplete/ambiguous identities and keep B2BUA-rewritten legs separate absent explicit mapping.",
        "non_goals": [
          "No rewrite of the local SIP Dialog lifecycle",
          "No merging forks with different responding To-tags",
          "No heuristic B2BUA leg mapping from Call-ID, tuple, SSRC or timestamps",
          "No confirmed cross-observation relation or temporal/delay/jitter/loss claims without path and ClockEvidence proof",
          "No SDP/RTP/RTCP cross-observation association in B2"
        ],
        "current_session_result": "B2-A PR #96 and B2-B PR #99 merged. B2-B exact-head Parser CI 48946257436, Project State 48946257440, Project Integrity 48946209967 passed. Main post-merge Parser CI 48946857666 and Project Integrity 48946857668 passed. The operator panel is default-off and candidate-only. Core delivery accepted; follow-up UI regression hardening is tracked separately.",
        "next_action": "Closed. Follow-up test package DISPATCH-IMS-D2.4.3-B2-B-UI-HARDENING covers positive edge rendering, fork separation, full bounded frame drilldown, HTML escaping, truncation, bilingual labels and list bounds. Then begin B3."
      },
      {
        "id": "DISPATCH-IMS-D2.5-A",
        "title": "UDP/TCP/SCTP foundational transport Findings and common diagnostic contract",
        "status": "COMPLETED_A0_A4_MERGED",
        "priority": "P1",
        "acceptance_reference": "docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md; docs/48_有线调度通信运维全局架构与协议执行计划.md",
        "scope": "After D2.4.3 Dialog/fork, SDP revision/m-line and media-leg evidence contracts stabilize, normalize existing UDP/TCP/SCTP transport facts into evidence-linked Findings. Reuse existing parsers and TCP session diagnostics; do not rewrite them.",
        "acceptance": [
          "Shared Finding contract separates severity, confidence, completeness, evidence kind and candidate/confirmed relation state; retains capture/Section/interface/direction and frame refs.",
          "TCP adapter reuses current sessions/triage findings and preserves old report fields and all TCP parser/benchmark results.",
          "UDP records datagram/header/length/truncation and capture-coverage facts; generic UDP request no-response is never inferred without known application semantics and adequate bidirectional evidence.",
          "SCTP surfaces current common-header/chunk/association/classic DATA reassembly facts; I-DATA remains explicitly unsupported/incomplete and checksum not_verified.",
          "Positive, negative, unknown, malformed and truncated fixtures; TShark 5.0.0 oracle where applicable; Python 3.10–3.13 and all TCP performance/A-B/adversarial gates remain green.",
          "No IP fragment reassembly, no root-cause claim from one observation point, no payload/authentication leakage."
        ],
        "non_goals": [
          "Not the current next package; D2.4.3-B2 is current priority.",
          "No B2 Dialog/fork or B3 SDP/media association inside D2.5-A.",
          "No full SCTP I-DATA reassembly or generic UDP transaction engine.",
          "No wholesale TCP/session/communications rewrite."
        ],
        "current_session_result": "D2.5-A UDP/TCP/SCTP Transport Findings A0–A4 completed and merged. Reuse the existing transport-finding.v1 projection; do not restart A2/A3 or rewrite TCP/UDP/SCTP parsers. Next is B4 trust integration, then D2.5-B cross-protocol Finding/KB closure.",
        "next_action": "Closed. Reuse transport facts and Finding contract. D2.5-B begins after Stage 02B service trust integration is complete."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B2-B-UI-HARDENING",
        "title": "Positive synthetic SIP Dialog/fork operator-view rendering regressions",
        "status": "COMPLETED",
        "priority": "P1",
        "acceptance_reference": "PR #99; docs/conversations/2026-12-12_D2.4.3-B2-B_implementation_handoff.md; docs/55_有线调度通信运维架构复核与市场对标_2026-12-12.md",
        "scope": "Add executable positive/non-empty sip_dialog_correlations UI rendering coverage for independent fork cards, both-side bounded contributing-frame drilldown, escaped dynamic values, truncation, bilingual labels, empty/many edge lists and opt-in/default compatibility.",
        "non_goals": [
          "No new parser or SIP state machine changes",
          "No frontend framework or heavy browser dependency",
          "No change to Dialog candidate semantics or evidence budgets",
          "No B3 SDP/RTP/RTCP logic in this test slice"
        ],
        "current_session_result": "PR #105 merged at f9bdeea; exact-head and main post-merge Parser CI/Project Integrity SUCCESS.",
        "next_action": "Closed. No remaining B2-B code work."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B3",
        "title": "Evidence-bound SDP revision, media-section, RTP MediaLeg and RTCP reporter-target correlation",
        "status": "IN_PROGRESS_B3_2_MEDIALEG_AND_RTP_FINDINGS",
        "priority": "P0",
        "acceptance_reference": "docs/56_D2.4.3-B3_SDP_Revision_MediaLeg关联实施合同.md; docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md",
        "scope": "Reuse existing SIP/SDP/RTP/RTCP decoders, offer/answer state machine, effective media contract, local RTP/RTCP matching, B2 Dialog/fork candidate projection and CaptureObservation/ClockEvidence. Add scoped opaque revision/section/leg refs, precise ambiguity semantics, then cross-observation media candidate edges.",
        "non_goals": [
          "No new SIP/SDP/RTP/RTCP decoders",
          "No generic Call object collapsing SIP transactions, Dialogs, revisions and MediaLegs",
          "No heuristic association by single SSRC/PT/port/Call-ID/timestamp",
          "No unproven cross-point delay/path/loss/MOS or endpoint playback claims"
        ],
        "current_session_result": "PR #158 merged at c9189f7; RTP-STOP-01A capture-time window evidence is on main. Current 01B branch introduces a strict candidate evaluator, but real capture-continuity attestation, validated media policy and Dialog-state sources are not integrated; actual MediaLeg defaults to not_assessed. See docs/64.",
        "next_action": "Validate 01B exact-head CI/merge; then integrate trusted recorder continuity, visibility and validated media profile before enabling candidate Findings; proceed B3-3 only after 01B data contract is stable."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B3-1",
        "title": "Test-first SDP revision identity and complete MediaSection mapping",
        "priority": "P0",
        "status": "COMPLETED_MERGED_MAIN_CI_GREEN",
        "acceptance_reference": "docs/56_D2.4.3-B3_SDP_Revision_MediaLeg关联实施合同.md §1.1, §3, §7–§9",
        "scope": "Deterministic fixtures and minimal SDP revision/MediaSection stable projection. RFC 3264 requires answer m-line count/order to match offer; do not re-order by MID. Test extra/missing/reordered answer lines, duplicate/missing/truncated MID, group:BUNDLE membership and shared tuple, section-level RTP/RTCP ambiguity, rejected/inactive/non-RTP sections, and bounded evidence refs.",
        "current_session_result": "2026-12-12 closeout: PR #115 MID/BUNDLE structure merged; PR #118 full media section retention and SDP bounds merged; PR #119 RFC3264 direction negotiation merged. Together with PR #108/#110, B3-1 acceptance is complete on main. Main Parser CI 48985601648 SUCCESS and Project Integrity 48985601636 SUCCESS. Production/field parity remain separate and blocked.",
        "next_action": "Closed. Next unique code package is DISPATCH-IMS-D2.4.3-B3-2 RTP MediaLeg, detailed in docs/58 §8."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B3-2",
        "title": "Observation-scoped RTP MediaLeg projection with direction, section, epoch and evidence provenance",
        "priority": "P0",
        "status": "COMPLETED_RTP_STOP_01B_MERGED_MAIN",
        "acceptance_reference": "docs/58_有线调度通信运维全局接续基线与B3-2执行计划_2026-12-12.md §8; docs/56_D2.4.3-B3_SDP_Revision_MediaLeg关联实施合同.md §§3.3–4, 7–9",
        "scope": "Reuse existing RTP parser, SDP offer/answer effective media contracts, section-aware/directional matching and rtp_flows. Project each local observation's RTP flow into a bounded MediaLeg with scoped opaque identity, capture/observation/PCAPNG Section/interface provenance, direction, MediaSection/revision relation, endpoints, SSRC/PT/codec epoch, effective interval, sequence facts and frame evidence count/preview/truncated state. Keep candidate/unmatched/ambiguous/incomplete distinct.",
        "acceptance": [
          "MediaLeg identity is deterministic and observation/scope local; does not expose Call-ID, tags, subscriber identifiers, private addresses or auth values.",
          "Each leg preserves MediaSection, negotiated direction, tuple, SSRC, PT/codec/clock-rate, negotiation epoch/effective interval and capture provenance.",
          "Valid bilateral and unilateral direction contracts, inactive media, re-INVITE/UPDATE epoch changes, SSRC/PT changes and normal RTP streams have positive fixtures.",
          "Shared BUNDLE tuple without a uniquely decoded MID/section discriminator remains ambiguous; wrong direction, endpoint, PT, rejected/invalid/inactive sections cannot be confirmed.",
          "Missing timestamp remains unavailable and cannot be replaced with 0.0 for effective-contract matching; one-sided capture does not infer remote non-transmission.",
          "Evidence frame preview is bounded and includes total count/truncated status; old API/report output remains compatible and new fields are opt-in or contract-versioned.",
          "Python 3.10–3.13, TShark 5.0.0 applicable field oracle, Project State/Integrity/plaintext guard, TCP 10/100 MiB, paging/export, same-run A/B, adversarial interval and high-cardinality gates all remain green."
        ],
        "non_goals": [
          "No new RTP wire parser or SDP/SIP state-machine rewrite.",
          "No RFC 8285 MID extension element decoder in this slice without a proven test/data gap.",
          "No cross-observation MediaLeg merge, one-way delay/jitter/path/loss calculation or uncalibrated clock normalization.",
          "No MOS, endpoint playback or root-cause claim from RTP visibility or sequence gaps alone.",
          "No widening of protocol scope to unrelated protocols absent field evidence."
        ],
        "current_session_result": "RTP-STOP-01A merged via PR #158 at c9189f7. RTP-STOP-01B merged via PR #159 at d72e0c7; exact-head Parser CI 49096271585 and Project Integrity 49096271607 SUCCESS. Strict evaluator and frame provenance are on main. Runtime remains not_assessed unless validated media profile, trusted recorder continuity/direction attestation and Dialog state are supplied. See docs/64 and the 2026-12-13 PR159/160 handoff.",
        "next_action": "Completed for local evidence-gate implementation. The external trusted recorder continuity source, validated service/device media profile and runtime Dialog-state provider are a separate integration decision; do not enable candidates until supplied. Next package is B3-3 RTCP reporter/target hardening."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B3-3",
        "title": "RTCP reporter/target evidence hardening and operator diagnostics",
        "status": "COMPLETED_MERGED_MAIN_ALL_EXACT_HEAD_AND_POST_MERGE_GATES_GREEN",
        "priority": "P0",
        "acceptance_reference": "docs/65_有线调度协议分析包与故障知识库扩展合同_2026-12-13.md §3, §4, §5, §8; docs/27_通信运维故障知识库与风险诊断规范.md; docs/28_有线调度协议分析矩阵与验收计划.md",
        "scope": "Reuse netparse/protocols/rtcp.py compound parser and communications.py RTCP report evidence projection. Audit SR/RR report-block multiplicity, reporter vs target identity, reporter/target direction, SDP/media-section/negotiation scope, RTCP compound subpacket provenance, capture Section/interface/timestamp completeness, and output/summary evidence. Add targeted positive, negative, ambiguous, unknown, malformed and truncated tests; use fixed TShark 5.0.0 oracle where field semantics are exposed.",
        "acceptance": [
          "SR and RR packets with 0..31 report blocks preserve each report block's target SSRC, metrics and originating frame/subpacket offset.",
          "Reporter SSRC and report-target SSRC remain distinct throughout parser, correlation, summary and UI; never infer same identity.",
          "Direction and target association require a unique effective SDP media contract / MediaSection / negotiation; ambiguous BUNDLE, SSRC reuse, tuple overlap or missing RTP target remains unknown with reason codes.",
          "Multiple report blocks, repeated compound subpackets and multi-port RTCP endpoint mapping preserve all evidence without collapsing packet and block counts.",
          "Capture time unavailable, timestamps non-monotonic, PCAPNG Section/interface mismatch or incomplete observation scope cannot produce cross-scope timing or a false QoS claim.",
          "Malformed/truncated SR/RR block count, SDES chunk, BYE reason, XR block, padding and compound trailing bytes fail closed with bounded diagnostics.",
          "No RR/XR evidence means receiver-reported loss/jitter is unavailable; no single-point packet sequence observation is presented as network loss or end-to-end MOS.",
          "Python 3.10–3.13, Project Integrity/plaintext guard, applicable TShark oracle, TCP 10/100 MiB, paging/export, same-run A/B and adversarial/high-cardinality gates remain green."
        ],
        "non_goals": [
          "Do not rewrite RTCP parser or replace the communications.py association model.",
          "Do not invent MOS, one-way delay or end-to-end loss from incomplete RTCP or a single capture observation.",
          "Do not treat no RR as proof of no media, and do not promote KB maturity from synthetic-only tests.",
          "Do not change production decoder selection or product version."
        ],
        "next_action": "Check PR #177 Parser CI run 49109146633. If SUCCESS, verify exact head 7a3fe04 and merge with expected head; then check main post-merge Parser CI and Project Integrity. If failure, inspect exact failed job/step and fix only the evidence-location implementation/tests; do not relax thresholds. The code adds rtcp.udp_payload_frame_offset, one compact canonical location per surfaced SR/RR report block, and a short ID/status on report rows; tests cover exact frame/file spans, capture/Section/interface isolation, repeated frame identity, missing timestamp/file offset and invalid spans. After merge, sync final main SHA and B3-3 state. Next B3-4 reuses D2.4.1/.2 ClockEvidence/timelines; then B4 REGISTER-to-release, D2.5-A transport Findings and D2.5-B KB.",
        "current_session_result": "PR #177 merged to main at f633daa4f4735866e04007e0c25f8afe8f0fad41. Exact-head Parser CI 49109146633 and Project Integrity 49109146722 SUCCESS; main post-merge Parser CI 49110126196 and Project Integrity 49110126259 SUCCESS. Added one canonical capture/Section/interface-scoped source location per surfaced SR/RR report block, compact report-row references, and UDP-payload frame offset. B3-3 closed.",
        "current_sub_slice": "DISPATCH-IMS-D2.4.3-B3-3-RTCP-EVIDENCE-SCOPE",
        "next": "B3-4 ClockEvidence-gated RTCP cross-observation integration. Reuse D2.4.1/.2; no independent second clock model and no uncalibrated delay/jitter/loss inference."
      },
      {
        "id": "DISPATCH-IMS-D2.4.3-B3-4",
        "title": "ClockEvidence-gated cross-observation RTCP and media correlation",
        "status": "READY_NEXT_DESIGN_AUDITED",
        "priority": "P0",
        "acceptance_reference": "docs/68 §7; docs/50–52 ClockEvidence and timeline contracts",
        "scope": "Reuse existing CaptureContext, ClockEvidence, independent observation timelines and capture/Section/interface provenance; only compare timestamps when clock validity and relationship support it.",
        "non_goals": [
          "No new independent clock model",
          "No frame-order-as-wall-clock fallback",
          "No cross-capture tuple/SSRC proximity guessing",
          "No inferred delay/jitter/loss without compatible clocks and sufficient evidence"
        ],
        "next_action": "Start B3-4: reuse D2.4.1 CaptureContext/ClockEvidence and D2.4.2 independent observation timelines to gate RTCP cross-observation comparability. Keep NOT_COMPARABLE when clocks are missing, invalid, or incompatible; do not infer delay/jitter/loss from frame order or SR/RR fields without valid evidence. Acceptance: positive/negative/unknown/wrong-scope/missing-clock cases, capture/Section/interface isolation, time offset/drift evidence, bounded findings, fixed TShark 5.0.0 oracle where applicable, Python 3.10–3.13, Project Integrity, and existing TCP 10/100 MiB/paging/export/A-B/adversarial/high-cardinality gates. After B3-4: D2.5-A UDP/TCP/SCTP transport Findings → B4 REGISTER-to-release lifecycle → D2.5-B cross-protocol KB. See docs/68.",
        "next": "Implement test-first on clean main branch per docs/69; reuse existing CaptureContext/ClockEvidence and per-scope timelines; no drift inference."
      },
      {
        "id": "DISPATCH-IMS-D2.5-A2",
        "title": "UDP datagram transport Finding adapter",
        "status": "COMPLETED_MERGED_MAIN_POST_MERGE_GATES_GREEN",
        "priority": "P1",
        "parent_work_package": "DISPATCH-IMS-D2.5-A",
        "acceptance_reference": "docs/70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md §4.2, §7, §12",
        "scope": "Normalize existing UDP decoder diagnostics into transport-finding.v1 with frame and capture/Section/interface evidence, raw checksum plus NOT_VERIFIED status, scope-level direction metadata and compatible inline/on-demand/sink packet reports.",
        "acceptance": [
          "Positive normal datagram creates no Finding; malformed/truncated/incomplete UDP datagram diagnostics map to the four allowlisted rule IDs.",
          "Frame, capture ID, Section/interface and legacy diagnostic index are stable and scope-correct.",
          "Raw checksum is preserved but not interpreted as verified; unknown direction/interface remain unknown; ONE_SIDE is explicit.",
          "No generic UDP connection, ACK, retransmission, request/response timeout or root-cause inference.",
          "Legacy report/API remains compatible, packet summary/on-demand/sink work, evidence is bounded and private.",
          "Python 3.10–3.13, TShark 5.0.0 where applicable, Project Integrity, TCP 10/100 MiB, same-run A/B and adversarial/high-cardinality gates pass."
        ],
        "non_goals": [
          "No UDP session/connection state or generic transaction matcher.",
          "No new UDP decoder or IP fragment reassembly.",
          "No checksum validity claim from the raw field.",
          "No business lifecycle conclusion before A4/B4 correlation."
        ],
        "current_session_result": "UDP datagram adapter A2 accepted and merged as part of D2.5-A A0–A4. Historical PR #197 validation remains in the earlier record; do not treat it as current open work.",
        "next_action": "Closed. Reuse normalized UDP transport findings; next sequence is current RTP-stop Stage 02B, followed by D2.5-B."
      },
      {
        "id": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION",
        "title": "Wire signed RTP-stop policy and collector continuity trust inputs into the application Service",
        "status": "IN_PROGRESS_02B.7_INTEGRATED_ACCEPTANCE",
        "priority": "P0",
        "acceptance_reference": "docs/88_02B7_端到端集成验收与可见Finding呈现计划_2026-12-15.md",
        "scope": "Protected key/issuer registry and rotation/revocation; collector issuance/attestation resolver; trusted CaptureObservation time basis; exact Dialog/fork/SDP revision/media-leg context; fail-closed Service/report/NOC integration.",
        "non_goals": [
          "No request/PCAP supplied key or verified flag",
          "No secrets or real collector signing keys committed to the public repository",
          "No global RTP silence timeout",
          "No inference of audible silence, endpoint playback, on-wire loss or physical fault location from one capture"
        ],
        "current_session_result": "02B.6 PR #244 merged at b9e0c2a. Exact-head parser and integrity passed; main Project Integrity passed; main Parser CI still running at last check. 02B.7 closes Service→Finding→UI→evidence path and full negative/batch/privacy matrix.",
        "next_action": "Implement one full synthetic Service positive case with host-bootstrap trusted runtime, exact Dialog/Fork/SDP/MediaLeg, signed clock/policy/continuity and exactly one RTP-stop candidate Finding; then render the same media_lifecycle.transport_findings in bilingual per-Dialog UI with clickable last-RTP frame. Add negative matrix for trust/signature/key/clock/collector/scope/direction/filter/drop/truncation/Dialog/Fork/SDP revision/MID/BUNDLE/hold/release/threshold, batch isolation, API/export parity, privacy/XSS/resource caps. No new protocol or external NOC."
      },
      {
        "id": "D2.5-B1",
        "title": "Design evidence-based failure-domain-aware Finding and common communication troubleshooting knowledge base",
        "status": "PLANNED_AFTER_02B_COMPLETION",
        "priority": "P1",
        "acceptance_reference": "docs/81_有线调度通信运维故障归因架构与实施基线_2026-12-15.md; docs/research/dispatch_oss_market_signal_refresh_2026-12-15.md",
        "scope": "After Stage 02B closes, audit the existing KB and add backward-compatible evidence-bound attribution for network_path, endpoint_or_service, capture_sensor, analysis_pipeline, storage_or_query and unknown; create synthetic regressions for filter/fragment/export/queue/restart/FIN-RST/framing cases.",
        "non_goals": [
          "No new active KB rules from anecdotal issues alone",
          "No second Finding/KB schema",
          "No HOMER/VoIPmonitor backend clone",
          "No root cause from single-point packet absence"
        ],
        "current_session_result": "Research/design only; no runtime schema or code implemented in this session. Blocked until 02B trust integration is complete."
      }
    ],
    "milestone_status": {
      "MARKET-01": "IN_PROGRESS — Market-driven scope now includes wired dispatch IMS. First source/user-issue audit is recorded in docs/research/ims_dispatch_open_source_market_audit_2026-12-10.md; actual field protocol demand and first integration gap remain gated by the user's complete call capture.",
      "TCP-OPS-01": "SUPERSEDED_MARKET_REBASE — Existing eight-scenario catalog is legacy implementation/reference only, not an evidence-ranked backlog.",
      "NP-M1-01": "PAUSED_MARKET_REBASE — Existing parser/schema/registry work retained; no further exhaustive protocol work absent a proven user need.",
      "Implementation": "DISPATCH-IMS-01: NO protocol parser implementation until D0 field-PCAP analysis confirms actual protocols and smallest integration gap. Existing TCP foundation changes remain separately tracked.",
      "Other protocols": "Evidence-driven, but wired dispatch/IMS is now an explicitly authorized product profile; actual protocol inclusion and implementation order are determined from complete field PCAP and mature-tool integration gaps.",
      "TCP-SCALE-POC-01": "EXECUTED — 10/100/500 MiB benchmark results and follow-up scale/paging/resource work are retained in this state and linked research/implementation records. 500 MiB full Python parse exceeded the 6 GiB cap; no 500 MiB native NetParse support claim. This POC is historical/shared foundation, not the current DISPATCH-IMS-01 blocker.",
      "TCP-FACTS-01": "ACCEPTED — PR #14 merged at 58b447905ef24fce0b32b57630c60262d7403093; same-runner/same-SHA 100 MiB A/B RSS -10.0255%, elapsed -1.4248%, report bytes and all parity unchanged.",
      "TCP-PAGE-01": "ACCEPTED / MERGED — PR #15 merge 083e33c; exact-head CI, 100 MiB export and same-run A/B passed.",
      "TCP-RESOURCE-01": "ACCEPTED — PR #16 merged at 6addfde987cc97e37ff3fdf5098528748e1f5aa5. 64k reverse-disjoint: list 1.022590/0.937397 s vs SortedContainers 0.538433/0.471597 s (Full/Diagnostics); random: list 0.978977/0.801037 s vs candidate 0.905060/0.774289 s. Keep list; no runtime dependency.",
      "TCP-LIFECYCLE-01": "PAUSED_BY_USER_SCOPE_EXPANSION — first offline EOF/FIN/RST slice is accepted; cleanup/closed-flow ownership, late data/tuple reuse, slow-consumer/export cleanup and soak remain unfinished and are preserved as shared TCP foundation work.",
      "TCP-RESOURCE-02": "ACCEPTED — PR #17 merged at 0719797470206a0fd47bf7bff4d8217756804a80. Exact PR head fdfde6239e56ece37aac35716291c7aa884e8470 Parser CI 47072077690 + Project Integrity 47072077671 passed. 4 Python versions each 198 passed / 2 skipped. 100 MiB A/B: RSS -2.3419%, elapsed +2.8739%, report bytes delta 0, all parity true. 100 MiB paging/export and 64k interval benchmark passed. Main merge Parser CI 47073301746 and Integrity 47073301864 are the post-merge checks.",
      "DISPATCH-IMS-01": "D0 ACCEPTED — authorized field capture review and protocol inventory documented. Field evidence is scoped to the analyzed sample; capture omissions are not negative network facts.",
      "DISPATCH-IMS-02": "COMPLETED — PR #30 merged to main at e94898f087950bc507730e3f1e73ec4db68daf53. PR-head Parser CI 48547575016 / Project Integrity 48547575059 passed; post-merge Parser CI 48548833393 / Project Integrity 48548833267 passed. This is an integrated POC, not field parity or production IMS acceptance.",
      "DISPATCH-IMS-03": "COMPLETED — canonical architecture, protocol matrix and evidence-based KB baseline merged via PR #26; maintained by docs/26–28.",
      "DISPATCH-IMS-D1": "D1-B SYNTHETIC TOOL RUNTIME COMPARISON MERGED AND MAIN CI GREEN (PR #50 HOMER run #11, Parser CI #616, Integrity #792); D1-A AUTHORIZED FIELD PARITY BLOCKED; D1-C PRODUCTION DECODER NOT_SELECTED.",
      "DISPATCH-IMS-D2": "D2.4.3 B3-1 complete on main; B3-2 RTP MediaLeg READY; B3-3 RTCP reporter/target → B3-4 cross-observation media candidate → B4 lifecycle → D2.5-A UDP/TCP/SCTP Findings → D2.5-B cross-protocol KB."
    },
    "latest_session_memo": "docs/conversations/2026-12-15_02B3_CollectorRegistry实现与CI接续纪要.md",
    "latest_sync_commit": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "tcp_scale_poc_01_results_2026_11_30": {
      "status": "EXECUTED",
      "environment": {
        "host": "WSL2 Ubuntu 24.04, 16 vCPU, 8 GB RAM",
        "python": "3.12.3",
        "tshark": "4.2.2"
      },
      "measurements": [
        {
          "size_mib": 10,
          "packets": 8270,
          "sessions": 66,
          "python": {
            "elapsed_s": 4.85265,
            "packets_per_s": 1704.22,
            "peak_rss_bytes": 314593280
          },
          "tshark": {
            "elapsed_s": 1.188106,
            "packets_per_s": 6960.66,
            "peak_rss_bytes": 19574784
          },
          "packet_count_parity": true
        },
        {
          "size_mib": 100,
          "packets": 82579,
          "sessions": 66,
          "python": {
            "elapsed_s": 55.92721,
            "packets_per_s": 1476.54,
            "peak_rss_bytes": 2942992384
          },
          "tshark": {
            "elapsed_s": 18.59065,
            "packets_per_s": 4441.96,
            "peak_rss_bytes": 19431424
          },
          "packet_count_parity": true
        },
        {
          "size_mib": 500,
          "packets": 412839,
          "sessions": 66,
          "python": {
            "status": "MemoryError under a 6 GB address-space cap"
          },
          "tshark": {
            "elapsed_s": 472.012097,
            "packets_per_s": 874.64,
            "peak_rss_bytes": 19615744
          },
          "packet_count_parity": null
        }
      ],
      "sample_sha256": {
        "10MiB": "d69f5ec1e09b53886a6e2be96cc5c985659359353cc8fd1c8d66e3f71ff1a124",
        "100MiB": "c4ecd310100452bee009e0c13ff72fb8147735d770014c20514f8fb29e231783",
        "500MiB": "35cb8b778d28a3d899278a8692b720f4760c8080e206a83204f5314be5b2be7f"
      },
      "harness_fixes": [
        "TShark branch parsed '-T ek' output as if it were '-T json'; now streams '-T fields -e frame.number -e tcp.stream'",
        "peak RSS returned nothing on Windows; added GetProcessMemoryInfo fallback"
      ],
      "conclusions": [
        "当前in-memory路径在本组合成样本和主机上呈现明显内存放大：10 MiB输入约300 MiB RSS，100 MiB输入约2.74 GiB RSS；不能据此外推全部真实流量。",
        "TShark路径本次三档实测RSS约18.5–18.7 MiB；500 MiB在Python受6 GB地址空间上限下MemoryError，而TShark完成。",
        "仅10 MiB与100 MiB档Python/TShark packet/session counts parity成立；500 MiB Python未完成，不能称为双边parity。"
      ],
      "not_concluded": [
        "10/100 MiB packet/session parity不等于TCP finding、stream reassembly或逐帧诊断语义一致。",
        "500 MiB Python未完成，因此该档无双边parity。",
        "发现级对照的197个soft delta尚未全部逐帧归因；78个duplicate-ACK delta需要按修正后的规则重跑授权语料。",
        "Negotiated SACK duplicate-ACK implementation is in the rebased feature branch; its CI and field-capture parity are pending.",
        "生产解析引擎与是否建设streaming adapter仍未决定。"
      ],
      "reference": "work/NetParse-Ops-Lab/docs/TCP_SCALE_POC_01.md"
    },
    "tcp_finding_parity_01_results_2026_11_30": {
      "status": "EXECUTED",
      "tool": "work/NetParse-Ops-Lab/tools/tcp_finding_parity.py",
      "tests": "PR #5 merge 9f2755fc CI: Parser run 46473773819; Python 3.10/3.11/3.12/3.13 each 151 passed, 2 skipped; TShark golden value/position/frame diff 0. Project integrity run 46473773919 passed state/JSON and plaintext guard. Test inventory: duplicate-ACK rules 31; parity 17; stream reassembly 19.",
      "reference": "work/NetParse-Ops-Lab/docs/TCP_FINDING_PARITY.md",
      "method": "hard facts (connection set, packet count, payload bytes, RST/FIN, zero window) must agree; engine-rule differences are reported as attributed soft deltas; claims the capture cannot support are listed as blind spots",
      "totals": {
        "connections_compared": 1667,
        "hard_mismatches": 0,
        "soft_deltas": 197,
        "blind_spots": 30,
        "soft_by_class": {
          "duplicate_acks": 78,
          "gap_evidence": 58,
          "keepalives": 55,
          "out_of_order": 4,
          "retransmissions": 2
        }
      },
      "captures": {
        "built_in_sample": 1,
        "poc_synthetic_10MiB": 66,
        "poc_synthetic_100MiB": 66,
        "field_core_net_abnormal": 420,
        "field_ims_normal": 369,
        "field_core_net_normal": 325,
        "field_ims_abnormal": 420
      },
      "findings": [
        "PR #2: RFC 5681 base duplicate-ACK rule correction merged; remove unrequired SEG.SEQ equality, retain unchanged advertised-window base condition and greatest ACK semantics.",
        "PR #4: bilateral SACK Permitted negotiation gate; new SACK sequence-space information can act as alternative duplicate-ACK evidence when window changes.",
        "Current ACK must equal greatest cumulative ACK; advertised-window condition compares the window value to last incoming ACK window, not the previous ACK number. All ACK-bearing segments update baseline; payload-bearing ACK does not itself count as duplicate ACK.",
        "SACK scoreboard is relative to cumulative ACK, preserves and shifts still-unacknowledged ranges across ACK advancement, prunes cumulatively acknowledged regions, handles 32-bit wrap, ignores below-ACK DSACK/history, suppresses repeated blocks and counts partial extensions; cap 4096 disjoint ranges per direction with visible overflow degradation.",
        "PR #3 FIN-overtakes-gap / same-4-tuple generation tests remain merged; PR #4 adds RST-before-late-payload offline reassembly oracle. These do not prove live close-state retention/expiry or resource cleanup."
      ],
      "not_concluded": [
        "IP fragmentation, IPv6 extension headers and tunnelling are not covered.",
        "Multi-point capture correlation is not covered.",
        "No frame-by-frame GUI cross-check against Wireshark was performed.",
        "The production parsing engine is still undecided."
      ],
      "post_rule_change_rerun": {
        "status": "PENDING_LOCAL_AUTHORIZED_PCAPS",
        "reason": "PR #5 now includes same-frame NetParse decision attribution. The original four authorized field PCAPs remain local to the user's environment and cannot be accessed from the GitHub tool session; raw PCAP must not be uploaded.",
        "expected_command": "python tools/tcp_finding_parity.py --pcap <authorized-capture.pcap> --json artifacts/tcp-parity/post-frame-attribution/<capture-name>.json --fail-on-hard-mismatch --tshark-timeout 900",
        "acceptance": "0 hard mismatch; inspect the original 78 duplicate-ACK deltas individually; per-frame status BOTH / TSHARK_ONLY_NETPARSE_REJECTED / NETPARSE_ONLY / UNATTRIBUTED with raw frame/time/SEQ/ACK/window/SACK and NetParse state reason; no missing mapping may be silently promoted to attributed."
      },
      "methodology_update": "D23 merged: TShark duplicate frame IDs first; retain full NetParse decision only for requested frames; NetParse positive frames reuse existing lightweight events; explicit negative state wins; report same-frame BOTH / TSHARK_ONLY_NETPARSE_REJECTED / NETPARSE_ONLY / UNATTRIBUTED, exact NetParse reason and interpretation boundary."
    },
    "pull_request": "PR #134 product fix MERGED; PR #135 final docs/state handoff MERGED; no open PRs at closeout.",
    "active_test_branch": "feat/tcp-server-side-paging-2026-12-02",
    "recent_pull_requests": [
      {
        "number": 135,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/135",
        "status": "MERGED",
        "head": "8827c7014c311ca69cf099b9bd8d0cbea8f0f4e5",
        "merge_commit": "09017182403a9adb72b2959bb31332ebb90ccc97",
        "scope": "Final state, README/docs indexes, global execution docs and 2026-12-13 B3-2 missing timestamp handoff memo.",
        "project_integrity_run": 49058907331,
        "project_integrity_status": "SUCCESS",
        "main_post_merge_project_integrity_run": 49059141297,
        "main_post_merge_project_integrity_status": "SUCCESS"
      },
      {
        "number": 122,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/122",
        "status": "MERGED",
        "merged_at": "2026-12-12T15:56:53Z",
        "merge_commit_sha": "ff627eee49a2696065078944d73672efb96132af",
        "note": "Observation-scoped RTP MediaLeg projection with direction/section/epoch/provenance, packet and byte stats, bounded evidence; PR exact-head full CI PASS."
      },
      {
        "number": 119,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/119",
        "status": "MERGED",
        "merged_at": "2026-12-12T14:28:19Z",
        "note": "RFC3264 offer-answer media direction; latest main dafa6c0"
      },
      {
        "number": 118,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/118",
        "status": "MERGED",
        "merged_at": "2026-12-12T14:06:20Z",
        "note": "complete media-section retention and SDP resource/evidence bounds"
      },
      {
        "number": 115,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/115",
        "status": "MERGED",
        "merged_at": "2026-12-12T13:54:48Z",
        "note": "MID/BUNDLE structure and membership validation"
      },
      {
        "number": 13,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/13",
        "merge_commit_sha": "7dc83690389594c17d48f2bd43d8b01d6b2f5035",
        "status": "MERGED / Parser CI 3.10–3.13 PASS / Project Integrity PASS / 10+100 MiB benchmark PASS",
        "parser_run_id": 46704236041,
        "project_integrity_run_id": 46704236074,
        "benchmark_job_id": 142846126959,
        "merge_parser_run_id": 46705032337,
        "merge_integrity_run_id": 46705032068
      },
      {
        "number": 2,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/2",
        "merge_commit_sha": "737b01202077f6e6e8f1b4731ca8bf3f225e3929",
        "status": "MERGED / CI GREEN",
        "parser_run_id": 46456512446,
        "project_integrity_run_id": 46456512371
      },
      {
        "number": 3,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/3",
        "merge_commit_sha": "19ad1425f11a2e593dc5f1104a669d56596f8f0e",
        "status": "MERGED / CI GREEN",
        "parser_run_id": 46458772416,
        "project_integrity_run_id": 46458772447
      }
    ],
    "superseded_pull_request": {
      "numbers": [
        1,
        6
      ],
      "status": "CLOSED UNMERGED — PR1 FIN feature superseded by PR8; PR6 diagnostics branch superseded by PR7"
    },
    "tcp_mode_benchmark_2026_12_01": {
      "run_id": 46562108489,
      "benchmark_job": "tcp-mode-benchmark (10 MiB)",
      "capture_bytes": 10486412,
      "packets": 8270,
      "capture_sha256": "d69f5ec1e09b53886a6e2be96cc5c985659359353cc8fd1c8d66e3f71ff1a124",
      "full": {
        "sessions": 66,
        "elapsed_seconds": 8.794298,
        "packets_per_second": 940.38,
        "peak_rss_bytes": 1316491264,
        "report_bytes": 270780298,
        "findings": 141
      },
      "diagnostics_only": {
        "sessions": 66,
        "elapsed_seconds": 8.459295,
        "packets_per_second": 977.62,
        "peak_rss_bytes": 1202499584,
        "report_bytes": 245271601,
        "findings": 141
      },
      "delta": {
        "peak_rss_reduction_bytes": 113991680,
        "peak_rss_reduction_ratio": 0.086587,
        "elapsed_reduction_seconds": 0.335003,
        "report_size_reduction_bytes": 25508697,
        "report_size_reduction_ratio": 0.094204
      },
      "parity": {
        "packet_count": true,
        "session_count": true,
        "tcp_packet_count": true,
        "non_stream_finding_counts": true
      },
      "caveats": [
        "Synthetic 10 MiB corpus and GitHub-hosted Ubuntu runner only; no field-performance claim.",
        "TShark executable unavailable in benchmark runner, so no live TShark comparison from this job.",
        "10 MiB capture generated 270.8 MB full / 245.3 MB diagnostics JSON (about 25.8x / 23.4x input); profile packet field trees and output serialization before attempting 100 MiB.",
        "This does not demonstrate 500 MiB support; input bytes and ParsedPacket/FieldNode/report remain materialized."
      ]
    },
    "latest_pr": 144,
    "tcp_packet_detail_2026_12_01": {
      "status": "MERGED",
      "merge_commit_sha": "3c93fd703a41773f286b5ec00f0db587f08f09be",
      "parser_ci_run_id": 46617553579,
      "project_integrity_run_id": 46617553348,
      "benchmark_job_id": 142538726953,
      "ten_mib": {
        "bytes": 10485142,
        "packets": 8269,
        "sessions": 66,
        "sha256": "0af18ec570ec5cd438c7aa4877643e3292668269d40d12bf4d6e900218c75fe3",
        "full_inline_json_bytes": 271094420,
        "full_on_demand_json_bytes": 11902435,
        "full_inline_peak_rss": 1317806080,
        "full_on_demand_peak_rss": 132902912,
        "diagnostics_inline_json_bytes": 245588856,
        "diagnostics_on_demand_json_bytes": 11120596,
        "diagnostics_inline_peak_rss": 1204170752,
        "diagnostics_on_demand_peak_rss": 124334080,
        "field_nodes_inline": 380370,
        "field_nodes_on_demand": 0,
        "findings_parity": true
      },
      "hundred_mib": {
        "bytes": 104857572,
        "packets": 82578,
        "tcp_packets": 82578,
        "sessions": 66,
        "sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
        "tcp_mode": "full",
        "packet_detail_mode": "on_demand",
        "findings": 141,
        "report_json_bytes": 113981297,
        "field_nodes": 0,
        "worker_elapsed_seconds": 18.891422,
        "component_profile_seconds": 9.914432,
        "peak_rss_bytes": 1082085376,
        "tshark_available": false
      },
      "boundaries": [
        "Upload is still read fully into bytes; not file-backed streaming.",
        "100MiB API JSON is still 113.98MB and packet/session metadata are materialized.",
        "UI packet list still renders filtered rows without virtualization.",
        "500MiB is not supported or claimed."
      ]
    },
    "tcp_batch_compaction_2026_12_01": {
      "status": "MERGED",
      "merge_commit_sha": "d516a61c8c2172a77b1aa5335c52e84e8e836ac7",
      "parser_ci_run_id": 46620212200,
      "project_integrity_run_id": 46620212337,
      "benchmark_job_id": 142547974535,
      "ten_mib": {
        "bytes": 10485142,
        "packets": 8269,
        "sessions": 66,
        "sha256": "0af18ec570ec5cd438c7aa4877643e3292668269d40d12bf4d6e900218c75fe3",
        "full_inline_json": 273180133,
        "full_on_demand_json": 10634143,
        "full_inline_rss": 1324126208,
        "full_on_demand_rss": 128856064,
        "diagnostics_inline_json": 247674713,
        "diagnostics_on_demand_json": 9852448,
        "diagnostics_inline_rss": 1210216448,
        "diagnostics_on_demand_rss": 120324096,
        "field_nodes_inline": 380370,
        "field_nodes_on_demand": 0,
        "correlation_visibility_parity": true,
        "findings_parity": true,
        "signature_bytes_removed_per_copy": 1677012
      },
      "hundred_mib": {
        "bytes": 104857572,
        "packets": 82578,
        "tcp_packets": 82578,
        "sessions": 66,
        "sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
        "tcp_mode": "full",
        "packet_detail_mode": "on_demand",
        "findings": 141,
        "api_report_json_bytes": 97977988,
        "packet_json_bytes": 80589778,
        "session_json_bytes": 16528296,
        "correlated_flow_json_bytes": 850121,
        "worker_elapsed_seconds": 21.544068,
        "component_profile_seconds": 10.815417,
        "peak_rss_bytes": 1033506816,
        "packets_per_second": 3832.98,
        "tshark_available": false
      },
      "boundaries": [
        "200-row pagination limits DOM only; full packet summaries remain in browser memory.",
        "100 MiB batch API response is still ~98 MB; packet summary JSON is ~80.6 MB.",
        "Upload remains full bytes in memory; not a bounded streaming pipeline.",
        "500 MiB is not supported or claimed."
      ]
    },
    "ci_status": {
      "as_of": "2026-12-02",
      "current_branch_status": "PR #13 merged as 7dc83690389594c17d48f2bd43d8b01d6b2f5035. PR-head Parser CI 46704236041 passed Python 3.10–3.13, including TShark Golden sample replay; Project Integrity 46704236074 passed; benchmark 142846126959 passed. Post-merge main Parser CI 46705032337: four Python jobs passed; benchmark job 142849078584 was in progress at documentation sync. Post-merge Project Integrity 46705032068 passed.",
      "current_dispatch_2026_12_11": {
        "main_merge": "06b8898fc152796b3673de1ce33819c329b2c84e",
        "parser_ci": {
          "run_id": 48597849501,
          "run_number": 616,
          "status": "success"
        },
        "homer_hep_runtime": {
          "run_id": 48597849682,
          "run_number": 11,
          "status": "success"
        },
        "project_integrity": {
          "run_id": 48597849591,
          "run_number": 792,
          "status": "success"
        },
        "d2_pr53": {
          "head": "6dd791cb200ea379c2accdb267794b52f31f399d",
          "parser_run_id": 48598691448,
          "project_integrity_run_id": 48598691571,
          "status": "in_progress"
        }
      },
      "current_dispatch_2026_12_12": {
        "main_merge": "d9bc130384c0e287127b596f280af1fba5e8ccfb",
        "parser_ci": {
          "run_id": 48904870811,
          "status": "in_progress_at_sync_cutoff",
          "python_3_10": "success",
          "python_3_11": "success",
          "python_3_12": "success",
          "python_3_13": "success",
          "tshark_5_0_0_oracle": "success",
          "tcp_10_mib": "in_progress"
        },
        "project_integrity": {
          "run_id": 48904870725,
          "status": "success"
        },
        "pr81_exact_head": {
          "parser_run_id": 48844095716,
          "parser_status": "success",
          "project_integrity_run_id": 48844095709,
          "project_integrity_status": "success"
        }
      }
    },
    "tcp_file_backed_ingress_2026_12_02": {
      "capture_bytes": 104857572,
      "packets": 82578,
      "sessions": 66,
      "tcp_packets": 82578,
      "findings": 141,
      "sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
      "report_json_bytes": 97977988,
      "packet_json_bytes": 80589778,
      "session_json_bytes": 16528296,
      "correlated_flow_json_bytes": 850121,
      "field_nodes": 0,
      "component_profile_seconds": 10.923607,
      "elapsed_seconds": 21.699772,
      "packets_per_second": 3805.48,
      "peak_rss_bytes": 928370688,
      "tshark_large_capture_available": false,
      "baseline_comparison": {
        "baseline_elapsed_seconds": 21.544068,
        "elapsed_delta_seconds": 0.15570400000000006,
        "elapsed_delta_percent": 0.723,
        "baseline_packets_per_second": 3832.98,
        "packets_per_second_delta": -27.5,
        "baseline_peak_rss_bytes": 1033506816,
        "peak_rss_reduction_bytes": 105136128,
        "peak_rss_reduction_percent": 10.173,
        "response_bytes_delta": 0
      }
    },
    "tcp_session_facts_2026_12_02": {
      "status": "ACCEPTED_CODE_AND_PERFORMANCE_GATES_PASSED",
      "branch": "feat/tcp-on-demand-session-facts-2026-12-02",
      "pull_request": 14,
      "code_head": "a6c6806e5d8f0eec5e13146e70c10dcc4f512de4",
      "base_sha": "fb7f55aea693186554fb2b3376d5c7ed27e38d7e",
      "parser_ci_run": 46815221051,
      "project_integrity_run": 46815221102,
      "benchmark_job": 143235253390,
      "benchmark": {
        "input_bytes": 104857572,
        "input_sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
        "packets": 82578,
        "sessions": 66,
        "findings": 141,
        "baseline_ref": "fb7f55aea693186554fb2b3376d5c7ed27e38d7e",
        "repeats_per_version": 2,
        "baseline_median": {
          "peak_rss_bytes": 928610304,
          "elapsed_seconds": 21.702593,
          "packets_per_second": 3804.99,
          "report_bytes": 97978387
        },
        "head_median": {
          "peak_rss_bytes": 835579904,
          "elapsed_seconds": 21.509763,
          "packets_per_second": 3839.64,
          "report_bytes": 97978387
        },
        "delta": {
          "peak_rss_reduction_bytes": 93030400,
          "peak_rss_reduction_ratio": 0.100182,
          "elapsed_increase_seconds": -0.19283,
          "elapsed_increase_ratio": -0.008885,
          "report_bytes_delta": 0
        },
        "parity": {
          "packet_count": true,
          "session_count": true,
          "tcp_packet_count": true,
          "finding_count": true,
          "non_stream_finding_counts": true,
          "stream_finding_counts": true,
          "report_bytes": true,
          "correlated_flow_json_bytes": true,
          "stream_gap_regions": true,
          "stream_overlap_bytes": true,
          "packet_detail_mode": true,
          "same_input_sha256": true,
          "report_components": true
        },
        "acceptance": {
          "all_parity": true,
          "rss_improved": true,
          "elapsed_regression_within_15_percent": true
        }
      },
      "non_claims": [
        "Measurement applies to this deterministic 100 MiB corpus and GitHub runner; not a guarantee for every field capture.",
        "TShark was unavailable for the 100 MiB runner; no large-capture TShark parity claim.",
        "Not server-side paging.",
        "Not a fully bounded streaming parser.",
        "No 500 MiB support."
      ]
    },
    "tcp_server_side_paging_2026_12_02": {
      "status": "IN_PROGRESS_PR15_PENDING",
      "branch": "feat/tcp-server-side-paging-2026-12-02",
      "base_sha": "58b447905ef24fce0b32b57630c60262d7403093",
      "implementation": [
        "temporary SQLite packet-summary store per analysis_id",
        "on-demand only packet_summary_sink; inline and CLI contracts unchanged",
        "first 200 packet summaries per capture returned from analyze endpoints",
        "server-side offset/search/protocol-stack-layer filtering",
        "streamed full JSON export reading summaries in bounded batches",
        "DELETE analysis route; 15-minute idle TTL",
        "per-analysis 256 MiB, global 1 GiB and 16 active-report limits",
        "local browser File.slice() remains source for selected-frame detail"
      ],
      "tests_added": [
        "multi-capture page order and pagination",
        "server-side search",
        "TCP and IPv4 protocol-stack layer filtering",
        "full export packet-summary completeness and correlation parity",
        "single-capture on-demand API store",
        "TTL and per-analysis disk quota failure"
      ],
      "limitations": [
        "process-local report registry; multi-worker deployments require sticky routing/shared store",
        "report handles may be lost on process restart",
        "server paging bounds browser delivery, not parser ParsedPacket/session working set",
        "no 500 MiB support"
      ],
      "acceptance_pending": [
        "Python 3.10-3.13 full suites",
        "Node inline JS syntax",
        "TShark Golden when available",
        "Project Integrity plaintext guard",
        "same-SHA 10/100 MiB page query/export/disk/RSS/time benchmark",
        "complete packet/session/findings/stream/multi-point parity"
      ]
    },
    "tcp_page_2026_12_02": {
      "status": "CODE_AND_BENCHMARK_ACCEPTANCE_PASS — FINAL STATE-ONLY COMMIT CHECKS PENDING",
      "branch": "feat/tcp-server-side-paging-2026-12-02",
      "pull_request": 15,
      "latest_head": "98deb62bafcf9d58ebde02cd7d5482dc3429f421",
      "prior_head_benchmark": {
        "head": "e24b25a46f36e0d360ee4f9ff5653d22e40bef29",
        "capture_bytes": 104857572,
        "capture_sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
        "packets": 82578,
        "sessions": 66,
        "first_page_rows": 200,
        "first_response_bytes": 17582894,
        "sqlite_store_bytes": 136196096,
        "peak_rss_after_analysis_bytes": 598986752,
        "page_offsets": [
          0,
          200,
          400,
          600,
          800
        ],
        "page_rows": [
          200,
          200,
          200,
          200,
          200
        ],
        "page_latency_ms": [
          28.943,
          5.835,
          5.258,
          5.139,
          4.876
        ],
        "median_page_latency_ms": 5.258,
        "full_export_bytes": 97978831,
        "full_export_elapsed_seconds": 138.667391,
        "export_peak_rss_bytes": 598986752,
        "full_export_json_close_valid": true
      },
      "performance_finding": "Server paging is functional and bounded the initial packet rows to 200; 100 MiB API initial response is still 17.58 MB due report metadata/sessions/findings. The full export initially took 138.667s because iter_export repeatedly called get_page with growing OFFSET. This was a real unacceptable performance regression and was not accepted.",
      "corrective_change": "ced9ae5 + be1038a + eb3f4d1 + a014fe4: 1,000-row keyset reads; registry lock only during DB read; coalesce output to ~64 KiB; hard 60 s and chunk-count gates; valid recursive JSON arrays; active_exports reference pin + deferred close/TTL/LRU deletion; test full 4,000-row export during TTL/explicit close.",
      "limitations": [
        "process-local report registry; sticky routing/shared store required for multi-worker",
        "temporary reports may not survive process restart",
        "server paging bounds browser packet rows and response, not parser-internal ParsedPacket/session RSS",
        "first response still includes sessions/findings and is 17.58 MB on the 100 MiB synthetic case",
        "no 500 MiB support"
      ],
      "acceptance_pending": [
        "state-only sync commit Parser CI and Project Integrity",
        "verify latest PR head then merge with expected_head_sha",
        "verify main merge SHA, main HEAD and main CI"
      ],
      "latest_verified_head": "cb6fd7a7c0977b2ecd0ba249618aebba0458e42e",
      "latest_code_head": "cb6fd7a7c0977b2ecd0ba249618aebba0458e42e",
      "latest_verified_runs": {
        "parser_ci_run": 46908537510,
        "project_integrity_run": 46908537590,
        "benchmark_job_id": 143557611526,
        "parser_conclusion": "success",
        "integrity_conclusion": "success",
        "benchmark_conclusion": "success"
      },
      "latest_benchmark": {
        "capture_bytes": 104857572,
        "capture_sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
        "packets": 82578,
        "sessions": 66,
        "analysis_elapsed_seconds": 17.285527,
        "first_page_rows": 200,
        "initial_response_bytes": 17582894,
        "sqlite_store_bytes": 136196096,
        "page_offsets": [
          0,
          200,
          400,
          600,
          800
        ],
        "page_row_counts": [
          200,
          200,
          200,
          200,
          200
        ],
        "page_latency_ms": [
          20.515,
          5.529,
          4.808,
          4.413,
          4.316
        ],
        "median_page_latency_ms": 4.808,
        "full_export_bytes": 97978831,
        "full_export_seconds": 1.529344,
        "response_chunk_count": 1480,
        "maximum_allowed_chunk_count": 6081,
        "time_gate_seconds": 60,
        "peak_rss_after_analysis_bytes": 599293952,
        "baseline_ab_rss_bytes": 855308288,
        "head_ab_rss_bytes": 835383296,
        "ab_rss_reduction_bytes": 19924992,
        "ab_rss_reduction_ratio": 0.023296,
        "baseline_ab_elapsed_seconds": 16.904024,
        "head_ab_elapsed_seconds": 16.944871,
        "ab_elapsed_increase_seconds": 0.040848,
        "ab_elapsed_increase_ratio": 0.002416,
        "ab_report_bytes_delta": 0,
        "ab_all_parity": true,
        "prior_cursor_export_seconds": 320.089316,
        "prior_offset_export_seconds": 138.667391,
        "interpretation": "Latest tested docs/code HEAD cb6fd7a passed full matrix and exact 100MiB test. RSS improved 2.3296%; elapsed regressed 0.2416% within 15% gate; report parity unchanged. Export 1.529344s, 1,480 chunks, median page 4.808ms. Store process-local; first response 17.58MB; no parser-internal or 500MiB support claim."
      }
    },
    "latest_session_result": "PR #134 merged missing-timestamp chronology fix. Exact-head Parser CI/Project Integrity and main post-merge Parser CI/Project Integrity all SUCCESS. PR #135 final handoff/state synchronization merged; post-merge Project Integrity 49059141297 SUCCESS. Next: B3-2 MediaLeg timestamp completeness and per-metric timestamp evidence gating.",
    "last_merged_pr": {
      "number": 62,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/62",
      "merge_commit": "42d48c6234e2ebbed35ab699b2261ff6d96da1d8",
      "head": "9dce0548ba883bc25b9e88ef1fc2f88d47f1fc33",
      "parser_ci_run": 48724461689,
      "parser_ci_conclusion": "success",
      "project_integrity_run": 48724461499,
      "project_integrity_conclusion": "success",
      "main_post_merge_parser_run": 48725862761,
      "main_post_merge_parser_conclusion": "success",
      "main_post_merge_integrity_run": 48725862763,
      "main_post_merge_integrity_conclusion": "success"
    },
    "open_items": [
      {
        "id": "K5",
        "title": "public repository has no LICENSE file",
        "status": "OPEN / needs a decision by the owner",
        "detail": "yqh-core/netparse-ops-lab is public since 2026-11-30 (ADR-15) but carries no SPDX licence, so the default is all-rights-reserved: nobody may legally reuse it. Choosing a licence (MIT / Apache-2.0 / a proprietary notice) is an owner decision and also affects how the integrated third-party tools are attributed."
      },
      {
        "id": "DISPATCH-CAPTURE-TOPOLOGY",
        "title": "Confirm SLL2 interface mapping, IMS node topology and subscriber identity semantics",
        "status": "OPEN",
        "detail": "The PCAP combines Loopback and Ethernet observations; UE-A appears with multiple subscriber identities. Confirm interface-to-node mapping and business identity semantics without sharing authentication secrets."
      },
      {
        "id": "DISPATCH-D1-ORACLE",
        "title": "Run fixed-version TShark parity on sanitized or synthetic dispatch corpus",
        "status": "OPEN — synthetic TShark oracle GREEN; authorized field-PCAP parity BLOCKED",
        "detail": "PR #39 synthetic TShark 5.0.0 oracle passed. This does not close D1-A; authorized sanitized IMS field-PCAP protocol/frame/field/value/offset parity remains pending. Never upload credential-bearing original capture to public GitHub/CI."
      },
      {
        "id": "DISPATCH-CAPTURE-REDACTION",
        "title": "Create a redacted/synthetic regression corpus from the authorized field capture",
        "status": "OPEN",
        "detail": "Original capture contains SIP Digest material and cleartext SNMP community; do not commit raw PCAP. Remove credentials, identities, private addresses, Call-IDs and sensitive payloads or create synthetic equivalent fixtures."
      },
      {
        "id": "DISPATCH-KB-SEED-VALIDATION",
        "title": "Turn candidate troubleshooting catalogue into tested, versioned KB rules",
        "status": "OPEN — KB v1.8.0 / 21 rules (13 active, 8 planned); all 13 active remain synthetic_regression_only, field_confirmed=0, production_verified=0.",
        "detail": "Promote no rule beyond synthetic maturity without authorized sanitized field evidence, independent corroboration and positive/negative/capture-boundary/malformed tests."
      },
      {
        "id": "DISPATCH-IMS-D1",
        "title": "Authorized field-PCAP / mature-tool parity and decoder adapter ADR",
        "priority": "P0",
        "status": "IN_PROGRESS — D1-B synthetic runtime comparisons merged and main checks green; D1-A field parity BLOCKED; D1-C production decoder NOT_SELECTED",
        "acceptance": "docs/35_有线调度通信运维全局复核与项目执行基线.md; docs/33_有线调度IMS合并后基线与D1执行计划.md",
        "detail": "PR #50 merged at 06b8898fc152796b3673de1ce33819c329b2c84e; main HOMER HEP run #11, Parser CI #616 and Project Integrity #792 all SUCCESS. Authorized sanitized field-PCAP frame/field/value/offset parity remains blocked. Production decoder remains NOT_SELECTED. Knowledge v1.5.0 active rules are synthetic-only."
      },
      {
        "id": "DISPATCH-D1-TOOL-SEMANTICS",
        "title": "Compare mature SIP/media troubleshooting workflows and define decoder adapter ADR",
        "status": "OPEN — sngrep 1.10.0 offline comparison automated; exact-head run pending; VoIPmonitor/HOMER runtime comparisons remain open",
        "detail": "sngrep role is SIP call/Dialog and message-flow comparison, not a frame/offset or media-quality oracle. The workflow pins upstream commit 3b5a62b27b1851784a9bd8d358828164f46d1793, builds ephemerally and checks five Call-IDs and key SIP markers from -T export. Do not mark runtime passed until the exact-head Actions run is green. VoIPmonitor needs isolated offline DB/recording disabled; HOMER needs HEP ingest/query."
      },
      {
        "id": "DISPATCH-IMS-D2.1",
        "title": "Complete LinkType/VLAN/SLL/SLL2 deterministic regression",
        "priority": "P0",
        "status": "IN_PROGRESS — PR #53 open; exact-head CI pending",
        "detail": "Clean-base PR #53 contains SLL v1 metadata, truncation/invalid address length diagnostics, QinQ VLAN offsets and SLL/SLL2 metadata tests. Merge only after exact-head Parser CI, TShark oracle, Project Integrity and benchmark gates pass."
      }
    ],
    "tcp_interval_benchmark_2026_12_03": {
      "head": "fdfde6239e56ece37aac35716291c7aa884e8470",
      "list_64k": {
        "reverse_disjoint": {
          "full_seconds": 1.17732,
          "diagnostics_seconds": 1.030795
        },
        "random_shuffle": {
          "full_seconds": 1.176363,
          "diagnostics_seconds": 1.010223
        }
      },
      "sortedcontainers_64k": {
        "reverse_disjoint": {
          "full_seconds": 0.669755,
          "diagnostics_seconds": 0.545343
        },
        "random_shuffle": {
          "full_seconds": 1.148027,
          "diagnostics_seconds": 0.970683
        }
      },
      "decision": "Keep Python list as production default; optional SortedContainers has large reverse-only gain but small random-shuffle gain and is not added as a runtime dependency."
    },
    "tcp_resource_02": {
      "branch": "main",
      "status": "ACCEPTED / MERGED",
      "resource_model": {
        "per_flow": {
          "payload_bytes": 67108864,
          "out_of_order_bytes": 16777216,
          "segments": 20000,
          "intervals": 20000
        },
        "analysis": {
          "payload_bytes": 134217728,
          "out_of_order_bytes": 67108864,
          "segments": 100000,
          "intervals": 100000,
          "active_flows": 10000
        },
        "batch": {
          "payload_bytes": 201326592,
          "out_of_order_bytes": 100663296,
          "segments": 150000,
          "intervals": 150000,
          "active_flows": 20000
        }
      },
      "acceptance": "Do not accept defaults until Parser CI, Project Integrity, resource unit tests, no-limit parity and 100 MiB API performance gates pass. Defaults are preview safety guardrails based on supported ingress ceilings, not empirically optimal field-traffic limits.",
      "merge_commit": "0719797470206a0fd47bf7bff4d8217756804a80",
      "final_head": "fdfde6239e56ece37aac35716291c7aa884e8470",
      "parser_run_id": 47072077690,
      "integrity_run_id": 47072077671,
      "main_parser_run_id": 47073301746,
      "main_integrity_run_id": 47073301864,
      "ab": {
        "input_sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
        "packets": 82578,
        "sessions": 66,
        "baseline_peak_rss_bytes": 855277568,
        "pr_peak_rss_bytes": 835248128,
        "peak_rss_reduction_bytes": 20029440,
        "peak_rss_reduction_ratio": 0.023419,
        "baseline_elapsed_seconds": 21.822989,
        "pr_elapsed_seconds": 22.450156,
        "elapsed_increase_seconds": 0.627167,
        "elapsed_increase_ratio": 0.028739,
        "baseline_report_bytes": 97978387,
        "pr_report_bytes": 97978387,
        "all_parity": true
      },
      "paging_100mib": {
        "analysis_elapsed_seconds": 26.456973,
        "first_response_bytes": 17582894,
        "initial_packet_rows": 200,
        "sqlite_bytes": 136196096,
        "peak_rss_bytes": 564887552,
        "page_rows": [
          200,
          200,
          200,
          200,
          200
        ],
        "page_latency_ms": [
          29.637,
          7.368,
          7.037,
          6.866,
          6.737
        ],
        "median_page_latency_ms": 7.037,
        "full_json_bytes": 97978831,
        "export_seconds": 2.111474,
        "chunks": 1480,
        "chunk_limit": 6081,
        "valid_json": true,
        "raw_capture_persisted": false,
        "payload_persisted": false,
        "store_process_local": true
      }
    },
    "current_pr17": {
      "number": 17,
      "status": "MERGED",
      "merge_commit": "0719797470206a0fd47bf7bff4d8217756804a80",
      "main_parser_run_id": 47073301746,
      "main_parser_conclusion": "success",
      "main_integrity_run_id": 47073301864,
      "main_integrity_conclusion": "success",
      "docs_state_integrity_run_id": 47073747366,
      "docs_state_integrity_conclusion": "success"
    },
    "current_lifecycle_branch": {
      "branch": "main",
      "last_feature_branch": "feat/tcp-lifecycle-01-offline-capture-boundary",
      "final_head": "ee48fa078047d8d1b8caf6b2f0c43c1fb550bbe9",
      "merge_commit": "15bf2d5dce454aa7eb2d5ccc37dee1af93201f6d",
      "status": "FIRST_SLICE_ACCEPTED_MERGED / TCP_LIFECYCLE_01_REMAINS_IN_PROGRESS"
    },
    "current_pr19": {
      "number": 19,
      "status": "MERGED",
      "merge_commit": "15bf2d5dce454aa7eb2d5ccc37dee1af93201f6d",
      "head": "ee48fa078047d8d1b8caf6b2f0c43c1fb550bbe9",
      "parser_run_id": 47076242607,
      "parser_conclusion": "success",
      "integrity_run_id": 47076243527,
      "integrity_conclusion": "success",
      "main_parser_run_id": 47077318535,
      "main_parser_status": "success",
      "main_integrity_run_id": 47077318681,
      "main_integrity_conclusion": "success",
      "main_parser_conclusion": "success",
      "docs_state_integrity_run_id": 47078188404,
      "docs_state_integrity_status": "queued"
    },
    "tcp_lifecycle_01_first_slice": {
      "status": "ACCEPTED / MERGED",
      "merge_commit": "15bf2d5dce454aa7eb2d5ccc37dee1af93201f6d",
      "ab": {
        "input_sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
        "packets": 82578,
        "sessions": 66,
        "baseline_peak_rss_bytes": 855298048,
        "pr_peak_rss_bytes": 835397632,
        "peak_rss_reduction_bytes": 19900416,
        "peak_rss_reduction_ratio": 0.023267,
        "baseline_elapsed_seconds": 17.634915,
        "pr_elapsed_seconds": 17.597151,
        "elapsed_reduction_seconds": 0.037764,
        "elapsed_reduction_ratio": 0.002141,
        "baseline_report_bytes": 97978387,
        "pr_report_bytes": 98008562,
        "report_bytes_delta": 30175,
        "session_json_bytes_delta": 30175,
        "old_semantic_parity": true,
        "lifecycle_metadata_deterministic": true,
        "lifecycle_status_counts": {
          "no_close_control_observed": 64,
          "half_close_observed": 1,
          "reset_observed": 1
        }
      },
      "paging_100mib": {
        "analysis_elapsed_seconds": 18.633113,
        "first_response_bytes": 17613069,
        "initial_packet_rows": 200,
        "sqlite_bytes": 136224768,
        "peak_rss_bytes": 599617536,
        "median_page_query_ms": 5.066,
        "full_json_bytes": 98009006,
        "chunks": 1481,
        "export_seconds": 1.506907,
        "valid_json": true,
        "raw_capture_persisted": false,
        "payload_persisted": false,
        "store_process_local": true
      },
      "interval_64k": {
        "list_reverse_full_seconds": 0.772911,
        "list_reverse_diagnostics_seconds": 0.679563,
        "sorted_reverse_full_seconds": 0.586034,
        "sorted_reverse_diagnostics_seconds": 0.443399,
        "list_random_full_seconds": 0.926142,
        "list_random_diagnostics_seconds": 0.757942,
        "sorted_random_full_seconds": 1.028665,
        "sorted_random_diagnostics_seconds": 0.885076,
        "decision": "Retain built-in list; SortedContainers wins reverse-disjoint but is slower on random-shuffle."
      }
    },
    "pending_documentation_pr": {
      "number": 37,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/37",
      "branch": "docs/dispatch-global-baseline-2026-12-10",
      "head_before_state_update": "63b7c54c9fb9fe3b0642a3dcb6f6739ed0c7abc7",
      "status": "OPEN / exact-head validation running",
      "parser_ci_run_id": 48555954668,
      "parser_ci_status": "IN_PROGRESS — Python 3.10/3.11/3.12/3.13 matrix passed; Windows TShark 5.0.0 synthetic oracle and TCP mode benchmark still running as last observed",
      "project_integrity_run_id": 48555954621,
      "project_integrity_status": "SUCCESS",
      "note": "PR #22 is already merged (2026-12-10T03:10:49Z); do not treat it as pending."
    },
    "pr23_exact_head": {
      "number": 23,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/23",
      "status": "CLOSED_UNMERGED_SUPERSEDED_BY_PR30",
      "branch": "feat/ims-protocol-decoder-foundation-2026-12-10",
      "head": "1261359c02bea4802cd593ad6fb6aba398395815",
      "parser_ci_run": "48537781263",
      "project_integrity_run": "48537781201",
      "checks": {
        "python-3.10": "success",
        "python-3.11": "success",
        "python-3.12": "success",
        "python-3.13": "success",
        "tshark-5.0.0-synthetic-ims-oracle": "success",
        "tcp-mode-benchmark-10-MiB": "success",
        "project-integrity": "success"
      },
      "large_capture_baseline": {
        "source": "docs/conversations/2026-12-10_通信运维架构知识库与协议矩阵推进.md",
        "100MiB_tcp_same_run_ab": {
          "parity": true,
          "rss_change_pct": -2.1632,
          "elapsed_change_pct": 1.5682,
          "elapsed_gate_pct": 15
        },
        "paging": {
          "median_page_ms": 8.218,
          "full_export_seconds": 2.714861,
          "peak_rss_bytes": 563040256
        },
        "tshark_100MiB_tcp_comparator": "unavailable; no large-file TShark parity claim"
      },
      "remaining_acceptance": [
        "authorized sanitized field-PCAP parity",
        "sngrep SIP transaction/Dialog/fork/ladder comparison",
        "HOMER/VoIPmonitor media and RTCP workflow comparison",
        "full SIP lifecycle/fork/PRACK state machine",
        "versioned SDP revisions/m-line MID mapping",
        "complete directional RTP/RTCP/RR/XR quality semantics",
        "SCTP I-DATA/association lifecycle",
        "license/distribution/privacy/deployment adapter ADR",
        "production knowledge-base validation and simple operator UI"
      ]
    },
    "docs_architecture_pr26": {
      "number": 26,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/26",
      "branch": "docs/dispatch-ims-architecture-kb-2026-12-10",
      "status": "MERGED_TO_MAIN",
      "docs": [
        "docs/26_有线调度通信运维总体架构与端到端流程.md",
        "docs/27_通信运维故障知识库与风险诊断规范.md",
        "docs/28_有线调度协议分析矩阵与验收计划.md"
      ],
      "scope": "Architecture L0-L7, protocol workflow matrix, fault knowledge/risk schema, D1-D5 acceptance gates, ADR D22, roadmap, bilingual README and handoff.",
      "project_integrity_checkpoint_head": "b672d371173062b74cd313a2aba489df138c8d20",
      "project_integrity_run": "48539992518",
      "project_integrity_conclusion": "success",
      "merged_at": "2026-12-10T11:54:21Z",
      "merge_commit": "d5447346db3efbcc7171faef2687624492549158"
    },
    "canonical_document_pr26": {
      "number": 26,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/26",
      "branch": "docs/dispatch-ims-architecture-kb-2026-12-10",
      "status": "MERGED_TO_MAIN",
      "merged_at": "2026-12-10T11:54:21Z",
      "head": "151ec956a7b34307a91dc0ed4dbd8f3916ad1b8c",
      "merge_commit": "d5447346db3efbcc7171faef2687624492549158",
      "project_integrity_run": "48539992518",
      "project_integrity": "success",
      "canonical_files": [
        "docs/26_有线调度通信运维总体架构与端到端流程.md",
        "docs/27_通信运维故障知识库与风险诊断规范.md",
        "docs/28_有线调度协议分析矩阵与验收计划.md"
      ]
    },
    "superseded_duplicate_docs_pr27": {
      "number": 27,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/27",
      "status": "CLOSED_UNMERGED",
      "reason": "Duplicate architecture/plan PR; unique additions were incorporated into PR #26 before merge."
    },
    "pr23_merge_blocker": {
      "number": 23,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/23",
      "status": "OPEN / DIRTY / SOURCE_ONLY",
      "branch": "feat/ims-protocol-decoder-foundation-2026-12-10",
      "head": "1261359c02bea4802cd593ad6fb6aba398395815",
      "previous_base": "58c0f3e7b77def2c53c4e2959660d3302d87cf56",
      "current_main": "d5447346db3efbcc7171faef2687624492549158",
      "mergeable_state": "dirty",
      "path_conflicts": [
        "PROJECT_STATE.json",
        "README.md",
        "docs/07_路线图.md",
        "docs/11_长期研发总控台.md",
        "docs/README.md",
        "docs/26_有线调度IMS协议解码基础POC与数据合同.md (collides with canonical main docs/26 architecture)",
        "docs/27_有线调度协议精细分析与故障知识库实施计划.md (collides with canonical main docs/27 KB/risk)"
      ],
      "decision": "Do not force merge. Reconstruct a clean code branch on current main; port parser/UI/tests/tools; rename POC docs to docs/29-31; reconcile shared metadata.",
      "code_head_checks": {
        "parser_ci_run": "48537781263",
        "project_integrity_run": "48537781201",
        "python_3_10_to_3_13": "success",
        "tshark_5_0_0_synthetic_ims_oracle": "success",
        "tcp_benchmark_10_mib": "success",
        "recorded_100_mib_ab": "parity true; RSS -2.1632%; elapsed +1.5682% (within 15% gate)",
        "recorded_paging": "median 8.218 ms; full export 2.714861 s",
        "tshark_100_mib_tcp_comparator": "unavailable; no large capture parity claim"
      },
      "replacement_branch": "feat/ims-decoder-clean-integration-2026-12-10",
      "reconstruction_status": "Clean replacement PR #30 open; code/test/UI port first pass and latest four SLL2 metadata commits through source 562cfa3 are included. First CI identified and fixed a malformed 19-byte SLL2 fixture; latest exact-head CI pending.",
      "replacement_pr": 30
    },
    "experimental_alternative_branch": {
      "branch": "feat/ims-forked-rseq-isolation-v2-2026-12-10",
      "head": "b104e4d3da1e712d9419b681dd11279e1b75e085",
      "status": "NOT_SELECTED / NO_CI",
      "comparison": "Compared with PR #23 head 1261359, this branch has one unique test-only commit and is 12 commits behind; its one added test covers same-RSeq PRACK isolation across forked Dialogs. No Actions/check runs were found. Keep PR #23 as the POC baseline; review/port the test only if the new branch lacks equivalent coverage and then validate it on the new exact HEAD."
    },
    "ported_pr23_artifacts": [
      "docs/29_有线调度IMS解码POC与数据合同.md",
      "docs/30_有线调度协议精细分析与故障知识库执行计划.md",
      "docs/31_有线调度运维分析工作流与首批故障规则.md",
      "docs/research/ims_dispatch_open_source_market_update_2026-12-10.md",
      "docs/conversations/2026-12-10_有线调度SIP生命周期状态机与界面证据推进.md"
    ],
    "clean_code_rebuild": {
      "branch": "feat/ims-decoder-clean-integration-2026-12-10",
      "status": "MERGED_TO_MAIN_POST_MERGE_CI_GREEN",
      "base_main": "7be91ebda1833229ccf03a1fe5cb71d56fdea517",
      "latest_known_head": "ef3735e69bbddd52ad1d63286b57b2bae78a0bde",
      "source_pr": 23,
      "source_branch": "feat/ims-protocol-decoder-foundation-2026-12-10",
      "source_head": "df8c2f1a5173ef565a50bd9747ebb5e597ca6ccb",
      "migrated_paths": [
        ".github/workflows/ci.yml",
        "work/NetParse-Ops-Lab/README.md",
        "work/NetParse-Ops-Lab/README.zh-CN.md",
        "work/NetParse-Ops-Lab/netparse/api.py",
        "work/NetParse-Ops-Lab/netparse/communications.py",
        "work/NetParse-Ops-Lab/netparse/decoder.py",
        "work/NetParse-Ops-Lab/netparse/knowledge/__init__.py",
        "work/NetParse-Ops-Lab/netparse/knowledge/ims_rules_v1.json",
        "work/NetParse-Ops-Lab/netparse/models.py",
        "work/NetParse-Ops-Lab/netparse/protocols/diameter.py",
        "work/NetParse-Ops-Lab/netparse/protocols/rtcp.py",
        "work/NetParse-Ops-Lab/netparse/protocols/rtp.py",
        "work/NetParse-Ops-Lab/netparse/protocols/sctp.py",
        "work/NetParse-Ops-Lab/netparse/protocols/sdp.py",
        "work/NetParse-Ops-Lab/netparse/protocols/sip.py",
        "work/NetParse-Ops-Lab/netparse/service.py",
        "work/NetParse-Ops-Lab/netparse/stream.py",
        "work/NetParse-Ops-Lab/pyproject.toml",
        "work/NetParse-Ops-Lab/tests/test_api.py",
        "work/NetParse-Ops-Lab/tests/test_ims_protocols.py",
        "work/NetParse-Ops-Lab/tests/test_ims_tshark_oracle.py",
        "work/NetParse-Ops-Lab/tools/compare_tcp_session_facts.py",
        "work/NetParse-Ops-Lab/tools/create_ims_oracle_sample.py",
        "work/NetParse-Ops-Lab/tools/ims_tshark_oracle.py",
        "work/NetParse-Ops-Lab/tools/tcp_scale_poc.py",
        "work/NetParse-Ops-Lab/web/index.html"
      ],
      "total_paths": 26,
      "docs_preserved_on_main": [
        "docs/29_有线调度IMS解码POC与数据合同.md",
        "docs/30_有线调度协议精细分析与故障知识库执行计划.md",
        "docs/31_有线调度运维分析工作流与首批故障规则.md",
        "docs/research/ims_dispatch_open_source_market_update_2026-12-10.md",
        "docs/conversations/2026-12-10_有线调度SIP生命周期状态机与界面证据推进.md"
      ],
      "exact_head_checks": {
        "initial_head": "9089afb0fdb84a5125bb48e083227bb82cf0fc44",
        "initial_project_integrity": "success",
        "initial_parser_ci": "failed — Python 3.12/3.13 each reported the same malformed SLL2 truncation test fixture; 304 passed / 2 skipped",
        "root_cause": "test fixture used literal backslash sequences and constructed 76 bytes, not 19 bytes",
        "fix_commit": "5487e2e374f7af1a6798955fbf3ba97dcc53f36b",
        "fixed_expression": "bytes((0x08, 0x00)) + bytes(17)",
        "latest_known_pre_state_head": "ef3735e69bbddd52ad1d63286b57b2bae78a0bde",
        "latest_exact_head_result": "PENDING — exact checks on final state-updated head"
      },
      "next_gate": "Project Integrity + Python 3.10–3.13 + TShark 5.0.0 selected-field oracle + TCP scale/performance + UI tests",
      "source_extra_commits": [
        "12bd1fe991f595e6d5ce5f7b1eed902cec182881",
        "ab4a456e7e61d7c7d9c58c50979b1f4e04be87b4",
        "44fad7a3f85a23fbe48b388cdb921120b8e78d6d",
        "562cfa3e71ade224a02fdd1d95a8cbf71b6f64a3",
        "f7f78c361abacbb0abaaff161540e285d1b58894",
        "776ba6d1e8315c4e323d8e27004734a06c3745dc",
        "df8c2f1a5173ef565a50bd9747ebb5e597ca6ccb"
      ],
      "sll2_incremental_files": [
        "work/NetParse-Ops-Lab/netparse/decoder.py",
        "work/NetParse-Ops-Lab/netparse/models.py",
        "work/NetParse-Ops-Lab/netparse/service.py",
        "work/NetParse-Ops-Lab/netparse/protocols/...",
        "work/NetParse-Ops-Lab/netparse/localization.py",
        "work/NetParse-Ops-Lab/tests/test_ims_protocols.py"
      ],
      "sll2_scope": "Preserve SLL2 v2 protocol/reserved/kernel interface index/hardware type/packet type/address length/address, truncation diagnostics, field offsets/bit lengths, sparse compact summary metadata, Loopback versus outgoing distinctions, and Chinese field labels. PCAPNG interface_id remains a separate namespace from kernel SLL2 ifindex.",
      "pr_number": 30,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/30",
      "pr_status": "OPEN / EXACT-HEAD CI PENDING",
      "sll2_latest_commits_note": "After initial 4 SLL2 metadata commits, three more source commits added Chinese labels and Loopback/outgoing tests. Synced localization.py and the full latest test file to clean branch, while reapplying the corrected 19-byte truncated SLL2 fixture.",
      "merge_commit": "e94898f087950bc507730e3f1e73ec4db68daf53",
      "pr_head": "968d8525cd980ff1ec6bfaf9143aabb9e981ae31",
      "post_merge_parser_ci_run": 48548833393,
      "post_merge_project_integrity_run": 48548833267
    },
    "last_session": {
      "date": "2026-12-13",
      "current_work_package": "DISPATCH-IMS-D2.4.3-B3-2 / B3-2.4 closeout",
      "main_head_at_session_start": "600e94a88003427ffaeeae55cb82e01297e2c945",
      "main_head_after_code_merge": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
      "product_code_baseline": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
      "completed_work": [
        "Re-read PROJECT_STATE, docs/README, README, docs/11, docs/48/docs/62, active code/test modules, research register, open PRs and Actions.",
        "Identified the real gap: SDP parser had m-line port_count but the effective MediaContract only associated the base RTP/RTCP endpoint pair.",
        "Implemented bounded RFC 8866 default even/odd multi-port RTP/RTCP endpoint expansion through MediaContract, RTP direction matching and RTCP/reporter evidence.",
        "Added explicit unknown handling for rtcp-mux/explicit a=rtcp, count mismatch, odd base, port overflow, duplicate media-level c= and unmodeled c= address suffix/list cases; kept RTP/RTCP candidate status explicit.",
        "Added positive tests for both RTP and RTCP endpoint pairs and negative/unknown tests; corrected a test-only RTCP projection-path assertion based on CI evidence.",
        "Merged product PR #153 at 2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14.",
        "Exact PR-head Parser CI 49071676020 and Project Integrity 49071676006 SUCCESS. Exact-head gates included Python 3.10–3.13, TShark 5.0.0, 10/100 MiB, paging/export, same-run base/PR A/B, adversarial interval and high-cardinality reverse/shuffled tests.",
        "Post-merge main Parser CI 49072296716 and Project Integrity 49072296683 SUCCESS.",
        "Merged docs-only PR #154 at f5bebcf8710dc0ae432c75b47224ebe89271a76b; its post-merge Project Integrity 49071914659 SUCCESS.",
        "Updated README, docs index, long-term control console, architecture baseline, PROJECT_STATE and dated handoff."
      ],
      "current_code_change": "PR #153 merged; SDP multi-port supported-subset association is now part of main.",
      "main_post_sync_project_integrity": "SUCCESS run 49073024658",
      "next_action": "1) Rebuild the useful reason-specific RTP unlinked-candidate work from old PR #151 on current main; do not merge its stale branch. Preserve KB v1.8.0 / 21 rules / 13 active / 8 planned, add the multiport_endpoint_association_unresolved reason, and keep all active rules synthetic-only.\n2) Test-first RTP-STOP-01: require the same capture + PCAPNG Section + interface/sensor + direction scope, active/effective SDP revision and negotiated direction, continuous capture coverage, trustworthy timestamps and a meaningful observation interval. EOF, truncation, filter/drop uncertainty, one-way visibility, VAD/silence, missing timestamps, SSRC/tuple/epoch change or sequence gaps alone must remain unknown/not-proven.\n3) Then B3-3 RTCP reporter/target hardening → B3-4 ClockEvidence cross-observation time comparability → B4 REGISTER-to-release end-to-end lifecycle → D2.5-A UDP/TCP/SCTP transport findings → D2.5-B cross-protocol KB and operator guidance.\n4) Only raise KB rule maturity after authorized sanitized field-PCAP evidence and independent verification; keep D1-A field parity BLOCKED and D1-C production decoder NOT_SELECTED until their ADR/evidence gates close.",
      "latest_session_memo": "docs/conversations/2026-12-13_SDP多端口端到端关联PR153执行交接.md",
      "main_head_at_sync": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "knowledge_catalog_version": "1.8.0",
      "knowledge_catalog_commit": "5e12de1ba5d72c873dc2fa2b812a60ea67ae8060",
      "code_pr_153": {
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/153",
        "head": "c444c24d25303c24ceadad24c7bb0ccf9732f925",
        "merge_commit": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
        "parser_ci_run": 49071676020,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49071676006,
        "project_integrity_status": "SUCCESS",
        "post_merge_parser_ci_run": 49072296716,
        "post_merge_parser_ci_status": "SUCCESS",
        "post_merge_project_integrity_run": 49072296683,
        "post_merge_project_integrity_status": "SUCCESS"
      },
      "docs_pr_154": {
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/154",
        "merge_commit": "f5bebcf8710dc0ae432c75b47224ebe89271a76b",
        "post_merge_integrity_run": 49071914659,
        "post_merge_integrity_status": "SUCCESS"
      },
      "main_head_after_latest_docs_sync": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "latest_repository_main": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "latest_docs_sync_pr": 155,
      "latest_docs_sync_merge_commit": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633"
    },
    "superseded_pull_requests": [
      {
        "number": 23,
        "status": "CLOSED_UNMERGED",
        "superseded_by": 30
      },
      {
        "number": 29,
        "status": "CLOSED_UNMERGED",
        "superseded_by": 30
      }
    ],
    "global_review": "docs/35_有线调度通信运维全局复核与项目执行基线.md",
    "current_session_result": "PR #134 merged missing-timestamp chronology fix. Exact-head Parser CI/Project Integrity and main post-merge Parser CI/Project Integrity all SUCCESS. PR #135 final handoff/state synchronization merged; post-merge Project Integrity 49059141297 SUCCESS. Next: B3-2 MediaLeg timestamp completeness and per-metric timestamp evidence gating.",
    "repository_snapshot_before_global_sync": "main 3b9efc21c7efe82e27db2d59f5fa6099b6305185",
    "current_sync_pr": {
      "number": 42,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/42",
      "status": "OPEN / exact-head Parser CI + Project Integrity + D1-B sngrep runtime workflow pending",
      "branch": "feat/d1b-sngrep-runtime-evidence-2026-12-10",
      "base_main": "657f899196e050aec06188489f7f6c8f533f3cf1",
      "initial_head": "85a3cbc61295e38a62ad3ef4fcb3c5ef66fb6e40",
      "purpose": "Pinned sngrep 1.10.0 offline runtime evidence script, unit tests, GitHub Actions workflow and synchronized project state/handoff."
    },
    "operator_workflow_research": {
      "path": "docs/research/ims_dispatch_operator_workflow_research_2026-12-10.md",
      "status": "reviewed / added to docs index and global baseline",
      "key_decision": "CaptureObservation / capture quality and coverage must be evaluated before interpreting SIP/SDP/RTP; directional RTP visibility, VLAN/SPAN/RX drop/snaplen and multi-sensor timing are first-class evidence.",
      "implementation_landing": [
        "D2 CaptureObservation contract",
        "D3 Capture Quality/Coverage before protocol diagnostics",
        "D4 missing/one-way/dropped/truncated capture regression cases",
        "D5 first screen: what this capture can and cannot prove"
      ],
      "sources": [
        "https://www.voipmonitor.org/doc/Sniffer_troubleshooting",
        "https://docs.livekit.io/reference/telephony/troubleshooting/"
      ],
      "caveat": "Vendor product-specific ports, timeouts and thresholds are not copied as generic IMS dispatch defaults."
    },
    "mature_tool_semantics": {
      "path": "docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md",
      "status": "source/version/license/workflow audit corrected and re-verified; same-corpus runtime comparison OPEN",
      "versions": {
        "tshark": "5.0.0 fixed CI oracle",
        "sngrep": "v1.10.0 official GitHub Release, published 2026-11-25; tag commit 3b5a62b27b1851784a9bd8d358828164f46d1793; upstream LICENSE GPLv3",
        "homer": "11.0.369 official Build-n-Release workflow #137 published/success 2026-10-25; 11.0.371 third-party pre-release signal not treated as stable",
        "voipmonitor_sniffer": "2026.11.0, official changelog 2026-11-06",
        "sipp": "v3.8.0 official release 2026-10-13"
      },
      "same_corpus_plan": "Synthetic scenario set: REGISTER challenge/retry and 2xx text; INVITE 100/180/200/ACK/BYE; 183/100rel/PRACK; CANCEL 200 + INVITE 487; forked To-tags; multiple m-lines/re-INVITE; bidirectional RTP plus SR/RR; single-sided/truncated capture. TShark/NetParse compare frame-field-value-offset on same PCAP; sngrep compare SIP ladder/Dialog; VoIPmonitor runs offline -r PCAP into isolated DB for CDR/RTCP; HOMER receives equivalent events over HEP; SIPp generates deterministic scenarios and PCAPs. Do not force cross-tool output equivalence.",
      "evidence_sources": [
        "https://github.com/sipcapture/homer/actions/workflows/release.yml",
        "https://formulae.brew.sh/formula/sngrep",
        "https://patchwork.yoctoproject.org/project/oe/patch/20261127070038.2221538-1-khem.raj%40oss.qualcomm.com/",
        "https://github.com/SIPp/sipp/releases/tag/v3.8.0",
        "https://www.voipmonitor.org/changelog-sniffer"
      ]
    },
    "decoder_adapter_adr": {
      "path": "docs/36_Decoder_Adapter候选评估与集成决策ADR.md",
      "status": "PROPOSED / PRODUCTION_ENGINE_NOT_SELECTED",
      "decision": "TShark remains fixed oracle; optional external CLI is a conditional candidate after field parity, same-corpus semantics, license/distribution, platform, privacy, performance and process-lifecycle gates. Do not link libwireshark or bundle binaries now."
    },
    "field_pcap_access_audit": {
      "date": "2026-12-10",
      "result": "No authorized wired-dispatch IMS field PCAP/PCAPNG was found among current conversation uploads or the searchable user Library.",
      "only_library_capture": {
        "name": "tcp_ops_lab.pcap",
        "size_bytes": 929,
        "model_generated": true,
        "link_type": "Ethernet",
        "frame_count": 10,
        "observed_traffic": [
          "generic TCP/443 test packets",
          "one UDP/DNS test datagram",
          "one unclassified Ethernet frame"
        ],
        "suitability": "NOT_SUITABLE_FOR_DISPATCH_IMS_D1_A"
      },
      "conclusion": "This tiny model-generated TCP/DNS fixture is not field evidence and cannot validate SIP/SDP/RTP/RTCP/SCTP/Diameter semantics. Do not run or report it as D1-A field parity.",
      "next_action": "Run D1-A only in an authorized controlled environment when an authorized sanitized wired-dispatch IMS capture covering the intended call lifecycle is available. Do not commit raw PCAP or secrets."
    },
    "clean_base_pr": {
      "number": 72,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/72",
      "branch": "feat/dispatch-ims-d2.3.1-clean-main-2026-12-11",
      "head": "5952f34dbec682060713af9b045a3dff6d7557a6",
      "base_main": "2f6832aa1791f441fccaa2d38d54b7e61d3a6dc5",
      "status": "OPEN_DRAFT_MERGEABLE",
      "parser_ci_run": 48764778513,
      "parser_ci_status": "IN_PROGRESS",
      "project_integrity_run": 48764778835,
      "project_integrity_status": "IN_PROGRESS",
      "push_parser_ci_run": 48764753946,
      "push_parser_ci_status": "IN_PROGRESS",
      "push_project_integrity_run": 48764754104,
      "push_project_integrity_status": "SUCCESS"
    },
    "superseded_source_pr": {
      "number": 71,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/71",
      "head": "b2c5289acc1e72099ba79ae2c77efc76ae41df6a",
      "status": "OPEN_DRAFT_DIRTY_SOURCE_ONLY",
      "mergeable_state": "dirty",
      "action": "Close as superseded only after PR #72 exact-head acceptance is complete."
    },
    "last_session_date": "2026-12-13",
    "latest_sync_branch": "docs/dispatch-b3-1-pr108-session-handoff-2026-12-12",
    "baseline_main": "f9bdeea225970dc12a96cedc131c3246eebb42f3",
    "architecture_control_plane": {
      "document": "docs/57_全局架构基线与协议诊断路线_2026-12-12.md",
      "status": "MERGED_MAIN",
      "pr": 114,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/114",
      "merge_commit": "8bdb5db126f3cd1319eca8441c23b8c2d608a55a",
      "exact_head": "5e7cc1f1b24d3c68a940aa308732d415d2827173",
      "pr_project_integrity_run": 48979758859,
      "main_post_merge_project_integrity_run": 48979807519,
      "focus": [
        "dual analysis entrypoints",
        "L0-L6 shared evidence data model",
        "protocol-specific state machines",
        "capture visibility states",
        "risk and knowledge-base maturity",
        "B3-B4-D2.5 execution order"
      ]
    },
    "last_session_memo": "docs/conversations/2026-12-12_统一架构基线增强与PR110合并验收交接.md",
    "current_subpackage": "PR #228 application provider and CaptureTimestampBasis boundary merged; next protected keyring, issuer/collector registration and Service/Dialog/SDP wiring.",
    "docs_sync_pr": 230,
    "docs_sync_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/230",
    "docs_sync_status": "MERGED_MAIN_ALL_PROJECT_INTEGRITY_GATES_GREEN",
    "architecture_market_review_2026_12_13": {
      "document": "docs/61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md",
      "handoff": "docs/conversations/2026-12-13_架构复核_市场对标与B3-2.4执行接续纪要.md",
      "main_base_sha": "410cccb2eeb3e7bfd544dc53af2595f11b75346a",
      "product_code_baseline": "ab977cbe2ab4d262a164c02b7de775d07e826019",
      "repo_status_at_review": "No open PRs or issues on main before this documentation branch; latest main Project Integrity 49059459457 SUCCESS.",
      "conclusion": "Retain existing L0-L6 architecture and shared evidence model; no platform rewrite.",
      "next_unique_code_slice": "B3-2.4 MediaLeg timestamp completeness, observation scope/capture completeness/evidence caps and RTP common Findings.",
      "market_review": [
        "sngrep 1.10.0 offers Media Inspector and SIP-free RTP inspection; do not clone basic SIP ladder/RTP inspector.",
        "VoIPmonitor troubleshooting stresses capture interface, RX drops, SPAN direction/VLAN, filter/snaplen, NAT/relay and SDP/RTP tuple.",
        "HOMER 11.0.391 is a security release; HEP data/query platform, not offline PCAP parser.",
        "heplify 2.1.2 is HEP capture/forwarder under AGPL-3.0; no code/binary bundling without license review.",
        "SIPp 3.8.0 is a repeatable scenario generator, not a parser/diagnoser.",
        "sngrep issues #466/#499/#505/#428/#510 are qualitative engineering signals, not frequency or root-cause evidence."
      ],
      "architecture_hotspots": [
        "Preserve strict packet/observation/Section/interface/time provenance and distinguish duplicates from retransmissions.",
        "Preserve UDP datagram, TCP byte stream and SCTP association semantics.",
        "Keep registration binding, SIP transaction, Dialog/fork, SDP revision, MediaSection, RTP MediaLeg and RTCP reporter/target distinct.",
        "Keep Severity, Confidence, Completeness and OBSERVED/DERIVED/HYPOTHESIS independent.",
        "Gradually decompose communications.py only after characterization tests; no wholesale rewrite.",
        "main API currently reports protected=false; branch-protection/required-check governance remains follow-up."
      ],
      "validation_maturity": {
        "kb_rules": 20,
        "active": 12,
        "planned": 8,
        "field_confirmed": 0,
        "production_verified": 0,
        "field_pcap_parity": "BLOCKED",
        "production_decoder": "NOT_SELECTED"
      },
      "product_state": "v0.3.1 Preview; not production-ready."
    },
    "docs_sync_branch": "docs/postmerge-final-ledger-2026-12-13",
    "docs_sync_latest_head": "2377ff8ff164b210b0ef4f2057595c6a7e24b104",
    "docs_sync_merge_commit": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "docs_sync_exact_head_integrity_run": 49313270399,
    "docs_sync_exact_head_integrity_status": "SUCCESS",
    "docs_sync_post_merge_integrity_run": 49313339484,
    "docs_sync_post_merge_integrity_status": "SUCCESS",
    "b3_2_4_timestamp_completeness_pr139": {
      "status": "MERGED_MAIN",
      "pr": 139,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/139",
      "branch": "feat/b3-2-4-rtp-timestamp-completeness-2026-12-13",
      "original_head": "76836a2f0b24a1469cd920e3a72c7281ff302c6b",
      "final_head": "689334756947ccba540fc68672a0af3ba910bc1a",
      "merge_commit": "a11e0cbe962759decc6f823a0a6c95563dd93435",
      "files": [
        "work/NetParse-Ops-Lab/netparse/communications.py",
        "work/NetParse-Ops-Lab/netparse/service.py",
        "work/NetParse-Ops-Lab/tests/test_rtp_timestamp_evidence.py"
      ],
      "behavior": [
        "RTP per-flow timestamp_completeness is complete / partial / unavailable.",
        "A missing, non-numeric or non-finite capture timestamp is not counted as valid.",
        "An explicitly null wall_timestamp never falls back to event-order/frame-index timestamp.",
        "first_timestamp, last_timestamp and median_interarrival_ms are emitted only when every RTP packet in the flow has a usable capture timestamp.",
        "timestamp_frame_count, timestamp_available_count, timestamp_missing_count and timing_evidence_frame_count are exposed on MediaLeg.",
        "Legacy timing_metrics_status=unavailable_timestamp_missing is preserved for API compatibility."
      ],
      "tests": [
        "complete timestamps",
        "partial timestamps",
        "all timestamps unavailable",
        "non-finite timestamp rejection",
        "MediaLeg projection"
      ],
      "validation": {
        "first_head_parser_ci_run": 49061462091,
        "first_head_parser_ci_status": "FAIL — existing test expected legacy timing_metrics_status token; no product logic defect.",
        "compatibility_fix": "Preserved unavailable_timestamp_missing token while using timestamp_completeness and counters for finer distinction.",
        "final_head_parser_ci_run": 49061547288,
        "final_head_parser_ci_status": "SUCCESS",
        "final_head_project_integrity_run": 49061547310,
        "final_head_project_integrity_status": "SUCCESS",
        "main_post_merge_project_integrity_run": 49062174047,
        "main_post_merge_project_integrity_status": "SUCCESS",
        "main_post_merge_parser_ci_run": 49062174072,
        "main_post_merge_parser_ci_status": "SUCCESS",
        "main_post_merge_parser_ci_url": "https://github.com/yqh-core/netparse-ops-lab/actions/runs/49062174072"
      }
    },
    "latest_code_pr": 228,
    "latest_code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/228",
    "latest_code_merge_commit": "02d07ee6d95e0d568e01fe0e20a6cb0f5e3e41d0",
    "latest_code_head": "b7aee1a1531469d48deb40c72c1c1889669979df",
    "latest_code_branch": "feat/dispatch-ims-rtp-service-provider-2026-12-14",
    "b3_2_4_current_main": {
      "main_sha": "914fef07b77756d60880e51deb606039e5dbff82",
      "pr139": {
        "number": 139,
        "merge_commit": "a11e0cbe962759decc6f823a0a6c95563dd93435",
        "status": "MERGED"
      },
      "pr141": {
        "number": 141,
        "merge_commit": "47e3f7dee6189e269943237eb0d3ed1002ac88e6",
        "status": "MERGED"
      },
      "pr143": {
        "number": 143,
        "merge_commit": "fea0aaffecde63cb7e2bf43359d1cb283058f541",
        "parser_ci_run": 49064140692,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49064140681,
        "project_integrity_status": "SUCCESS"
      },
      "pr144": {
        "number": 144,
        "merge_commit": "914fef07b77756d60880e51deb606039e5dbff82",
        "exact_head": "fb8fcf811485262c01ca2c2bcbc7c015e4842285",
        "parser_ci_run": 49064311307,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49064311229,
        "project_integrity_status": "SUCCESS"
      },
      "pr145": {
        "number": 145,
        "status": "CLOSED_UNMERGED_DUPLICATE_CONSOLIDATED_IN_PR144"
      },
      "pr146": {
        "number": 146,
        "merge_commit": "efbbb5ab2d8f042c0fc63b196b4dfc72c31c2445",
        "status": "MERGED_RESEARCH"
      },
      "main_post_merge": {
        "parser_ci_run": 49065103196,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49065103213,
        "project_integrity_status": "SUCCESS",
        "parser_matrix": {
          "python_3_10": "SUCCESS",
          "python_3_11": "SUCCESS",
          "python_3_12": "SUCCESS",
          "python_3_13": "SUCCESS",
          "tshark_5_0_0": "SUCCESS"
        },
        "tcp_benchmarks": {
          "ten_mib_full_vs_diagnostics": "SUCCESS",
          "selected_frame_on_demand": "SUCCESS",
          "hundred_mib_full_analysis": "SUCCESS",
          "hundred_mib_paging_export": "SUCCESS",
          "adversarial_interval": "SUCCESS",
          "high_cardinality_reverse_shuffled": "SUCCESS",
          "main_push_same_run_pr_ab": "SKIPPED_BY_DESIGN_PR_ONLY",
          "exact_pr_head_same_run_pr_ab": "SUCCESS_ON_PR143_AND_PR144"
        },
        "note": "Main push workflow skips PR-base checkout and same-run PR A/B by design. Both PR #143 and #144 exact-head A/B checks passed."
      }
    },
    "latest_sync_pr": 148,
    "latest_sync_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/148",
    "latest_sync_status": "PR #186 merged; exact-head and post-merge Project Integrity both SUCCESS; docs-only, no new Parser CI run.",
    "latest_code_pr_status": "MERGED_MAIN_ALL_EXACT_HEAD_AND_POST_MERGE_CHECKS_GREEN",
    "open_sdp_multiport_pr": {
      "pr": 153,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/153",
      "branch": "feat/sdp-multiport-endpoint-association-2026-12-13",
      "head": "c444c24d25303c24ceadad24c7bb0ccf9732f925",
      "base_main": "600e94a88003427ffaeeae55cb82e01297e2c945",
      "status": "CLOSED_MERGED_MAIN",
      "merge_commit": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
      "merged_at": "2026-12-13",
      "exact_head_checks": {
        "project_integrity": {
          "run": 49071676006,
          "status": "SUCCESS"
        },
        "parser_ci": {
          "run": 49071676020,
          "status": "SUCCESS",
          "python_3_10": "SUCCESS",
          "python_3_11": "SUCCESS",
          "python_3_12": "SUCCESS",
          "python_3_13": "SUCCESS",
          "tshark_5_0_0_oracle": "SUCCESS"
        },
        "tcp_performance": {
          "status": "SUCCESS",
          "steps": [
            "10 MiB full vs diagnostics-only",
            "inline vs selected-frame on-demand details",
            "100 MiB full analysis",
            "100 MiB server-side paging/page latency/full export",
            "same-run base-vs-PR Session Facts A/B",
            "adversarial TCP interval insertion complexity",
            "high-cardinality reverse and shuffled intervals"
          ]
        }
      },
      "post_merge_main_checks": {
        "parser_ci": {
          "run": 49072296716,
          "status": "SUCCESS",
          "python_3_10": "SUCCESS",
          "python_3_11": "SUCCESS",
          "python_3_12": "SUCCESS",
          "python_3_13": "SUCCESS",
          "tshark_5_0_0_oracle": "SUCCESS",
          "tcp_performance": "SUCCESS"
        },
        "project_integrity": {
          "run": 49072296683,
          "status": "SUCCESS"
        }
      },
      "merge_allowed": true
    },
    "open_docs_handoff_pr": {
      "pr": 155,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/155",
      "branch": "docs/finalize-b3-2-4-merge-state-2026-12-13",
      "head": "2bdbae73e1848fa4340b17aba09b4365e2cff381",
      "status": "MERGED_MAIN",
      "merge_commit": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "project_integrity_run": 49072918849,
      "project_integrity_status": "SUCCESS",
      "post_merge_project_integrity_run": 49073024658,
      "post_merge_project_integrity_status": "SUCCESS"
    },
    "latest_main_after_b3_2_4": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
    "latest_repository_main": "8012b33b97e99eb5da5197a723c55a570d30b0fd",
    "latest_docs_sync_pr": 239,
    "latest_docs_sync_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/230",
    "latest_docs_sync_merge_commit": "8012b33b97e99eb5da5197a723c55a570d30b0fd",
    "latest_docs_sync_integrity_run": 49313270399,
    "latest_docs_sync_integrity_status": "SUCCESS",
    "latest_docs_sync_post_merge_integrity_run": 49313339484,
    "latest_docs_sync_post_merge_integrity_status": "SUCCESS",
    "latest_execution_baseline_doc": "docs/81_有线调度通信运维故障归因架构与实施基线_2026-12-15.md",
    "global_architecture_review_2026_12_13": {
      "as_of": "2026-12-13",
      "main_head_at_session_start": "ea0654393d7433641dcde1920e953257b995700b",
      "latest_product_code_merge": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
      "product_code_pr": 177,
      "parser_ci_run": 49110126196,
      "parser_ci_status": "SUCCESS",
      "parser_ci_applies_to": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
      "project_integrity_run": 49111100697,
      "project_integrity_status": "SUCCESS",
      "project_integrity_applies_to": "ea0654393d7433641dcde1920e953257b995700b",
      "next_work_package": "DISPATCH-IMS-D2.4.3-B3-4",
      "implementation_status": "READY_NEXT; contract audited, code not yet started",
      "closed_superseded_pr": {
        "number": 180,
        "merged": false,
        "reason": "PR #177 already supplies canonical RTCP source locations; PR #180's additional report-row offset projection is not consumed by the canonical builder; branch was 55 commits behind main."
      },
      "knowledge_base": {
        "version": "1.8.0",
        "total_rules": 21,
        "active": 13,
        "planned": 8,
        "field_confirmed": 0,
        "production_verified": 0,
        "active_maturity": "synthetic_regression_only"
      },
      "production_gates": {
        "field_pcap_parity": "BLOCKED",
        "production_decoder": "NOT_SELECTED",
        "product_version": "0.3.1 local Preview"
      },
      "clock_model": {
        "existing": "fixed offset + uncertainty + reference clock + time scale + evidence refs + bounded validity window",
        "drift_model": "NOT_IMPLEMENTED",
        "policy": "do not infer or extrapolate drift"
      }
    },
    "latest_code_parser_ci_run": 49310312476,
    "latest_code_parser_ci_status": "SUCCESS",
    "latest_code_project_integrity_run": 49310312613,
    "latest_code_project_integrity_status": "SUCCESS",
    "latest_main_parser_ci_run": 49346014222,
    "latest_main_parser_ci_status": "SUCCESS",
    "latest_main_project_integrity_run": 49346968365,
    "latest_main_project_integrity_status": "SUCCESS",
    "latest_docs_sync_commit": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "latest_docs_sync_merge": "ac5a750ca2a9a761301b13bb1cdacb536b799799"
  },
  "project_controls": {
    "source_of_truth_order": [
      "PROJECT_STATE.json",
      "docs/11_长期研发总控台.md",
      "docs/07_路线图.md",
      "docs/04_决策记录.md",
      "docs/08_已知问题与修复建议.md",
      "docs/09_历史资料与制品追溯索引.md",
      "latest docs/conversations session memo"
    ],
    "github_issues_enabled": false,
    "work_backlog_location": "docs/11_长期研发总控台.md and PROJECT_STATE.json",
    "branch_rulesets_status": "Not configured; GitHub API returned 403 stating private-repository rulesets require GitHub Pro or public visibility.",
    "branch_protection_status": "Main branch API currently reports protected=false at the 2026-12-13 review. PR and CI discipline is documented but not enforced by branch protection/required checks; follow-up governance task remains open.",
    "ci_status": "GREEN for merged PR #5 (merge 9f2755fc, head d047824b): Parser CI 46473773819, Python 3.10–3.13 each 151 passed/2 skipped, TShark golden value/position/frame diff 0. Project integrity 46473773919 passed machine state, JSON syntax and transparent-encryption plaintext guard. Initial PR5 test failure was a fixture with unchanged window expecting SACK alternative; fixture corrected and full matrix passed.",
    "release_tags": [
      "v0.1.0",
      "v0.2.2",
      "v0.3.0",
      "v0.3.1",
      "v0.3.1-lifecycle"
    ],
    "session_sync": {
      "every_session_requires_commit": true,
      "verify_commit_readback": true,
      "update_project_state": true,
      "update_session_memo": true,
      "tag_only_for_accepted_milestone": true,
      "startup_phrase": "按 GitHub 的项目计划和工作方法进行推进。",
      "remote_api_allowed": true,
      "code_changes_require_pr": true,
      "plaintext_guard_ci_required": true
    },
    "plaintext_guard": {
      "enabled": true,
      "script": "scripts/check_encrypted_artifacts.py",
      "working_area": "GitHub-native remote API; feature-branch tree/commit/ref writes; no local NTFS worktree; Project Integrity Action mandatory.",
      "reference": "docs/22_仓库明文与WSL工作纪律.md"
    },
    "last_session_scope": "2026-12-13: main bdbf1c5af75d32c345e92d71bef352187f935431 includes PR #199 final A2 state/handoff sync; main PI 49131592163 SUCCESS. PR #197 head d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c; PI 49131738970 SUCCESS, Python 3.10–3.13 SUCCESS, TShark 5.0.0 SUCCESS; resource benchmark at 10 MiB inline/on-demand. Correct UTF-8 exact file hashes are in comparator/docs70/71; both full-file pairs must match to use existing non-TCP 5% budget, else TCP 0% fails closed. No WSL/TinyFish.",
    "current_pr15": {
      "number": 15,
      "status": "MERGED",
      "merge_commit": "083e33c1678fea0606ca647902dd8370c590e69d",
      "parser_run_id": 46909791604,
      "parser_conclusion": "success",
      "integrity_run_id": 46909791607,
      "integrity_conclusion": "success"
    },
    "current_work_package": "DISPATCH-IMS-D2.5-A2",
    "current_pr16": {
      "number": 16,
      "status": "MERGED",
      "merge_commit": "6addfde987cc97e37ff3fdf5098528748e1f5aa5",
      "parser_run_id": 47068121887,
      "parser_conclusion": "success",
      "integrity_run_id": 47068121907,
      "integrity_conclusion": "success",
      "benchmark_summary": "64k reverse-disjoint and random-shuffle; list retained, no runtime dependency"
    },
    "current_pr17": {
      "number": 17,
      "status": "MERGED",
      "merge_commit": "0719797470206a0fd47bf7bff4d8217756804a80",
      "head": "fdfde6239e56ece37aac35716291c7aa884e8470",
      "parser_run_id": 47072077690,
      "parser_conclusion": "success",
      "integrity_run_id": 47072077671,
      "integrity_conclusion": "success",
      "main_parser_run_id": 47073301746,
      "main_integrity_run_id": 47073301864
    },
    "current_lifecycle_branch": {
      "branch": "main",
      "last_feature_branch": "feat/tcp-lifecycle-01-offline-capture-boundary",
      "merge_commit": "15bf2d5dce454aa7eb2d5ccc37dee1af93201f6d",
      "final_head": "ee48fa078047d8d1b8caf6b2f0c43c1fb550bbe9",
      "status": "FIRST_SLICE_ACCEPTED_MERGED / TCP_LIFECYCLE_01_REMAINS_IN_PROGRESS"
    },
    "latest_session_memo": "docs/conversations/2026-12-12_B3-1_MID_BUNDLE精细化校验与PR115交接纪要.md",
    "merged_pr30": {
      "number": 30,
      "status": "MERGED",
      "merge_commit_sha": "e94898f087950bc507730e3f1e73ec4db68daf53",
      "code_head": "968d8525cd980ff1ec6bfaf9143aabb9e981ae31",
      "merged_at": "2026-12-10T12:45:01Z",
      "parser_ci_run": 48547575016,
      "parser_ci_conclusion": "success",
      "project_integrity_run": 48547575059,
      "project_integrity_conclusion": "success",
      "main_parser_ci_run": 48548833393,
      "main_parser_ci_conclusion": "success",
      "main_project_integrity_run": 48548833267,
      "main_project_integrity_conclusion": "success",
      "acceptance_boundary": "POC integration accepted only. Authorized field-PCAP frame/value/offset parity, mature-tool semantic comparison, adapter license/privacy/deployment ADR, field-confirmed KB rules and production acceptance remain open."
    },
    "current_sync_pr": {
      "number": 60,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/60",
      "status": "TRACKED_BY_GITHUB_PR_60; query GitHub PR and Actions for live merge/check state; this JSON does not assume the PR remains open.",
      "branch": "docs/architecture-handoff-main-sync-2026-12-11",
      "base_main": "4b20b21e79548ede2ed84f78c4ddd55d2c8ccf64",
      "purpose": "Complete post-merge state/README/docs index/control-tower/session-memo synchronization after PR #59 was merged before the final state updates.",
      "previous_head_project_integrity_run": 48713694672,
      "previous_head_project_integrity_conclusion": "success"
    },
    "current_pr43": {
      "number": 43,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/43",
      "status": "MERGED",
      "merge_commit": "b7fb5934d2c9380baca40799889a632eee9365ed",
      "merged_at": "2026-12-10T16:27:48Z",
      "exact_validated_head": "b36dca7829fda5d3bfed5e38338df24fa9eb4ebf",
      "checks": "Python 3.10–3.13, TShark 5.0.0, VoIPmonitor 2026.11.0, Project Integrity and TCP/scale SUCCESS"
    },
    "current_pr46": {
      "number": 46,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/46",
      "status": "MERGED",
      "merge_commit": "0e59c7e71525062e1a651f5d1c43682e7bb2481f",
      "merged_at": "2026-12-10T16:28:21Z",
      "exact_validated_head": "2c466ed51d30668ff90786bddeed23a10ee8d7c8",
      "checks": "Python 3.10–3.13, TShark 5.0.0, sngrep 1.10.0, VoIPmonitor connected-call gate, Project Integrity and TCP/scale SUCCESS",
      "synthetic_result": "5 CDR / 1 connected / 4.0s / 3 RTP streams / 2 RTCP nonzero"
    },
    "current_pr47": {
      "number": 47,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/47",
      "status": "MERGED",
      "merge_commit": "5cef7c60c2ee52d789930d603f41810cdd4a217a",
      "exact_head_before_merge": "7f33c25f78fc1e391884ca2e092072fdc6f96e64",
      "project_integrity_run": 48593945889,
      "validation": "HOMER HEP runtime plan and durable project memory sync merged; subsequent standalone HOMER runtime is tracked separately."
    },
    "current_pr48": {
      "number": 48,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/48",
      "status": "OPEN_DIRTY_SUPERSEDED_BY_CLEAN_BASE_BRANCH",
      "branch": "feat/d1b-homer-hep-runtime-2026-12-11",
      "last_successful_code_head": "7db471ca4b6c08c818c8e477dd4b6ef3218e83e2",
      "homer_runtime_run": 48594459138,
      "homer_runtime_job": 149323061281,
      "evidence": "HOMER 11.0.367 + heplify 2.1.2; SIP7 / INVITE200 1 / BYE2 / REGISTER4 / RTCP6; attempts2 / transient1. Later status-doc commits conflict with merged PR47 base. Do not merge directly."
    },
    "current_clean_base_homer_branch": "feat/d1b-homer-hep-runtime-rebased-2026-12-11",
    "previous_sync_pr40": {
      "number": 40,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/40",
      "status": "PR #40 exact-head Project Integrity SUCCESS; GitHub PR timeline is the authority for the merge lifecycle.",
      "branch": "docs/dispatch-plan-refresh-2026-12-10",
      "base_main": "4191a64e60080a24ce91f3b46ff528733b4ea7a5",
      "purpose": "Refresh the PR #39-based wired-dispatch lifecycle analysis architecture, protocol-stage troubleshooting plan, risk/KB model, bilingual entry points and dated handoff."
    },
    "previous_sync_pr59": {
      "number": 59,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/59",
      "status": "MERGED",
      "merge_commit": "4b20b21e79548ede2ed84f78c4ddd55d2c8ccf64",
      "head_at_merge": "e6ad81272ef85e53ffad4b8336ff744b71a0e94a",
      "project_integrity_run": 48713440094,
      "project_integrity_conclusion": "success",
      "scope": "docs/45 architecture baseline, research evidence refresh and session handoff initial commit"
    },
    "current_pr115": {
      "number": 115,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/115",
      "state": "OPEN_DRAFT",
      "branch": "test/dispatch-b3-1-sdp-mid-bundle-validation-2026-12-12",
      "latest_head": "870f600b061c7dd552fab8c516ec41190a8919e7",
      "parser_ci_run": 48980898702,
      "parser_ci_status": "IN_PROGRESS",
      "python_matrix": "3.10–3.13 SUCCESS",
      "tshark_oracle_job": 150653266347,
      "tshark_oracle_status": "IN_PROGRESS (LinkType/PCAPNG comparison)",
      "tcp_benchmark_job": 150653421242,
      "tcp_10_mib": "IN_PROGRESS",
      "tcp_on_demand": "PENDING",
      "tcp_100_mib": "PENDING",
      "tcp_paging_export": "PENDING",
      "same_run_ab": "PENDING",
      "adversarial_interval": "PENDING",
      "high_cardinality": "PENDING",
      "project_integrity_run": 48980898704,
      "project_integrity_status": "SUCCESS",
      "merge_allowed": false
    },
    "architecture_review_2026_12_13": {
      "document": "docs/61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md",
      "handoff": "docs/conversations/2026-12-13_架构复核_市场对标与B3-2.4执行接续纪要.md",
      "decision": "Retain current architecture; no redesign or product rewrite.",
      "next_unique_work_package": "B3-2.4",
      "main_protection_api_status": "protected=false",
      "pull_request": 137,
      "pull_request_url": "https://github.com/yqh-core/netparse-ops-lab/pull/137",
      "status": "MERGED_MAIN",
      "merge_commit": "ae2cc2b21e6c58df5a0ebbee12c842329076569d",
      "exact_head_project_integrity_run": 49061027509,
      "exact_head_project_integrity_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 49061061202,
      "main_post_merge_project_integrity_status": "SUCCESS"
    }
  },
  "known_risks": [
    {
      "id": "K1",
      "severity": "P0",
      "status": "MITIGATED_PENDING_CLEAN_ENV_MATRIX",
      "summary": "FastAPI <1 currently resolves Starlette below 1.0; active test extra explicitly declares Starlette >=0.40,<1.0 with HTTPX >=0.27,<1. Current FastAPI TestClient tests pass in the available Starlette 0.50 / HTTPX 0.28 environment.",
      "rule": "Do not add httpx2 to mask dependency resolution. Close only after clean virtualenv installs and Python 3.10–3.13 tests pass."
    },
    {
      "id": "K2",
      "severity": "P1",
      "status": "MITIGATED_BY_PROCESS",
      "summary": "Temporary local working directories may be cleaned.",
      "rule": "GitHub is the persistent baseline; every session must push outputs and project state before closeout."
    },
    {
      "id": "CI-BOOTSTRAP",
      "severity": "P1",
      "status": "RESOLVED_FOR_CURRENT_MAINLINE",
      "summary": "Historical pre-step Actions failure was mitigated after repository visibility and packaging corrections. Current PR #2 on main is green: all parser tests passed on Python 3.10–3.13 (119 passed, 2 skipped each), TShark golden diffs all zero, project integrity and plaintext guard passed.",
      "rule": "For future changes, inspect actual run/job/step results; do not infer green from prior runs, nor infer field-capture correctness from the unit/CI suite."
    },
    {
      "id": "ACTIVE-WORKTREE-BLOB-ENCODING",
      "severity": "P1",
      "status": "REPAIRED_AND_READBACK_VERIFIED",
      "summary": "Active-worktree README, TCP_FIELD_COVERAGE, IMPLEMENTATION_PLAN and requirements had opaque/non-UTF-8 blobs; reviewed UTF-8 active copies were committed and each was successfully read back from GitHub.",
      "rule": "Keep historical src snapshots and published packages immutable; investigate original archive/source discrepancy separately."
    }
  ],
  "archive_gaps": [
    "ARC-01",
    "ARC-02",
    "ARC-03",
    "ARC-04",
    "ARC-05",
    "ARC-06",
    "ARC-07"
  ],
  "session_policy": {
    "start": "Read current main HEAD, PROJECT_STATE.json, docs/README.md, docs/11, docs/13 and referenced work-package documents.",
    "close": "Sync all code, tests, reports, artifacts, decisions and updated baseline; commit to GitHub; read back changed files; report exact commit and verification status.",
    "failure": "If GitHub synchronization fails, mark PARTIAL or BLOCKED and retain an exact recovery package; never claim a successful sync."
  },
  "repository_integrity": {
    "plaintext_policy": "All repository content must remain human-readable on GitHub.",
    "incident_2026_11_30": {
      "cause": "Esafenet Cobra DocGuard transparent encryption turned documents written on Windows NTFS into ciphertext before they were committed.",
      "affected_tracked_files": 52,
      "detected_by": "byte-level inspection of tracked files (NUL bytes / invalid UTF-8), not by opening them",
      "remediation": "restored from plaintext sources (release ZIP members, .txt masters, regenerable exports) into the WSL working tree; verified 0 encrypted files",
      "detection_gate": "scripts/check_encrypted_artifacts.py"
    },
    "discipline": {
      "D1": "Current active work uses GitHub-native remote branch/tree/commit/ref operations; WSL is not a prerequisite.",
      "D2": "Code and documentation changes are written via GitHub API on feature branches; product changes are delivered via PR, not direct main writes.",
      "D3": "No Windows NTFS worktree writes or local worktree are used in current workflow.",
      "D4": "All branch updates use expected SHA lease and are re-read after writes.",
      "D5": "Parser CI + Project Integrity/plaintext guard remain mandatory; remote authoring does not bypass tests.",
      "D6": "Every session reads latest main/PR head, changed files and Actions, and syncs PROJECT_STATE + handoff before closeout."
    },
    "reference_document": "docs/22_仓库明文与WSL工作纪律.md",
    "latest_feature_branch": "feat/tcp-resource-01-2026-12-02",
    "latest_feature_branch_base": "81f1db04bb6f9101fe1c1d36856c8473c535690a",
    "discipline_update": "D31: GitHub-native remote workflow is current; WSL not required. Historical incident record retained.",
    "latest_verified_state": {
      "as_of": "2026-12-13",
      "main_sha": "ad61456610e75b8696625eec01d4e93428892ed6",
      "workflow": "Project Integrity",
      "main_project_integrity_run": 49108702218,
      "main_project_integrity_status": "SUCCESS",
      "plaintext_guard": "SUCCESS",
      "main_post_merge_parser_ci_run": 49107268375,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "pr135_exact_head_project_integrity_run": 49058907331,
      "pr135_exact_head_project_integrity_status": "SUCCESS",
      "pr134_exact_head_parser_ci_run": 49057960360,
      "pr134_exact_head_parser_ci_status": "SUCCESS",
      "pr134_exact_head_project_integrity_run": 49057960359,
      "pr134_exact_head_project_integrity_status": "SUCCESS",
      "python_results": "Python 3.10–3.13 all SUCCESS on PR #153 exact head c444c24 and post-merge main 2ad94a4.",
      "tshark_5_0_0": "SUCCESS on PR exact head and post-merge main.",
      "tcp_scale_gates": "PR exact-head: 10 MiB full/diagnostics, on-demand details, 100 MiB full analysis, paging/export, same-run base/PR Session Facts A/B, adversarial interval complexity, high-cardinality reverse/shuffled all SUCCESS. Main push post-merge: 10 MiB, on-demand, 100 MiB full, paging/export and adversarial/high-cardinality all SUCCESS; PR-only same-run base/PR A/B correctly ran on PR exact head.",
      "status": "PR #176 state sync merged at ad614566; main Project Integrity 49108702218 SUCCESS. PR #177 feature implementation open at exact head 7a3fe04; Project Integrity SUCCESS; Parser CI partial green/in progress.",
      "main_product_code_merge": "4eba033a312d4266bac422fdde6297359e6fbe74"
    },
    "current_feature_branch_verification": {
      "pr": 153,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/153",
      "branch": "main",
      "head": "c444c24d25303c24ceadad24c7bb0ccf9732f925",
      "merge_commit": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
      "project_integrity_run": 49071676006,
      "project_integrity_status": "SUCCESS",
      "parser_ci_run": 49071676020,
      "parser_ci_status": "SUCCESS",
      "python_matrix": "Python 3.10–3.13 all SUCCESS",
      "tshark_5_0_0": "SUCCESS",
      "tcp_scale_gates": "10 MiB full/diagnostics; on-demand details; 100 MiB full; paging/export; same-run base/PR A/B; adversarial intervals; high-cardinality reverse/shuffled all SUCCESS",
      "post_merge_main_parser_ci_run": 49072296716,
      "post_merge_main_parser_ci_status": "SUCCESS",
      "post_merge_main_project_integrity_run": 49072296683,
      "post_merge_main_project_integrity_status": "SUCCESS",
      "latest_repo_main": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "latest_repo_main_project_integrity_run": 49073024658,
      "latest_repo_main_project_integrity_status": "SUCCESS"
    }
  },
  "ci_status": {
    "as_of": "2026-12-12",
    "before": {
      "runs": 82,
      "failed": 82,
      "succeeded": 0,
      "signature": "job completed in 1-3 s with 0 steps, no runner assigned, no output text",
      "root_cause": "no runner was dispatched for the private personal-account repository"
    },
    "after": {
      "commit": "60c1dc8",
      "visibility": "public (ADR-15)",
      "result": "all workflows green",
      "jobs": [
        "project-state (9 steps, incl. the plaintext guard)",
        "parser-tests Python 3.10 (install + pytest + TShark golden replay)",
        "parser-tests Python 3.11 (same)",
        "parser-tests Python 3.12 (same)",
        "parser-tests Python 3.13 (same)"
      ],
      "defect_found_by_ci": "K4: editable install failed on every clean checkout because the package discovery range was not declared; fixed in pyproject.toml",
      "current_branch_status": "PR #12 merged as d516a61c8c2172a77b1aa5335c52e84e8e836ac7. PR-head Parser CI 46620212200 and Project Integrity 46620212337 passed; actual batch API 10 MiB comparison and 100 MiB benchmark job 142547974535 passed. Main merge Parser CI 46621107806 completed successfully (Python 3.10–3.13, TShark Golden and batch benchmark); the main documentation-sync Project Integrity 46621632604 completed successfully.",
      "last_verified_green_commit": "9f2755fc41ce5218d9342ee6eac3219198beddbd",
      "parser_run_id": 46473773819,
      "project_integrity_run_id": 46473773919,
      "latest_work_branch": "main"
    },
    "local_equivalent": "Historical local equivalent only (not the current work path): prior WSL work tree 113 passed and Golden baseline replay 0 value / 0 offset differences. Current sessions may use GitHub-native remote workflow without WSL.",
    "current_pr14_status": "CODE GATES PASSED at a6c6806: Parser CI run 46815221051 success (Python 3.10–3.13, JS syntax, TShark Golden, 10/100 MiB and same-runner A/B); Project Integrity 46815221102 success. Latest docs/state synchronization commit requires its own Project Integrity readback before merge.",
    "current_work_branch": "main",
    "current_pr15": {
      "head": "98deb62bafcf9d58ebde02cd7d5482dc3429f421",
      "parser_run_id": 46884874739,
      "parser_status": "queued",
      "integrity_run_id": 46884874724,
      "integrity_status": "queued",
      "previous_head_parser_run_id": 46819620095,
      "previous_head_parser_conclusion": "success",
      "previous_head_integrity_run_id": 46819620161,
      "previous_head_integrity_conclusion": "success"
    },
    "current_pr17": {
      "exact_head": "fdfde6239e56ece37aac35716291c7aa884e8470",
      "parser_run_id": 47072077690,
      "parser_conclusion": "success",
      "integrity_run_id": 47072077671,
      "integrity_conclusion": "success",
      "python_matrix": "3.10/3.11/3.12/3.13 each 198 passed, 2 skipped, 1 third-party Starlette/AnyIO DeprecationWarning",
      "main_push_parser_run_id": 47073301746,
      "main_push_parser_conclusion": "success",
      "main_push_integrity_run_id": 47073301864,
      "main_push_integrity_conclusion": "success"
    },
    "main_merge_pr17": {
      "parser_run_id": 47073301746,
      "parser_conclusion": "success",
      "integrity_run_id": 47073301864,
      "integrity_conclusion": "success",
      "docs_state_integrity_run_id": 47073747366,
      "docs_state_integrity_conclusion": "success"
    },
    "current_pr19": {
      "exact_head": "ee48fa078047d8d1b8caf6b2f0c43c1fb550bbe9",
      "parser_run_id": 47076242607,
      "parser_conclusion": "success",
      "integrity_run_id": 47076243527,
      "integrity_conclusion": "success",
      "python_matrix": "3.10/3.11/3.12/3.13 each 204 passed, 2 skipped",
      "main_push_parser_run_id": 47077318535,
      "main_push_parser_status": "success",
      "main_push_integrity_run_id": 47077318681,
      "main_push_integrity_conclusion": "success",
      "main_push_parser_conclusion": "success",
      "docs_state_integrity_run_id": 47078188404,
      "docs_state_integrity_status": "queued"
    },
    "pr43_exact_head": {
      "head": "2e3211e64eeb108ff3ae2fae9dcb2c4392c31894",
      "parser_ci_run": 48589677432,
      "project_integrity_run": 48589677171,
      "voipmonitor_runtime_run": 48589676976,
      "parser_matrix": "Python 3.10–3.13 SUCCESS",
      "tShark_oracle": "SUCCESS",
      "voipmonitor_runtime": "SUCCESS",
      "tcp_mode_benchmark": "IN_PROGRESS"
    },
    "current_dispatch_prs": {
      "pr43": {
        "number": 43,
        "status": "MERGED",
        "merge_commit": "b7fb5934d2c9380baca40799889a632eee9365ed",
        "python": "SUCCESS",
        "tshark": "SUCCESS",
        "voipmonitor": "SUCCESS",
        "tcp_10_mib": "SUCCESS",
        "project_integrity": "SUCCESS"
      },
      "pr46": {
        "number": 46,
        "status": "MERGED",
        "merge_commit": "0e59c7e71525062e1a651f5d1c43682e7bb2481f",
        "python": "SUCCESS",
        "tshark": "SUCCESS",
        "sngrep": "SUCCESS",
        "connected_cdr": "SUCCESS",
        "tcp_10_mib": "SUCCESS",
        "project_integrity": "SUCCESS"
      },
      "pr47": {
        "number": 47,
        "status": "MERGED",
        "merge_commit": "5cef7c60c2ee52d789930d603f41810cdd4a217a",
        "project_integrity": "SUCCESS"
      },
      "homer_hep_previous_run": {
        "status": "SUCCESS_ON_PR48_CODE_HEAD_7db471c",
        "run_id": 48594459138,
        "sip_call_rows": 7,
        "invite_200_rows": 1,
        "bye_rows": 2,
        "register_rows": 4,
        "rtcp_rows": 6,
        "attempts": 2,
        "transient_failure_count": 1
      },
      "homer_clean_base_branch": {
        "branch": "feat/d1b-homer-hep-runtime-rebased-2026-12-11",
        "status": "EXACT_HEAD_GATES_PENDING"
      }
    },
    "post_merge_main_0e59": {
      "main_sha": "0e59c7e71525062e1a651f5d1c43682e7bb2481f",
      "parser_matrix": "Python 3.10/3.11/3.12/3.13 SUCCESS",
      "tshark_5_0_0_oracle": "SUCCESS",
      "sngrep_1_10_0_runtime": "SUCCESS",
      "voipmonitor_2026_11_0_runtime": "SUCCESS",
      "tcp_mode_benchmark": {
        "run_id": 48593152143,
        "status": "SUCCESS"
      },
      "project_integrity": "SUCCESS",
      "acceptance": "All main feature gates passed on code baseline; subsequent docs-only HEAD 5cef7c6 Project Integrity run 48594292657 SUCCESS."
    },
    "current_dispatch_2026_12_11": {
      "main_merge": "06b8898fc152796b3673de1ce33819c329b2c84e",
      "parser_ci": {
        "run_id": 48597849501,
        "run_number": 616,
        "status": "success"
      },
      "homer_hep_runtime": {
        "run_id": 48597849682,
        "run_number": 11,
        "status": "success"
      },
      "project_integrity": {
        "run_id": 48597849591,
        "run_number": 792,
        "status": "success"
      },
      "d2_pr53": {
        "head": "e5a65e371d299f7bec2de2662d90bb3eb9eef997",
        "parser_run_id": 48600353724,
        "parser_status": "success",
        "project_integrity_run_id": 48600353661,
        "project_integrity_status": "success",
        "merge_commit": "e5a65e371d299f7bec2de2662d90bb3eb9eef997",
        "status": "MERGED_FIRST_SLICE_D2_1_1_ORACLE_STILL_OPEN"
      },
      "d2_pr57": {
        "pr_number": 57,
        "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/57",
        "head": "339f3a5636f4d0d6f88eaa8088ba947ebcce8d4f",
        "merge_commit": "3324bea4272c7b3faa24f0c2398aeb1b53cbe995",
        "parser_run_id": 48711257966,
        "parser_status": "success",
        "project_integrity_run_id": 48711257923,
        "project_integrity_status": "success",
        "tshark_version": "5.0.0",
        "tshark_capture_count": 8,
        "tshark_field_comparisons": 70,
        "tshark_mismatch_count": 0,
        "tcp_benchmark_status": "success",
        "status": "MERGED_AND_EXACT_HEAD_GATES_SUCCESS"
      },
      "post_merge_main": {
        "parser_run_id": 48712082632,
        "status": "success",
        "python_3_10_3_11_3_12_3_13": "success",
        "tshark_job": "success",
        "tcp_benchmark_job": "success",
        "project_integrity_run_id": 48712082535,
        "project_integrity_status": "success",
        "tcp_completed_steps": [
          "10 MiB full/diagnostics",
          "inline/on-demand selected-frame details",
          "100 MiB full TCP analysis",
          "100 MiB server-side paging/full export",
          "adversarial interval insertion",
          "high-cardinality reverse/shuffled intervals"
        ],
        "tcp_in_progress_step": "100 MiB server-side paging and full export",
        "tcp_same_run_base_pr_ab": "skipped_on_push_event; successful on PR exact-head run 48711257966"
      }
    },
    "dispatch_architecture_handoff_sync": {
      "pr_number": 60,
      "branch": "docs/architecture-handoff-main-sync-2026-12-11",
      "previous_exact_head": "da70f65dd9edb1970f5cf064ed8dcdbf64bcc98c",
      "previous_project_integrity_run": 48713835102,
      "previous_project_integrity_conclusion": "success",
      "scope": "Docs/state-only final handoff, no parser code changes.",
      "live_status_source": "GitHub PR #60 and Actions exact-head check runs."
    },
    "dispatch_main_after_pr77": {
      "main_sha": "e97253c5b4f1019e2015631620da24090bfc0ba4",
      "parser_ci_run": 48833337137,
      "parser_ci_status": "SUCCESS",
      "parser_jobs": {
        "python_3_10": "SUCCESS",
        "python_3_11": "SUCCESS",
        "python_3_12": "SUCCESS",
        "python_3_13": "SUCCESS",
        "tshark_5_0_0_oracle": "SUCCESS",
        "tcp_10_mib_benchmark": "SUCCESS"
      },
      "project_integrity_run": 48833337024,
      "project_integrity_status": "SUCCESS",
      "note": "Main post-merge Parser CI 48833337137 and Project Integrity 48833337024 completed successfully on merge SHA e97253c5b4f1019e2015631620da24090bfc0ba4."
    },
    "dispatch_main_after_pr79": {
      "main_sha": "eed4f5e9138d46b0620b8610348dd6ef0a21f560",
      "parser_ci_run": 48838075360,
      "parser_ci_status": "SUCCESS",
      "parser_jobs": {
        "python_3_10": "SUCCESS",
        "python_3_11": "SUCCESS",
        "python_3_12": "SUCCESS",
        "python_3_13": "SUCCESS",
        "tshark_5_0_0_oracle": "SUCCESS",
        "tcp_10_mib_benchmark": "SUCCESS"
      },
      "project_integrity_run": 48838075308,
      "project_integrity_status": "SUCCESS",
      "pr_only_same_run_ab": "Passed on PR exact-head run 48836444172; correctly skipped on push event."
    },
    "current_dispatch_2026_12_12": {
      "main_merge": "d9bc130384c0e287127b596f280af1fba5e8ccfb",
      "parser_ci": {
        "run_id": 48904870811,
        "status": "success",
        "python_3_10": "success",
        "python_3_11": "success",
        "python_3_12": "success",
        "python_3_13": "success",
        "tshark_5_0_0_oracle": "success",
        "tcp_10_mib": "success",
        "jobs": {
          "python_3_10": "success",
          "python_3_11": "success",
          "python_3_12": "success",
          "python_3_13": "success",
          "tshark_5_0_0_oracle": "success",
          "tcp_10_mib_and_100_mib_paging": "success",
          "pr_only_same_run_ab": "skipped_on_push_passed_on_pr_exact_head"
        }
      },
      "project_integrity": {
        "run_id": 48904870725,
        "status": "success"
      },
      "pr81_exact_head": {
        "parser_run_id": 48844095716,
        "parser_status": "success",
        "project_integrity_run_id": 48844095709,
        "project_integrity_status": "success"
      },
      "pr110_latest_exact_head": {
        "head": "347391312ec41c42ef769fe7ffc5ee8ea76f5ab0",
        "parser_ci_run": 48978631410,
        "parser_ci_status": "IN_PROGRESS",
        "python_matrix": "3.10–3.13 SUCCESS",
        "tshark_5_0_0_oracle": "SUCCESS",
        "tcp_10_mib_full_vs_diagnostics": "SUCCESS",
        "tcp_on_demand_details": "SUCCESS",
        "tcp_100_mib_analysis": "SUCCESS",
        "tcp_100_mib_paging_export": "SUCCESS",
        "same_run_base_pr_ab": "IN_PROGRESS",
        "adversarial_intervals": "PENDING",
        "high_cardinality_reverse_shuffled": "PENDING",
        "tcp_benchmark_job_id": 150646056095,
        "project_integrity_run": 48978631439,
        "project_integrity_status": "SUCCESS",
        "merge_allowed": false
      },
      "pr115_latest_exact_head": {
        "head": "870f600b061c7dd552fab8c516ec41190a8919e7",
        "branch": "test/dispatch-b3-1-sdp-mid-bundle-validation-2026-12-12",
        "parser_ci_run": 48980898702,
        "parser_ci_status": "IN_PROGRESS",
        "python_matrix": "3.10–3.13 SUCCESS",
        "tshark_oracle_job": 150653266347,
        "tshark_oracle_status": "IN_PROGRESS (LinkType/PCAPNG field and byte-offset comparison; IPv4/IPv6 fragment checks pending)",
        "tcp_benchmark_job": 150653421242,
        "tcp_10_mib_full_vs_diagnostics": "IN_PROGRESS",
        "tcp_on_demand": "PENDING",
        "tcp_100_mib_full_analysis": "PENDING",
        "tcp_100_mib_paging_export": "PENDING",
        "same_run_base_vs_pr_ab": "PENDING",
        "adversarial_intervals": "PENDING",
        "high_cardinality_reverse_shuffled": "PENDING",
        "project_integrity_run": 48980898704,
        "project_integrity_status": "SUCCESS",
        "merge_allowed": false
      }
    },
    "current_dispatch_2026_12_12_latest_main": {
      "main_sha": "ff627eee49a2696065078944d73672efb96132af",
      "product_code_pr": 122,
      "product_code_pr_head": "43246c453545a6ac5d3a1d46fe0f14222a58026c",
      "parser_ci_pr_run": 48993871494,
      "parser_ci_pr_status": "SUCCESS",
      "project_integrity_pr_run": 48993871435,
      "project_integrity_pr_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 48994483216,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 48994483188,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "parser_matrix": [
        "3.10",
        "3.11",
        "3.12",
        "3.13"
      ],
      "tshark_5_0_0": "SUCCESS",
      "tcp_10_mib": "SUCCESS",
      "tcp_on_demand": "SUCCESS",
      "tcp_100_mib_analysis": "SUCCESS",
      "tcp_100_mib_paging_export": "SUCCESS",
      "tcp_same_run_ab": "SUCCESS",
      "tcp_adversarial_interval": "SUCCESS",
      "tcp_high_cardinality": "SUCCESS",
      "open_pull_requests": 0
    },
    "current_b3_2_4_pr141": {
      "exact_head": "b8096b6a9c0493b7bcbfd78865291a6008d5371f",
      "parser_ci_run": 49063121544,
      "parser_ci_status": "IN_PROGRESS_AT_SYNC",
      "project_integrity_run": 49063121552,
      "project_integrity_status": "SUCCESS",
      "python_matrix": "3.10–3.13 SUCCESS",
      "tshark_5_0_0_oracle": "SUCCESS",
      "tcp_10_mib": "SUCCESS",
      "tcp_100_mib_analysis": "SUCCESS",
      "tcp_100_mib_paging_export": "SUCCESS",
      "remaining_at_sync": [
        "same-run base-vs-PR A/B",
        "adversarial interval",
        "high-cardinality reverse/shuffled intervals"
      ]
    },
    "current_dispatch_2026_12_13": {
      "main_sha": "914fef07b77756d60880e51deb606039e5dbff82",
      "parser_ci": {
        "run": 49065103196,
        "status": "SUCCESS"
      },
      "project_integrity": {
        "run": 49065103213,
        "status": "SUCCESS"
      },
      "parser_matrix": {
        "python_3_10": "SUCCESS",
        "python_3_11": "SUCCESS",
        "python_3_12": "SUCCESS",
        "python_3_13": "SUCCESS",
        "tshark_5_0_0": "SUCCESS"
      },
      "tcp_benchmarks": {
        "ten_mib_full_vs_diagnostics": "SUCCESS",
        "selected_frame_on_demand_details": "SUCCESS",
        "hundred_mib_full_analysis": "SUCCESS",
        "hundred_mib_paging_export": "SUCCESS",
        "adversarial_interval_complexity": "SUCCESS",
        "high_cardinality_reverse_shuffled_intervals": "SUCCESS",
        "main_push_same_run_pr_ab": "SKIPPED_BY_DESIGN_PR_ONLY",
        "exact_pr_head_same_run_pr_ab": "SUCCESS_ON_PR143_AND_PR144"
      },
      "note": "Main push Parser CI completed SUCCESS. Push workflow skips PR-base checkout and same-run PR A/B steps by design; exact-head A/B on PR #143/#144 passed.",
      "docs_sync_pr148": {
        "pr": 148,
        "merge_commit": "3d7f9c7df68845ca03f65e11bad32f90e4c5bd2d",
        "exact_head_integrity_run": 49065784042,
        "exact_head_integrity_status": "SUCCESS",
        "main_post_merge_integrity_run": 49065828905,
        "main_post_merge_integrity_status": "SUCCESS"
      }
    },
    "last_verified_green_commit": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
    "current_branch_status": "Product PR #153 merged at 2ad94a4; exact-head and product post-merge Parser CI/Project Integrity all SUCCESS. Latest docs-only main 268f68d Project Integrity SUCCESS."
  },
  "open_items": [
    {
      "id": "K5",
      "title": "public repository has no LICENSE file",
      "status": "OPEN / needs a decision by the owner",
      "detail": "yqh-core/netparse-ops-lab is public since 2026-11-30 (ADR-15) but carries no SPDX licence, so the default is all-rights-reserved: nobody may legally reuse it. Choosing a licence (MIT / Apache-2.0 / a proprietary notice) is an owner decision and also affects how the integrated third-party tools are attributed."
    },
    {
      "id": "DISPATCH-CAPTURE-TOPOLOGY",
      "title": "Confirm SLL2 interface mapping, IMS node topology and subscriber identity semantics",
      "status": "OPEN",
      "detail": "The PCAP combines Loopback and Ethernet observations; UE-A appears with multiple subscriber identities. Confirm interface-to-node mapping and business identity semantics without sharing authentication secrets."
    },
    {
      "id": "DISPATCH-D1-ORACLE",
      "title": "Run fixed-version TShark parity on sanitized or synthetic dispatch corpus",
      "status": "OPEN — synthetic TShark oracle GREEN; authorized field-PCAP parity BLOCKED",
      "detail": "PR #39 synthetic TShark 5.0.0 oracle passed. This does not close D1-A; authorized sanitized IMS field-PCAP protocol/frame/field/value/offset parity remains pending. Never upload credential-bearing original capture to public GitHub/CI."
    },
    {
      "id": "DISPATCH-CAPTURE-REDACTION",
      "title": "Create a redacted/synthetic regression corpus from the authorized field capture",
      "status": "OPEN",
      "detail": "Original capture contains SIP Digest material and cleartext SNMP community; do not commit raw PCAP. Remove credentials, identities, private addresses, Call-IDs and sensitive payloads or create synthetic equivalent fixtures."
    },
    {
      "id": "DISPATCH-KB-SEED-VALIDATION",
      "title": "Turn candidate troubleshooting catalogue into tested, versioned KB rules",
      "status": "OPEN — KB v1.8.0 / 21 rules (13 active, 8 planned); all 13 active remain synthetic_regression_only; field_confirmed=0, production_verified=0.",
      "detail": "Promote no rule beyond synthetic maturity without authorized sanitized field evidence, independent corroboration and positive/negative/capture-boundary/malformed tests."
    },
    {
      "id": "DISPATCH-IMS-D1",
      "title": "Authorized field-PCAP / mature-tool parity and decoder adapter ADR",
      "priority": "P0",
      "status": "IN_PROGRESS — D1-B synthetic runtime comparisons merged and main checks green; D1-A field parity BLOCKED; D1-C production decoder NOT_SELECTED",
      "acceptance": "docs/35_有线调度通信运维全局复核与项目执行基线.md; docs/33_有线调度IMS合并后基线与D1执行计划.md",
      "detail": "PR #50 merged at 06b8898fc152796b3673de1ce33819c329b2c84e; main HOMER HEP run #11, Parser CI #616 and Project Integrity #792 all SUCCESS. Authorized sanitized field-PCAP frame/field/value/offset parity remains blocked. Production decoder remains NOT_SELECTED. Knowledge v1.5.0 active rules are synthetic-only."
    },
    {
      "id": "DISPATCH-D1-TOOL-SEMANTICS",
      "title": "Compare mature SIP/media troubleshooting workflows and define decoder adapter ADR",
      "status": "D1-B SYNTHETIC RUNTIME COMPARISONS MERGED; MAIN POST-MERGE CHECKS GREEN",
      "detail": "sngrep, VoIPmonitor connected-call media and HOMER HEP ingest/query synthetic runtime checks are integrated on main. HOMER consumes HEP, not raw PCAP. D1-A authorized field-PCAP parity and D1-C production decoder selection remain separate open work."
    },
    {
      "id": "DISPATCH-IMS-D2.1",
      "title": "Complete LinkType/VLAN/SLL/SLL2 deterministic regression",
      "priority": "P0",
      "status": "D2.1 INITIAL SLICE AND D2.1.1 MERGED; CLOSED",
      "detail": "PR #53 initial SLL/VLAN slice merged at e5a65e371d299f7bec2de2662d90bb3eb9eef997. PR #57 D2.1.1 merged at 3324bea4272c7b3faa24f0c2398aeb1b53cbe995; exact-head Parser CI 48711257966 and Project Integrity 48711257923 SUCCESS. TShark 5.0.0 oracle: 8 captures, 70 field/value/offset comparisons, 0 mismatches. Current next package is D2.2 fragment facts only."
    },
    {
      "id": "DISPATCH-IMS-D2.2",
      "title": "IPv4/IPv6 fragment facts and capture-quality findings",
      "priority": "P0",
      "status": "CLOSED — ACCEPTED_SYNTHETIC_TOOL_ORACLE_MAIN_POSTMERGE_CI_GREEN",
      "detail": "2026-12-11: DISPATCH-IMS-D2.2 was merged to main via clean-base PR #62 at 42d48c6234e2ebbed35ab699b2261ff6d96da1d8. Exact PR HEAD 9dce0548ba883bc25b9e88ef1fc2f88d47f1fc33 passed Parser CI #48724461689 (Python 3.10–3.13, TShark 5.0.0 IMS/D1-B/LinkType/PCAPNG/IPv4-IPv6 fragment oracle, 10 MiB TCP modes, 100 MiB analysis/paging, TCP A/B and adversarial/high-cardinality interval tests) and Project Integrity #48724461499. PR same-run 100 MiB A/B: all core/report parity true; additive fragment metadata 1,057 B fully accounted; RSS improved 2.3357%; elapsed +0.8455% within 15%. Main post-merge Parser CI #48725862761 and Project Integrity #48725862763 both SUCCESS. Main TCP push job passed 10 MiB, inline/on-demand, 100 MiB analysis/paging and adversarial/high-cardinality interval steps; PR-only same-run A/B correctly skipped on push because it had passed on exact PR head. Old PR #61 and duplicate PR #63 closed without merge as superseded by #62."
    },
    {
      "id": "DISPATCH-IMS-D2.3",
      "title": "CaptureObservation provenance, capture quality and coverage diagnostics",
      "priority": "P0",
      "status": "FIRST_SLICE_MERGED_AND_ACCEPTED — D2.3.2 NEXT",
      "detail": "D2.3 and D2.3.1 accepted; next code package D2.3.2 Capture Quality first-screen using docs/49."
    },
    {
      "id": "DISPATCH-IMS-D2.3.2",
      "title": "Implement Capture Quality first-screen and evidence drilldown",
      "priority": "P0",
      "status": "CLOSED_ACCEPTED — exact-head and main post-merge gates green",
      "detail": "PR #74 merged at 88abe566. Python 3.10–3.13, TShark 5.0.0, TCP scale, paging/export, A/B, adversarial/high-cardinality and Project Integrity all passed. Main post-merge Parser CI 48822807290 and Project Integrity 48822807187 succeeded."
    },
    {
      "id": "DISPATCH-IMS-D2.4",
      "title": "Multi-observation capture, sensor/interface provenance and clock model",
      "priority": "P0",
      "status": "READY",
      "detail": "Next code work package. Define capture/sensor/interface/Section/clock provenance and safe cross-observation correlation. Keep unknown clocks and unproven correlations separate. Acceptance in docs/48 §14."
    },
    {
      "id": "HOMER-11.0.391-SAFETY-UPGRADE",
      "title": "Upgrade and revalidate HOMER security baseline before any field/public deployment",
      "priority": "P1_PRE_DEPLOYMENT_GATE",
      "status": "OPEN — VALIDATION REQUIRED BEFORE DEPLOYMENT",
      "detail": "Upstream HOMER 11.0.391 was published on 2026-12-11 with security changes to HEP/HTTP ingest, authentication/session, SIPREC and raw SQL permissions. Prior project test pin 11.0.367 is a historical baseline only. Validate upgrade in an isolated environment; rerun HEP ingest/query, auth/role permissions, data compatibility, resource bounds and privacy before field/public use. heplify remains pinned at 2.1.2 until the integration is verified."
    },
    {
      "id": "DISPATCH-SDP-MULTIPORT-01",
      "title": "Complete SDP m-line number-of-ports handling in effective RTP/RTCP MediaContract association",
      "priority": "P0",
      "status": "CLOSED — PR #153 merged at 2ad94a4; exact-head Parser CI/Integrity and post-merge main Parser CI/Integrity all SUCCESS.",
      "detail": "Supported subset now parses SDP m-line port_count and correlates every default even/odd RTP/RTCP endpoint pair for equal offer/answer counts and a single connection address. Unsupported rtcp-mux/explicit RTCP/count mismatch/odd base/overflow/multiple c=/address suffix-list semantics remain explicit unknown. Synthetic regression only; no field or production validation.",
      "acceptance": "Closed for the bounded supported subset. Follow-up semantics require their own protocol-backed implementation and tests; do not infer field/production validation.",
      "next_action": "Proceed with RTP reason-specific candidate guidance and RTP-STOP-01; do not add a duplicate KB rule."
    },
    {
      "id": "DISPATCH-RTP-CANDIDATE-REASONS",
      "title": "Rebuild RTP unlinked-candidate reason-specific diagnostic guidance on current main",
      "priority": "P0",
      "status": "CLOSED_PRESENT_ON_CURRENT_MAIN",
      "detail": "Closed by live-main audit: current communications.py, tests/test_ims_protocols.py and KB RTP-FLOW-001 v2 include reason-specific RTP unlinked-candidate diagnostics, including multiport_endpoint_association_unresolved. Do not reimplement or port stale PR #151.",
      "acceptance": "Positive/negative/unknown/wrong-scope candidates covered; no false confirmed flow or generic no-SDP downgrade for explicitly unresolved multiport."
    },
    {
      "id": "DISPATCH-RTP-STOP-01",
      "title": "Implement strict evidence-gated RTP stream-stop diagnosis",
      "priority": "P0",
      "status": "TRUST VERIFIER + APPLICATION PROVIDER BOUNDARY MERGED; SERVICE/POLICY/COLLECTOR/DIALOG/UI INTEGRATION OPEN",
      "detail": "rtp_stop.py pure assessment helper and signed-envelope verifier are on main (PR #224). PR #228 added an application-injected RtpStopTrustProvider and exact CaptureTimestampBasis. Remaining work: protected keyring/issuer allowlist, rotation/revocation, collector issuance/attestation, real CaptureObservation clock basis, exact Dialog/fork/SDP mapping, Service/report and bilingual NOC. Until all authenticated inputs are present, assessment remains not_assessed. No global silence timeout or endpoint/network root-cause inference.",
      "acceptance": "Synthetic positive/negative/unknown/malformed/truncated/wrong-scope cases; explicit risk/confidence/completeness distinctions; no stop finding when coverage is insufficient."
    }
  ],
  "last_session": {
    "date": "2026-12-17",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "latest_main_head": "bf711d12955503d7b6a69286ffb22802b1b83109",
    "code_pr_number": 267,
    "code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/267",
    "code_pr_branch": "feat/operator-session-list-pagination-2026-12-17",
    "code_pr_head": "a5a573277441cf3e198567c8e5c1c243e322e997",
    "code_pr_status": "OPEN_EXACT_HEAD_CHECKS_PENDING",
    "completed_work": [
      "Merged PR #266: keyboard-accessible capture selection, actionable packet/Finding empty states and narrow-screen controls.",
      "Identified full TCP session-card rendering and object-copy cost in active renderSessions().",
      "Implemented 50-session UI pagination; only current-page descriptors are created and original session objects remain referenced.",
      "Preserved complete analysis/Finding/Evidence and full JSON export; added bilingual, keyboard and narrow-screen static regression coverage.",
      "Added docs/93 and dated handoff with Wireshark/Arkime/HOMER/sngrep qualitative workflow research."
    ],
    "browser_validation": "Not performed; static UI/DOM/CSS assertions only. Real 360px/resize/keyboard/DevTools browser matrix remains open.",
    "remaining_p0": "02B.7 logs/tracebacks/provider-record/report-export privacy; Finding/Evidence/UI cardinality and resource caps; unknown/ambiguity/scope parity across Service/API/export/UI; final DoD.",
    "next_action": "Refresh exact-head Parser CI and Project Integrity for PR #267; merge only after both pass and verify main post-merge. Then continue 02B.7 to full DoD; KB-A0–A4 and full UX-02/UX-03/04 remain sequenced after 02B.7.",
    "docs_sync_head": "a6d3e33cb097775ce0d78d32c0bb9d5c81cf7e73",
    "exact_head_parser_ci": {
      "run": 49977525671,
      "status": "IN_PROGRESS_AT_SYNC"
    },
    "exact_head_project_integrity": {
      "run": 49977525664,
      "status": "SUCCESS"
    }
  },
  "current_execution": {
    "updated_at": "2026-12-15",
    "baseline_main": "b9e0c2a8fdcff0cfe4de70a278bd19a67e0369d6",
    "global_plan": "docs/48_有线调度通信运维全局架构与协议执行计划.md",
    "d2_3": {
      "status": "FIRST_SLICE_MERGED",
      "pr": "https://github.com/yqh-core/netparse-ops-lab/pull/66",
      "merge_commit": "b1808f68ad7f635d7cfde761277d7ba5ec4bbd69",
      "exact_validated_head": "6c113f04a048e8f91535e15e7f838952ca60f470",
      "parser_ci_pr_run": 48755523612,
      "project_integrity_pr_run": 48755523463,
      "main_post_merge_parser_ci_run": 48756715174,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 48756715213,
      "main_post_merge_project_integrity_status": "SUCCESS"
    },
    "current_code_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "d2_3_1": {
      "status": "CLOSED_ACCEPTED_MERGED_AND_MAIN_POSTMERGE_CI_GREEN",
      "pr": "https://github.com/yqh-core/netparse-ops-lab/pull/72",
      "branch": "feat/dispatch-ims-d2.3.1-clean-main-2026-12-11",
      "base_main": "2f6832aa1791f441fccaa2d38d54b7e61d3a6dc5",
      "exact_head": "c07ed7244a5d27c89b3aca203b750f2c0274eead",
      "merge_commit": "22e71a86b73118b56ec49854c7941d77c5cc2817",
      "parser_ci_pr_run": 48766432094,
      "parser_ci_pr_status": "SUCCESS",
      "project_integrity_pr_run": 48766432111,
      "project_integrity_pr_status": "SUCCESS",
      "post_merge_parser_ci_run": 48817512161,
      "post_merge_parser_ci_status": "SUCCESS",
      "post_merge_project_integrity_run": 48817512088,
      "post_merge_project_integrity_status": "SUCCESS",
      "old_pr_71_status": "CLOSED_UNMERGED_SUPERSEDED"
    },
    "next_action": "Implement one full synthetic Service positive case with host-bootstrap trusted runtime, exact Dialog/Fork/SDP/MediaLeg, signed clock/policy/continuity and exactly one RTP-stop candidate Finding; then render the same media_lifecycle.transport_findings in bilingual per-Dialog UI with clickable last-RTP frame. Add negative matrix for trust/signature/key/clock/collector/scope/direction/filter/drop/truncation/Dialog/Fork/SDP revision/MID/BUNDLE/hold/release/threshold, batch isolation, API/export parity, privacy/XSS/resource caps. No new protocol or external NOC.",
    "known_quality_gaps": [
      {
        "id": "D2.3.1-CLEAN-BASE-ACCEPTANCE",
        "severity": "P0",
        "status": "CLOSED_ACCEPTED",
        "description": "D2.3.1 merged via PR #72 at 22e71a86; exact-head Parser CI/Project Integrity and main post-merge Parser CI 48817512161 / Project Integrity 48817512088 all SUCCESS."
      },
      {
        "id": "D2.3.2-CAPTURE-QUALITY-UI",
        "severity": "P0",
        "status": "CLOSED_ACCEPTED",
        "description": "PR #74 merged at 88abe566; exact-head Parser CI 48820776827 / Integrity 48820776685 and main post-merge Parser CI 48822807290 / Integrity 48822807187 all SUCCESS."
      },
      {
        "id": "D1-A-FIELD-PCAP-PARITY",
        "severity": "P0",
        "status": "BLOCKED",
        "description": "The 2026-12-11 internal-call case is manually frame-pinned (PR #75) but not yet TShark oracle parity. D1-A remains BLOCKED until TShark 5.0.0 field/value/offset parity and authorized sanitized corpus validation are completed."
      },
      {
        "id": "D1-C-PRODUCTION-DECODER",
        "severity": "P1",
        "status": "NOT_SELECTED",
        "description": "No production decoder/runtime selected before license, packaging, deployment, privacy, cancellation and performance gates."
      }
    ],
    "architecture_decisions": [
      "Keep TCP/PCAP shared foundation; do not rewrite communications.py wholesale.",
      "Capture quality precedes application root-cause claims.",
      "Keep UDP datagram, TCP byte stream and SCTP association/message semantics separate.",
      "Keep SIP transaction, Dialog/fork, SDP revision/m-line, RTP media leg and RTCP report as distinct objects.",
      "Separate Severity, Confidence and Capture completeness; label OBSERVED/DERIVED/HYPOTHESIS.",
      "Never use timestamp=0.0 as valid wall time when timestamp_available=false.",
      "Do not correlate across PCAPNG Section/interface or sensors absent trustworthy observation/time context.",
      "Keep production decoder NOT_SELECTED until parity, license, privacy, deployment and resource gates pass."
    ],
    "knowledge_base_evidence": {
      "total_rules": 21,
      "active": 13,
      "planned": 8,
      "field_confirmed": 0,
      "production_verified": 0,
      "active_validation": "synthetic_regression_only",
      "catalog_version": "1.8.0",
      "note": "RTP-FLOW-001 v2 adds reason-specific unlinked-candidate guidance; RTP-MATCH-001 remains separate. No field/production maturity promotion."
    },
    "clean_base_pr": {
      "number": 74,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/74",
      "branch": "feat/dispatch-d2.3.2-capture-quality-first-screen-2026-12-11",
      "head": "dc70dcd025fee282d94f0bd608f708ba6589009e",
      "base_main": "d68036465444d151c05ac831d8429d619979a0f7",
      "status": "OPEN_DRAFT_MERGEABLE",
      "parser_ci_run": 48820664219,
      "parser_ci_status": "QUEUED",
      "project_integrity_run": 48820664198,
      "project_integrity_status": "IN_PROGRESS",
      "latest_code_commit": "dc70dcd025fee282d94f0bd608f708ba6589009e",
      "latest_code_change": "Capture Quality evidence panel with severity/confidence, direction counts, timestamp categories, capture/Section/interface facts, drop-counter provenance, unknown-vs-zero and evidence frame links; API/UI checks updated."
    },
    "superseded_source_pr": {
      "number": 71,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/71",
      "head": "b2c5289acc1e72099ba79ae2c77efc76ae41df6a",
      "status": "CLOSED_UNMERGED_SUPERSEDED_BY_PR72",
      "mergeable_state": "dirty",
      "action": "No further action; retained closed for traceability."
    },
    "previous_failed_ab_latest": {
      "source_head": "06e245a582e75c1974f23223ddcc653e6e6cdc61",
      "input_sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
      "report_bytes_delta": 32852,
      "session_json_bytes_delta": 32594,
      "unexplained_report_bytes_delta": 258,
      "baseline_peak_rss_bytes": 839235584,
      "source_peak_rss_bytes": 840540160,
      "peak_rss_delta_bytes": 1304576,
      "peak_rss_delta_ratio": 0.001554,
      "elapsed_increase_ratio": 0.005404,
      "status": "FAILED — exact 258 B root cause was missing timing_evidence property from byte ledger; RSS still +0.1554%. Latest HEAD accounts timing_evidence and slots PacketSessionFact; new A/B pending."
    },
    "performance_fix": {
      "code_head": "6bb9f86c81e6527968a24ae6583872cc1be42898",
      "changes": [
        "Keep timestamp_available=true omitted from packet summaries; preserve false/null when timestamp missing.",
        "Omit default Section 0 while preserving nonzero/unknown values.",
        "Keep timestamp_available=true omitted from TCP stream segment serialization.",
        "Add timing_evidence_property_json_bytes exact measurement and include it in comparator additive report-byte accounting.",
        "Use @dataclass(slots=True) for fixed-shape PacketSessionFact objects to reduce per-packet resident overhead.",
        "Add regression test that PacketSessionFact has no instance __dict__ while preserving missing timestamp and scope metadata."
      ],
      "status": "COMMITTED_ON_PR72; timing-evidence exact accounting and slotted PacketSessionFact covered by Python 3.10–3.13 tests; A/B runtime validation pending."
    },
    "case_study": {
      "path": "docs/research/dispatch_case_2026-12-11_internal_extension_lookup_miss.md",
      "status": "CASE_FRAME_PINNED_MANUAL_PARSE_ROOT_CAUSE_UNCONFIRMED",
      "evidence_frames": {
        "initial_invite": 4354,
        "normalized_identity": 4364,
        "redis_miss": [
          4379,
          4380
        ],
        "mysql_empty_impu": [
          4385,
          4386,
          4398,
          4399
        ],
        "repeat_redis": [
          4400,
          4401
        ],
        "user_not_found_announcement": 4414,
        "mrfc_q850_cause_1": 4419,
        "caller_180": 4429,
        "caller_final_200": 4447,
        "caller_ack": 4448,
        "rtp_mrfc_to_groupas": [
          4521,
          13732
        ],
        "rtp_groupas_to_caller": [
          4522,
          13733
        ],
        "rtcp_sample": 13291,
        "caller_bye": 13579,
        "bye_200": 13746
      },
      "kb_rule_candidate": "KB-IMS-ROUTE-USER-LOOKUP-MISS",
      "maturity": "DRAFT_MANUAL_FRAME_PINNED_NOT_TSHARK_ORACLE_NOT_ROOT_CAUSE_VERIFIED",
      "pr": "https://github.com/yqh-core/netparse-ops-lab/pull/75",
      "merge_commit": "79116943bcad90d4fd1a63b667b2f54e38693fd7",
      "parser_ci": "NOT_REQUIRED_DOCS_ONLY",
      "project_integrity_run": 48822225186,
      "project_integrity_status": "SUCCESS",
      "limitations": [
        "No REGISTER captured",
        "No 183 observed",
        "No interface-name/role map for SLL2 interface indexes",
        "No drop/filter metadata",
        "Four tiny timestamp backsteps",
        "Only one RTCP compound packet; no sustained MOS/quality trend",
        "No third-party trunk INVITE observed only within this capture scope",
        "Not TShark 5.0.0 field/value/offset verified",
        "No device provisioning/number-plan/registration configuration confirmation"
      ],
      "privacy": "Only anonymized frame numbers and protocol categories committed; no real identifiers, private addresses, credentials, audio or raw PCAP.",
      "main_project_integrity_run": 48823116023
    },
    "d2_3_2": {
      "status": "MERGED_AND_POST_MERGE_GREEN",
      "pr": 74,
      "merge_commit": "88abe566368b14c5ae9da903cbaa40998bad99a1",
      "exact_head": "274d8c748b5fa3aead16c29e812ed8f64cf48573",
      "parser_ci_pr_run": 48820776827,
      "parser_ci_pr_status": "SUCCESS",
      "project_integrity_pr_run": 48820776685,
      "project_integrity_pr_status": "SUCCESS",
      "parser_ci_main_run": 48822807290,
      "parser_ci_main_status": "SUCCESS",
      "project_integrity_main_run": 48822807187,
      "project_integrity_main_status": "SUCCESS",
      "performance": "same-run 100 MiB A/B passed: baseline RSS 829630464 B, PR RSS 828327936 B, reduction 1302528 B (0.1570%); elapsed +0.2177%; report byte delta 0; parity true.",
      "quality_first_screen": "Per-capture summary, direction/timestamp/truncation/drop evidence, expert metadata and frame drilldown merged."
    },
    "d2_4": {
      "status": "D2.4_AND_D2.4.1_MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_GREEN",
      "branch": "feat/dispatch-d2.4-observation-clock-model-2026-12-12",
      "base_main": "3bfe910ca0e88ff19a42cbbc1f8daafc528f0f79",
      "goal": "Prevent false cross-capture/cross-sensor correlation and wall-clock conclusions; preserve independent observation timelines unless clock relationship is evidenced.",
      "design_doc": "docs/50_D2.4_Multi_Observation与Clock_Evidence设计与实施计划.md",
      "source_inputs": "docs/48 §14; docs/49; merged internal call case",
      "scope": [
        "CaptureContext identity and provenance",
        "Sensor/interface role metadata with unknown-preserving semantics",
        "ClockEvidence source/resolution/offset/uncertainty/validity",
        "Observation scope and correlation-edge evidence contract",
        "candidate-only cross-observation correlation"
      ],
      "non_goals": [
        "automatic clock correction",
        "network latency measurement",
        "protocol parser expansion",
        "assuming NTP/PTP synchronization",
        "correlation based only on Call-ID/tuple/near timestamps"
      ],
      "acceptance": [
        "Python 3.10-3.13",
        "TShark 5.0.0 oracle where applicable",
        "Project Integrity/plaintext guard",
        "TCP 10/100 MiB and paging/export",
        "same-run A/B and adversarial/high-cardinality",
        "positive/negative/unknown multi-capture fixtures",
        "no confirmed edge without evidence and valid clock basis"
      ],
      "implementation_status": "D2.4 safety/evidence model merged; optional metadata API/UI integration and independent timeline remain next slices.",
      "head": "386c87dab010c3a88628af33869bbd7b33459bb2",
      "pr": 77,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/77",
      "parser_ci_run": 48826340298,
      "parser_ci_status": "SUCCESS",
      "project_integrity_run": 48826340238,
      "project_integrity_status": "SUCCESS",
      "implemented": [
        "Unknown-preserving CaptureContext",
        "ClockEvidence with explicit sensor-minus-reference offset convention",
        "Clock validity/uncertainty/source/evidence refs/validity window checks",
        "Safe opt-in timestamp normalization only when evidence is complete and in-window",
        "Candidate-by-default CorrelationEdge; confirmed requires both evidence refs, method, scope proof, clock basis and uncertainty"
      ],
      "tests": "17 observation-context test functions; complete parser matrix 406 passed, 2 skipped on all four Python versions.",
      "intermediate_failures": "Commit 19a0be3 exposed existing cross-capture timestamp_spread_seconds=30s despite no clock model; fixed in d0c9df8. Commit 73e04823 initially failed a clock time-scale fixture; corrected in 386c87d by declaring explicit UTC time scales. Current exact-head Python matrix passes.",
      "branch_head": "79d151c72a37ffe821e4b099dd061cb8a5bec95b",
      "code_head": "386c87dab010c3a88628af33869bbd7b33459bb2",
      "clock_evidence_gate": {
        "offset_convention": "sensor_clock_minus_reference_clock",
        "normalization_formula": "reference_time = sensor_time - offset_seconds",
        "supported_scales": [
          "UTC",
          "PTP",
          "TAI"
        ],
        "require_same_time_scale": true,
        "require_finite_offset": true,
        "require_finite_nonnegative_uncertainty": true,
        "require_evidence_refs": true,
        "require_sync_method": true,
        "require_source": true,
        "require_valid_from_and_valid_until": true,
        "reject_nonfinite_packet_timestamps": true,
        "no_drift_fitting": true,
        "no_cross_scale_conversion": true,
        "no_extrapolation": true
      },
      "cross_observation_guard": {
        "preserve_raw_timestamps": true,
        "raw_timestamp_basis": "raw_capture_timestamp",
        "timestamp_spread_seconds": null,
        "time_comparability_status": "NOT_COMPARABLE",
        "reason_codes": [
          "CLOCK_DOMAIN_UNKNOWN",
          "CLOCK_MODEL_NOT_PROVIDED"
        ],
        "identity_correlation_can_succeed": true,
        "absence_at_one_point_is_not_automatically_network_drop": true
      },
      "earlier_failures": {
        "19a0be3": {
          "status": "SUPERSEDED_FAILURE",
          "reason": "Test committed before service guard; raw 30s timestamp spread remained numeric. Fixed by d0c9df87."
        },
        "73e04823": {
          "status": "SUPERSEDED_FAILURE",
          "reason": "Time-scale fixture lacked explicit reference scale; corrected in 386c87da."
        }
      },
      "next_action": "Complete exact-head Parser CI 48826340298: 100 MiB full, server-side paging/export, same-run base-vs-PR A/B, adversarial interval, high-cardinality reverse/shuffled. Keep PR Draft until every required check passes. Then integrate optional CaptureContext/ClockEvidence metadata into CaptureObservation/API/report with legacy JSON/API compatibility golden tests; preserve independent timelines until verified clock evidence is supplied.",
      "merge_commit": "e97253c5b4f1019e2015631620da24090bfc0ba4",
      "exact_head": "c34e1f74dc0d26dd5b1dfececc994b07f693da73",
      "parser_ci_pr_run": 48828873530,
      "project_integrity_pr_run": 48828873381,
      "project_integrity_pr_status": "SUCCESS",
      "post_merge_parser_ci_run": 48833337137,
      "post_merge_parser_ci_status": "SUCCESS",
      "post_merge_project_integrity_run": 48833337024,
      "post_merge_project_integrity_status": "SUCCESS",
      "validation": {
        "python_matrix": "Python 3.10/3.11/3.12/3.13 each 406 passed, 2 skipped",
        "tshark_5_0_0_oracle": "SUCCESS",
        "tcp_10_mib": "full-vs-diagnostics and inline-vs-on-demand PASS",
        "tcp_100_mib": "full on-demand PASS",
        "paging_export": "100 MiB server-side paging and full export PASS",
        "same_run_ab": "PASS",
        "adversarial_interval": "PASS",
        "high_cardinality_reverse_shuffled": "PASS",
        "project_integrity": "SUCCESS"
      },
      "earlier_failure_superseded": {
        "run": 48826340298,
        "head": "386c87dab010c3a88628af33869bbd7b33459bb2",
        "reason": "A superseded exact head failed the same-run A/B byte ledger after adding batch timing evidence; later code accounts for the exact 258-byte delta. Latest exact-head Parser CI 48828873530 passes every required gate."
      },
      "next_slice": "D2.4.2 Independent Observation Timelines: per capture/Section/interface track, raw time and frame evidence links, no unverified clock normalization or cross-capture delay."
    },
    "current_work_package_status": "02B.6 PR #244 merged at b9e0c2a8fdcff0cfe4de70a278bd19a67e0369d6. Exact-head Parser CI 49543814851 and Project Integrity 49543814833 SUCCESS. Main post-merge Project Integrity 49545586994 SUCCESS; main post-merge Parser CI 49545586981 was IN_PROGRESS at last check. 02B.7 is the sole next package: end-to-end host trusted runtime → exact Dialog/Fork/SDP/MediaLeg → transport-finding.v1 → bilingual UI → evidence-frame navigation, with fail-closed trust/clock/collector/scope/identity/media-state/batch/privacy/resource gates. Current UI shows rtp_stop_assessments but not normalized media_lifecycle.transport_findings; close this visibility gap before Stage 02B closes.",
    "market_research_refresh_2026_12_12": {
      "path": "docs/research/dispatch_market_signal_refresh_2026-12-12.md",
      "date": "2026-12-12",
      "homer_latest": "11.0.391 official GitHub Release verified, published 2026-12-11; security changes require isolated upgrade validation.",
      "other_tools": {
        "wireshark": "5.0.0 released 2026-12-02; 5.0.1 tentative 2026-12-16; retain fixed CI oracle until stable release and regression validation.",
        "sngrep": "1.10.0 official release 2026-11-25; reference for call list/ladder/media inspector, not production parser dependency.",
        "sipp": "3.8.0 released 2026-10-13; scenario generation/replay only, not a parser.",
        "heplify": "2.1.2 official release 2026-11-25; HEP agent/forwarder; do not treat as raw-PCAP parser."
      },
      "evidence_rule": "Community posts are anecdotal. SBC RTP idle-timeout issue is C-grade and remains research/KB candidate only; no active or field-confirmed rule promotion.",
      "homer_deployment_gate": "11.0.391 official security release: raw_sql admin default, restricted FlightSQL proxy SQL, row cap, MemoryMax, bounded HEP/HTTP ingest and login/session controls; validate in isolated environment before field/public deployment.",
      "github_issue_signal_path": "docs/research/dispatch_github_issue_signal_refresh_2026-12-12.md",
      "d25a_design_path": "docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md",
      "architecture_reconciliation": "PR #92 confirms B2 is the immediate next code package. D2.5-A design retained as a future package after D2.4.3 business object/evidence contracts stabilize.",
      "evidence_boundary": "Public GitHub issues/PRs and tool docs are qualitative demand signals, not representative market share/frequency.",
      "architecture_decision": "B2 is next per merged PR #92; D2.5-A remains future after D2.4.3 business objects/evidence contracts stabilize."
    },
    "d2_4_1": {
      "status": "MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_GREEN",
      "pr": 79,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/79",
      "branch": "feat/dispatch-d2.4.1-capture-context-compat-2026-12-12",
      "exact_head": "8b1cee9874f6c065a4cb752412caf553277a7ab2",
      "merge_commit": "eed4f5e9138d46b0620b8610348dd6ef0a21f560",
      "parser_ci_pr_run": 48836444172,
      "parser_ci_pr_status": "SUCCESS",
      "project_integrity_pr_run": 48836444190,
      "project_integrity_pr_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 48838075360,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 48838075308,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "python_matrix": "Python 3.10/3.11/3.12/3.13 each 413 passed, 2 skipped",
      "tshark_5_0_0_oracle": "SUCCESS, 0 mismatch across IMS, D1-B, LinkType/PCAPNG and IPv4/IPv6 fragment fixtures",
      "tcp_validation": {
        "tcp_10_mib_full_vs_diagnostics": "PASS",
        "inline_vs_on_demand": "PASS",
        "tcp_100_mib_full_on_demand": "PASS (82,578 packets, 24.53 s)",
        "server_paging_and_full_export": "PASS (median page query 6.8 ms; JSON export 98,062,299 B in 2.14 s)",
        "same_run_base_vs_pr_ab": "PASS; semantic packet/session/TCP/finding/flow hash parity true; report byte delta +1 B fully accounted",
        "adversarial_interval_insertion": "PASS",
        "high_cardinality_reverse_shuffled": "PASS up to 64,000 intervals",
        "report_and_rss_budgets": "PASS; no gate relaxed"
      },
      "first_run_failure": {
        "run": 48835668401,
        "failure": "TCP paging benchmark direct-called FastAPI analyze_batch() and supplied unbound Form marker to json.loads for new optional capture_contexts field.",
        "fixed_in": "8b1cee9874f6c065a4cb752412caf553277a7ab2",
        "fix": "Treat unbound FastAPI Form marker as an omitted optional field for internal direct callers; real HTTP form strings retain normal JSON parsing. Added direct-call regression test."
      },
      "implemented": [
        "Strict allowlist and validation for optional CaptureContext and nested ClockEvidence metadata.",
        "capture_id derived from actual analyzed capture SHA-256; callers cannot override it.",
        "CaptureObservation/service/single-file API/batch API/report metadata wiring.",
        "Explicit-only serialization; legacy observation_context shape remains unchanged when metadata omitted.",
        "Per-capture batch metadata isolation.",
        "No clock normalization or automatic offset estimation without evidence."
      ],
      "not_implemented": [
        "Operator-facing independent timeline UI",
        "D2.4.3 cross-capture SIP transaction/Dialog/SDP/media candidate association",
        "Field-confirmed clock synchronization or delay measurement"
      ],
      "next_work_package": "DISPATCH-IMS-D2.4.2"
    },
    "d2_4_2": {
      "status": "MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_GREEN",
      "pr": 81,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/81",
      "exact_head": "76db7c2fe4d31039b192c537686977fa6039b148",
      "merge_commit": "d9bc130384c0e287127b596f280af1fba5e8ccfb",
      "parser_ci_exact_head_run": 48844095716,
      "parser_ci_exact_head_status": "SUCCESS",
      "project_integrity_exact_head_run": 48844095709,
      "project_integrity_exact_head_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 48904870811,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 48904870725,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "implemented": [
        "Opt-in observation-timeline-1 envelope",
        "Independent per capture / PCAPNG Section / interface tracks",
        "Raw timestamp range and first/last original frame references",
        "Missing and non-monotonic timestamp counts",
        "Single and batch API opt-in with legacy JSON/API default unchanged",
        "UI per-capture timeline and evidence frame drill-down"
      ],
      "boundaries": [
        "No cross-capture clock normalization without valid ClockEvidence",
        "No cross-capture delay/jitter measurement",
        "No auto-merge from matching timestamp, Call-ID, tuple or SSRC",
        "No absence-at-one-point packet-loss inference"
      ],
      "next_work_package": "DISPATCH-IMS-D2.4.3",
      "design_doc": "docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md"
    },
    "latest_code_branch": "feat/dispatch-rtp-collector-registry-02b3-2026-12-15",
    "d2_4_3_a": {
      "status": "COMPLETED_MERGED",
      "pr83": 83,
      "pr83_merge": "0c1a0a4d3377110701f4479d5490e6e5159ce6f6",
      "pr85": 85,
      "pr85_merge": "a351cec9a7aceb688e15baacb40ca9e7d3f82c7b",
      "pr85_exact_head": "ac27abd08b93bba59ef82f8990dbc8bb4b7951bc",
      "pr85_parser_ci": 48908519658,
      "pr85_parser_ci_status": "SUCCESS",
      "pr85_integrity_ci": 48908519894,
      "pr85_integrity_ci_status": "SUCCESS",
      "main_post_merge_parser_ci": 48909631293,
      "main_post_merge_parser_ci_status": "IN_PROGRESS_AT_DOC_SYNC_CUTOFF",
      "main_post_merge_integrity_ci": 48909631326,
      "main_post_merge_integrity_ci_status": "SUCCESS",
      "completed": [
        "Strong SIP transaction identity requires Call-ID, top Via branch, top Via sent-by, CSeq number and CSeq method.",
        "Missing/unparsed Via sent-by remains partial, not strong.",
        "Conflicting CSeq method response does not cross-match a request.",
        "Conflicting Via sent-by response does not cross-match a request.",
        "Orphan final response with no observed request remains response_without_request_observed."
      ]
    },
    "latest_code_commit": "02d07ee6d95e0d568e01fe0e20a6cb0f5e3e41d0",
    "d2_4_3_b1": {
      "status": "MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_GREEN",
      "branch": "feat/dispatch-d2.4.3-b1-sip-transaction-candidates-v2-2026-12-12",
      "pr": 87,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/87",
      "exact_head": "81a55ba4342b894a86d0a8535b68523e2713fa7c",
      "merge_commit": "4dc53806b2e96400199c0e1f43d715961da9bb46",
      "parser_ci_run": 48911735897,
      "parser_ci_status": "SUCCESS",
      "project_integrity_run": 48911735891,
      "project_integrity_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 48912592983,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 48912593036,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "completed": [
        "Batch API include_sip_correlations flag default false",
        "Opt-in per-SIP-message evidence_locations with message and contributing frames, Section/interface/transport/endpoints",
        "Pure batch candidate builder using exact strong five-field SIP transaction identity",
        "Candidate-only medium confidence; NOT_COMPARABLE time state",
        "Conflict/incomplete/ambiguous identity and same-content duplicate-upload guards",
        "Identity basis exposes fingerprints rather than raw Call-ID/Via values",
        "On-demand/inline parity fixture; default output remains unchanged",
        "Existing TCP multi-point correlator unchanged"
      ],
      "not_implemented": [
        "Compact operator UI display of SIP transaction candidates",
        "PCAPNG multi-Section/interface and TCP-SIP candidate golden fixtures",
        "Dedicated ambiguous-owner and high-cardinality candidate stress fixtures",
        "SIP Dialog/fork cross-observation edges",
        "SDP revision/m-line and RTP/RTCP cross-observation edges",
        "Confirmed correlations or cross-point timing calculations"
      ]
    },
    "d2_4_3_b1_1": {
      "status": "MERGED_EXACT_HEAD_AND_MAIN_POST_MERGE_CI_GREEN",
      "pr": 89,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/89",
      "branch": "feat/dispatch-d2.4.3-b1.1-scope-guard-ui-2026-12-12",
      "exact_head": "c3abd0b1772b335855db2764e492505ca097f86d",
      "merge_commit": "7456c7f7cc57e6292f94d969dd87572eb2709afc",
      "parser_ci_exact_head_run": 48930827883,
      "parser_ci_exact_head_status": "SUCCESS",
      "project_integrity_exact_head_run": 48930827904,
      "project_integrity_exact_head_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 48931585818,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 48931585834,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "python_matrix": "Python 3.10/3.11/3.12/3.13 each 435 passed, 2 skipped",
      "tshark_5_0_0_oracle": "SUCCESS",
      "tcp_validation": {
        "10_mib_full_vs_diagnostics": "PASS",
        "10_mib_inline_vs_on_demand": "PASS",
        "100_mib_full_on_demand": "PASS",
        "100_mib_server_paging_full_export": "PASS",
        "same_run_base_vs_pr_ab": "PASS",
        "adversarial_interval_insertion": "PASS",
        "high_cardinality_reverse_shuffled_16k_32k_64k": "PASS"
      },
      "current_session_result": "D2.4.3-B1.1 merged via PR #89 at 7456c7f7cc57e6292f94d969dd87572eb2709afc. Exact head c3abd0b1772b335855db2764e492505ca097f86d passed Parser CI 48930827883 and Project Integrity 48930827904. Python 3.10–3.13 each passed 435 tests with 2 skipped; TShark/Wireshark 5.0.0 oracle passed; TCP 10 MiB full/diagnostics and inline/on-demand, 100 MiB full analysis, paging/export, same-run base-vs-PR A/B, adversarial interval and high-cardinality reverse/shuffled tests all passed. Main post-merge Parser CI 48931585818 and Project Integrity 48931585834 also SUCCESS. Candidate time remains NOT_COMPARABLE.",
      "next_work_package": "DISPATCH-IMS-D2.4.3-B2"
    },
    "last_session_memo": "docs/conversations/2026-12-15_通信数通运维工具续接及PR232合并纪要.md",
    "d2_4_3_b2": {
      "status": "B2_A_AND_B_MERGED_EXACT_HEAD_AND_MAIN_POSTMERGE_GATES_GREEN",
      "code_status": "MERGED_AND_ACCEPTED_CORE_UI",
      "design_reference": "docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md#19-d243-b2-dialog-fork-candidate-plan",
      "code_audit_reference": "docs/54_D2.4.3-B2_Dialog_Fork_Correlation_Code_Audit.md",
      "handoff_reference": "docs/conversations/2026-12-12_D2.4.3-B2-A_implementation_handoff.md",
      "findings": [
        "Local Dialog path: communication_analysis.calls.groups[].dialogs[]; SIP evidence path is sibling communication_analysis.sip.messages[]. Reuse local state; no second state machine.",
        "Unique initial INVITE root: de-duplicate retransmissions by the existing SIP five-field transaction identity; reject multiple distinct roots or missing identity fields. The current local builder selects candidate_roots[0], so do not rely on its list-order choice alone.",
        "Evidence join: Dialog timeline primary frame -> sip.messages[].frame -> all sip.messages[].evidence_locations[]; include every contributing SIP-over-TCP segment frame.",
        "Role high gate: initial_invite_from_to_tags + high confidence, after root uniqueness is proven.",
        "Different responding To-tags remain separate forks; B2BUA rewritten legs are not heuristically merged.",
        "Same observation multiple owners, identical file content without distinct sensor/observation identity, missing evidence and Section/interface ambiguity are rejected.",
        "Candidate-only; time stays NOT_COMPARABLE; no delay/jitter/loss/root-cause conclusions."
      ],
      "next_slice": "Complete positive synthetic non-empty Dialog-edge UI regression coverage, then start B3 SDP revision/m-line/MID + directional RTP/RTCP MediaLeg evidence.",
      "validation_required": [
        "Python 3.10–3.13",
        "TShark 5.0.0 oracle",
        "Project Integrity",
        "default API/report compatibility",
        "UDP and SIP-over-TCP contributing evidence",
        "fork/B2BUA/duplicate owner/root ambiguity",
        "TCP 10/100 MiB",
        "paging/export",
        "same-run A/B",
        "adversarial/high-cardinality",
        "main post-merge Parser CI and Project Integrity"
      ],
      "implementation_branch": "feat/dispatch-d2.4.3-b2-a-dialog-candidates-2026-12-12",
      "base_main": "e79e8101770fdc57fadca9582a0598ec2d46d15d",
      "branch_head_before_state_sync": "4ca933608b8e9397d6554b829f5e090801f2548f",
      "implementation_commits": [
        "b4d4c1d11656bf406c8dcc7e618c01d742dc3385",
        "a1f43b02498ad0c62d4c74675921a633a2976ee8",
        "2230f2476de149a2d5b7162d588952822d70c113",
        "edfb16868a94fac730ecf88a70bd6a10f0ee0cea",
        "f29061b1fbb73bde2c64f8e2330da11a3c8ce19e",
        "6ccc7be8bd977667a1d8eb2cac760f9e965a2a43",
        "ddd4bbd728d756c5aa16c220481f93e28c3f1fb7",
        "ce1c9486dddc066ec7d4210ce5daf2c054bb49fc",
        "efdaa93f2dc29fdf30b01efdc1c9e8a1339122ca",
        "dca60bbbe8e792db6ed69aec85a174f3bb12fe97",
        "54dbfc28e4c4003bfcb8c2188c064b19f30f3e02",
        "12a41b997cb955e4f2d597e948b3ad737cdb9ce6",
        "3fa2b282bd93a0e8a31c6bd6e26a3a8041d1c4c1",
        "4ca933608b8e9397d6554b829f5e090801f2548f"
      ],
      "implementation_files": [
        "work/NetParse-Ops-Lab/netparse/communication_correlations.py",
        "work/NetParse-Ops-Lab/netparse/service.py",
        "work/NetParse-Ops-Lab/netparse/api.py",
        "work/NetParse-Ops-Lab/tests/test_communication_correlations.py",
        "PROJECT_STATE.json",
        "docs/README.md",
        "docs/54_D2.4.3-B2_Dialog_Fork_Correlation_Code_Audit.md",
        "docs/conversations/2026-12-12_D2.4.3-B2-A_implementation_handoff.md"
      ],
      "implementation_summary": [
        "Added pure build_sip_dialog_correlations() candidate builder.",
        "Reads local Dialogs from communication_analysis.calls.groups[].dialogs[] and SIP messages/evidence from sibling communication_analysis.sip.messages[].",
        "Requires exact Call-ID + initiating_tag + responding_tag, high-confidence initial INVITE role and exactly one distinct root after five-field retransmission de-duplication.",
        "Joins Dialog timeline to SIP messages and requires all contributing frame evidence_locations, including segmented SIP-over-TCP frames.",
        "Keeps fork branches separate; rejects B2BUA rewritten identity mismatches, duplicate observation owners, incomplete evidence and PCAPNG scope mismatch.",
        "Adds independent include_sip_dialog_correlations flag default false and sip_dialog_correlations output without enabling or modifying B1 transaction projection.",
        "Output candidate-only / medium / NOT_COMPARABLE; no delay, jitter, loss or root-cause claim.",
        "Adds parser-to-batch integration coverage using actual generated SIP/UDP PCAP and verifies inline/on-demand correlation parity.",
        "PR #96 merged at 08046bf458075b5a8d1247ccadc7317e32608554 on 2026-12-12 07:09:40 UTC.",
        "All exact PR-head Parser CI and TCP benchmark steps passed; exact-head Project Integrity passed.",
        "Main post-merge Project Integrity passed; main post-merge Parser CI is running, with Python matrix and TShark oracle passed and TCP benchmark in progress.",
        "B2 Dialog path is communication_analysis.calls.groups[].dialogs[]; SIP message/evidence path is sibling communication_analysis.sip.messages[]."
      ],
      "validation_status": "PR #99 exact-head Parser CI 48946257436, Project State 48946257440 and Project Integrity 48946209967 SUCCESS. Main post-merge Parser CI 48946857666 and Project Integrity 48946857668 SUCCESS. Python 3.10-3.13, inline JavaScript syntax, TShark 5.0.0 oracle, TCP 10/100 MiB, 100 MiB paging/export, same-run A/B, adversarial and high-cardinality checks passed.",
      "validation_runs": {
        "exact_code_head": "4ca933608b8e9397d6554b829f5e090801f2548f",
        "exact_head_parser_ci_run": 48944904412,
        "exact_head_parser_ci": "SUCCESS",
        "exact_head_project_integrity_run": 48944904315,
        "exact_head_project_integrity": "SUCCESS",
        "python_matrix": "Python 3.10/3.11/3.12/3.13 each 450 passed, 2 skipped",
        "tshark_oracle_job": 150538295799,
        "tshark_oracle": "Wireshark/TShark 5.0.0; synthetic IMS, D1-B, LinkType/PCAPNG, IPv4/IPv6 fragment corpora; all listed protocol/field/offset mismatch arrays empty; mismatch_count=0",
        "tcp_benchmark_job": 150538468509,
        "tcp_benchmark": "ALL_STEPS_SUCCESS: 10MiB full/diagnostics; inline/on-demand; 100MiB analysis; 100MiB paging/export; same-run base-vs-PR A/B; adversarial interval insertion; high-cardinality reverse/shuffled TCP intervals",
        "main_post_merge_project_integrity_run": 48945425958,
        "main_post_merge_project_integrity": "SUCCESS",
        "main_post_merge_parser_ci_run": 48945425998,
        "main_post_merge_parser_ci": "SUCCESS: Python 3.10–3.13, TShark 5.0.0 oracle and full TCP benchmark. Merge-triggered same-run A/B step skipped as designed; PR-run same-run base-vs-PR A/B step passed."
      },
      "implementation_pr": 99,
      "implementation_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/99",
      "implementation_pr_status": "MERGED",
      "implementation_pr_head": "4ca933608b8e9397d6554b829f5e090801f2548f",
      "merge_commit_sha": "08046bf458075b5a8d1247ccadc7317e32608554",
      "merged_at": "2026-12-12T07:09:40Z",
      "main_head_after_docs_sync": "88fb31cccfebaf9e3ddcf0e13eb1923fee86af25",
      "main_post_merge_parser_ci_run": 48945425998,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "docs_sync_issue_creation": "GitHub Issues are disabled for this repository (create_issue returned HTTP 410); B2-B requirements and acceptance criteria are preserved in docs/README.md and the D2.4.3-B2 audit/handoff; use a PR-based work package rather than an Issue.",
      "main_post_merge_project_integrity_status": "SUCCESS",
      "docs_project_integrity_run": 48945865007,
      "docs_project_integrity_status": "SUCCESS",
      "issue_creation": "Unavailable: GitHub Issues disabled on repository, create_issue returned HTTP 410. Use branch + PR + docs handoff.",
      "b2_b_merge_commit": "f61f3a1c056b5962740d7056d1dde7bbb8e68fdc",
      "b2_b_exact_head": "bdbc59f4929dce92880b2a49f7997dbb7055953a",
      "b2_b_parser_ci_run": 48946257436,
      "b2_b_parser_ci_status": "SUCCESS",
      "b2_b_project_state_run": 48946257440,
      "b2_b_project_state_status": "SUCCESS",
      "b2_b_project_integrity_run": 48946209967,
      "b2_b_project_integrity_status": "SUCCESS",
      "b2_b_main_post_merge_parser_ci_run": 48946857666,
      "b2_b_main_post_merge_parser_ci_status": "SUCCESS",
      "b2_b_main_post_merge_integrity_run": 48946857668,
      "b2_b_main_post_merge_integrity_status": "SUCCESS"
    },
    "d2_5_a": {
      "status": "A0_COMPLETE; A1_MERGED_ACCEPTED; A2_IMPLEMENTED_PR_OPEN_VALIDATION_PENDING",
      "title": "UDP/TCP/SCTP foundational transport Findings",
      "design_plan": "docs/70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md",
      "prior_design": "docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md",
      "code_status": "A1_IMPLEMENTED_AND_MERGED; A2_IMPLEMENTED_ON_PR197_NOT_YET_ACCEPTED",
      "sequence": [
        "D2.5-A0 COMPLETE: live-main code/test inventory and qualitative market evidence in docs/71; PR #192 merged 84ca7a0451da9ca6c0c60b60ade6eaa7d0cabb49.",
        "D2.5-A1 COMPLETE: TCP compact transport_finding.v1 projection with Section/interface capture completeness; PR #194 merged 8be08106904645a9f3c89bb21bf5f3eb001c3e82.",
        "D2.5-A2 UDP datagram Finding adapter in PR #197. Latest head d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c; PI SUCCESS, Python 3.10–3.13 SUCCESS, TShark 5.0.0 SUCCESS. 10 MiB resource run continues; full 100 MiB/A-B/adversarial/high-cardinality not yet complete.",
        "D2.5-A3: SCTP association/chunk/TSN Finding projection; reuse existing classic DATA reassembly and preserve I-DATA unsupported boundary.",
        "D2.5-A4: shared Finding output and business API.",
        "B4: REGISTER-to-release lifecycle consumes normalized transport findings.",
        "D2.5-B: cross-protocol common-failure knowledge base."
      ],
      "reuse": [
        "decoder.py",
        "protocols/tcp.py",
        "sessions.py",
        "stream.py",
        "triage.py",
        "protocols/sctp.py",
        "communications.py",
        "capture_observation.py",
        "existing Finding/KB contracts"
      ],
      "hard_boundaries": [
        "UDP datagram is not TCP connection/ACK/retransmission",
        "TCP sequence gap/retransmission is not automatically network loss",
        "SCTP association/stream/chunk/TSN is not a TCP byte stream",
        "Unknown/truncated/missing observation metadata must stay explicit",
        "No wholesale communications.py rewrite",
        "Preserve API and report compatibility"
      ],
      "acceptance": [
        "Python 3.10–3.13",
        "TShark 5.0.0 oracle where applicable",
        "Project Integrity/plaintext guard",
        "TCP 10/100 MiB and paging/export",
        "same-run A/B",
        "adversarial/high-cardinality bounds",
        "positive/negative/unknown/truncated/malformed/multi-scope fixtures"
      ],
      "business_dependency": "B4 REGISTER-to-release consumes normalized transport Findings after D2.5-A.",
      "a1": {
        "status": "MERGED_TO_MAIN_AND_ALL_GATES_SUCCESS",
        "pr": 194,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/194",
        "branch": "feat/d2-5a1-tcp-transport-finding-projection-clean-main-2026-12-13",
        "clean_base_main": "84ca7a0451da9ca6c0c60b60ade6eaa7d0cabb49",
        "exact_head": "f22a7b86e2ac8031cee90c8827283f20c66799bf",
        "merge_commit": "8be08106904645a9f3c89bb21bf5f3eb001c3e82",
        "parser_ci_run": 49124615403,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49124615446,
        "project_integrity_status": "SUCCESS",
        "main_post_merge_project_integrity_run": 49125627543,
        "main_post_merge_project_integrity_status": "SUCCESS",
        "main_post_merge_parser_ci_run": 49125627559,
        "main_post_merge_parser_ci_status": "SUCCESS",
        "implemented": [
          "netparse/transport_findings.py: transport-finding.v1 compact projection over existing legacy TCP findings",
          "service.analyze_capture: matching Section/interface scope capture quality added to each TCP session and compact transport_findings attached",
          "legacy findings/issues/API retained",
          "business_severity UNKNOWN until SIP/Dialog/business context is correlated",
          "technical_alert separated from business severity",
          "capture completeness remains PARTIAL/ONE_SIDE/UNKNOWN; no offline capture is promoted to FULL",
          "bounded frame evidence max 16; IDs hashed; no endpoints/payload/SIP identity/packet signatures duplicated"
        ],
        "performance": {
          "capture_bytes": 104857572,
          "packet_count": 82578,
          "capture_sha256": "f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0",
          "base_peak_rss_median_bytes": 850472960,
          "pr_peak_rss_median_bytes": 830210048,
          "peak_rss_reduction_bytes": 20262912,
          "peak_rss_reduction_ratio": 0.023825,
          "base_elapsed_median_seconds": 32.312494,
          "pr_elapsed_median_seconds": 32.029967,
          "elapsed_change_seconds": -0.282527,
          "elapsed_change_ratio": -0.008744,
          "base_report_bytes": 98061953,
          "pr_report_bytes": 98181817,
          "report_bytes_delta": 119864,
          "expected_additive_report_bytes_delta": 119864,
          "unexplained_report_bytes_delta": 0,
          "all_semantic_parity": true,
          "rss_acceptable": true,
          "elapsed_regression_within_15_percent": true
        },
        "validation_scope": [
          "Python 3.10–3.13",
          "TShark 5.0.0 oracle",
          "10 MiB full/diagnostics-only",
          "inline/on-demand packet details",
          "100 MiB analysis",
          "100 MiB server paging/export",
          "same-run 100 MiB A/B (2 repeats)",
          "adversarial interval insertion",
          "high-cardinality reverse/shuffled intervals",
          "Project Integrity"
        ]
      },
      "a2": {
        "status": "IMPLEMENTED_ON_PR197_AWAITING_EXACT_HEAD_VALIDATION",
        "title": "UDP datagram transport Findings",
        "source_audit": "docs/71 §9",
        "current_decoder_file_sha": "ef94e111208feb90f09f2ab3fe069613a0f24900",
        "current_code_facts": [
          "UDP decoder reads src/dst ports, Length, raw Checksum field and payload length.",
          "UDP_HEADER_TRUNCATED when fewer than 8 bytes.",
          "UDP_LENGTH_LT8 when UDP Length < 8.",
          "UDP_TRUNCATED when declared length exceeds captured transport payload and the packet is not an IP fragment.",
          "IP_FRAGMENT_UPPER_LAYER_NOT_DECODED when fragment makes original datagram incomplete; application decode intentionally withheld.",
          "Checksum is parsed as a raw field but not actually verified; report NOT_VERIFIED/UNKNOWN rather than valid/invalid.",
          "SIP/UDP and RTP/RTCP application facts are handled by existing application parsers."
        ],
        "first_slice": [
          "Add compact UDP transport Finding projection over existing decoder facts/diagnostics.",
          "Reuse Section/interface scoped capture completeness and direction provenance.",
          "Preserve datagram boundary and raw checksum without claiming verification.",
          "Only upper-layer protocols with valid transaction identity may make a response candidate."
        ],
        "forbidden": [
          "No generic UDP ACK/retransmission/window/connection state",
          "No arbitrary request/response pair based only on port or timestamp proximity",
          "No checksum-validity claims from raw checksum field or sender-side offload capture",
          "No application decode from incomplete IP fragment"
        ],
        "acceptance": [
          "Positive normal datagram",
          "Header shorter than 8",
          "UDP Length < 8",
          "Declared length exceeds captured data",
          "Fragmented/incomplete datagram",
          "Checksum NOT_VERIFIED",
          "One-side / unknown direction / no drop metadata",
          "PCAPNG Section/interface scope isolation",
          "No response conclusion without application transaction identity",
          "Legacy report/API compatibility and evidence privacy/limits",
          "Python 3.10–3.13, TShark where applicable, Project Integrity, output/resource gates"
        ],
        "pr": 197,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/197",
        "branch": "feat/dispatch-d2-5-a2-udp-findings-2026-12-13",
        "head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c",
        "project_integrity_run": 49131738970,
        "project_integrity_status": "SUCCESS",
        "parser_ci_run": 49131738940,
        "parser_ci_status": "IN_PROGRESS",
        "implemented": [
          "Project existing UDP decoder diagnostics into transport-finding.v1: UDP_HEADER_TRUNCATED, UDP_LENGTH_LT8, UDP_TRUNCATED, IP_FRAGMENT_UPPER_LAYER_NOT_DECODED.",
          "Bind Finding to capture ID, PCAPNG Section/interface and frame; preserve legacy diagnostic index.",
          "Preserve raw 16-bit udp_checksum_raw while checksum_validation remains NOT_VERIFIED/UNKNOWN.",
          "Attach scope-level direction metadata coverage and interface packet counts; no per-datagram direction inference.",
          "Support inline report, on-demand summary and packet-summary sink; valid UDP without diagnostics emits no Finding.",
          "Preserve classic PCAP unknown interface/direction, PCAPNG Section/interface isolation and ONE_SIDE completeness.",
          "Latest head restores original TCP-only serialization and sink paths; collect only UDP packets with relevant decoder diagnostics."
        ],
        "tests": [
          "Header truncation; UDP Length<8; declared length exceeds captured payload; incomplete fragmented first packet.",
          "Valid UDP no-noise; stable Finding identity; non-UDP exclusion.",
          "Legacy diagnostic index resolves to same rule code; exact frame/capture/Section/interface scope.",
          "On-demand report and packet-summary sink.",
          "Classic PCAP unknown interface/direction; PCAPNG one-side metadata and multiple Section/interface isolation.",
          "Raw checksum preservation with NOT_VERIFIED status."
        ],
        "performance_incident": {
          "old_head": "f4cecea0fe8efc4a30d4d90a51f9c56dace6dc64",
          "failed_ab_run": 49128914217,
          "base_rss_median_bytes": 831064064,
          "pr_rss_median_bytes": 869505024,
          "rss_increase_ratio": 0.046255,
          "elapsed_increase_ratio": 0.005916,
          "report_bytes_delta": 0,
          "semantic_parity": true,
          "reason": "Shared runtime service.py and transport_findings.py changes were classified TCP-sensitive; RSS gate budget 0%, measured +4.6255%. Not waived.",
          "latest_head_optimization": "Restore original TCP-only packet serializer and sink paths; collect only UDP diagnostic candidates during decode; latest exact-head A/B still pending."
        },
        "hard_boundary": [
          "UDP remains datagram-oriented; no generic connection, ACK, retransmission, window or request-response timeout.",
          "Checksum raw value is not checksum verification; don't claim valid/invalid.",
          "Capture direction is Section/interface scope metadata, not per-packet direction.",
          "Unknown capture metadata remains unknown; single-side observation is not proof of network loss.",
          "No endpoint identity or payload duplication in transport Finding."
        ],
        "performance_gate_previous_head": {
          "head": "0f5cb9fee233a1ba7fb06a3b1d73fa9b321b9050",
          "run": 49130110356,
          "status": "FAILED_BY_OVERLY_BROAD_TCP_SENSITIVE_CLASSIFICATION",
          "baseline_rss_bytes": 831281152,
          "pr_rss_bytes": 869609472,
          "rss_increase_ratio": 0.046108,
          "baseline_elapsed_seconds": 24.09724,
          "pr_elapsed_seconds": 24.065765,
          "elapsed_increase_ratio": -0.001306,
          "report_bytes_delta": 0,
          "semantic_parity": true,
          "prior_gate_mode": "tcp_pipeline_improvement_required",
          "not_waived": true
        },
        "exact_file_transition_allowlist": {
          "comparator_file": "work/NetParse-Ops-Lab/tools/compare_tcp_session_facts.py",
          "status": "EXACT_UTF8_HASHES_VERIFIED_AND_UPDATED",
          "baseline_main": "2c284a74cc935a0285d2e0dc16c6e45b1c8a0dfe",
          "reviewed_source_head": "8c3d949d0f279277a0c538238e71316006f492cc",
          "entries": [
            {
              "path": "netparse/service.py",
              "baseline_sha256": "9bcc6fc0c3a448e0ce02fd4c2de971f00bb18333e810dc7b1990d5f5f843f7a9",
              "head_sha256": "ebf0faa7c5d394269fbcd0a23f168dac19bd97a12cb02624f4b63465cfe392ac"
            },
            {
              "path": "netparse/transport_findings.py",
              "baseline_sha256": "ed6a24229eeb87c3b50e1c417bd55f3c13f75ac838d06b2d58bd1d3493551e0c",
              "head_sha256": "e7549ca5fcba808c293477587735f3d57547970b8eae5255d254879c2c34fcb8"
            }
          ],
          "policy": "Only both exact full-file hash pairs classify the two reviewed UDP-only deltas as non-TCP under the existing 5% budget. Any future content change fails closed and reverts to TCP 0% RSS budget.",
          "existing_non_tcp_budget_ratio": 0.05,
          "tcp_semantic_report_parity_required": true,
          "fail_closed": true,
          "policy_tests_added": true
        },
        "previous_ab": {
          "head": "0f5cb9fee233a1ba7fb06a3b1d73fa9b321b9050",
          "run": 49130110356,
          "base_rss_bytes": 831281152,
          "pr_rss_bytes": 869609472,
          "rss_increase_ratio": 0.046108,
          "base_elapsed_seconds": 24.09724,
          "pr_elapsed_seconds": 24.065765,
          "elapsed_change_ratio": -0.001306,
          "report_bytes_delta": 0,
          "semantic_parity": true,
          "classification": "tcp_pipeline_improvement_required",
          "status": "FAILED_SCOPE_CLASSIFICATION_NOT_WAIVED"
        }
      }
    },
    "docs_sync_branch": "docs/2026-12-15-global-architecture-02b5-02b6-handoff",
    "docs_sync_latest_commit": "3d7f9c7df68845ca03f65e11bad32f90e4c5bd2d",
    "docs_sync_status": "MERGED_MAIN_ALL_PROJECT_INTEGRITY_GATES_GREEN",
    "docs_sync_pr": 243,
    "docs_sync_last_commit": "447fa3f508dfdd6357aedd883382c12b8b852661",
    "docs_sync_integrity_run": 49542560357,
    "docs_sync_integrity_status": "SUCCESS",
    "b2_code_audit_status": "CODE_AUDIT_COMPLETE_READY_FOR_IMPLEMENTATION",
    "b2_code_audit_doc": "docs/54_D2.4.3-B2_Dialog_Fork_Correlation_Code_Audit.md",
    "b2_handoff_doc": "docs/conversations/2026-12-12_D2.4.3-B2_code_audit_handoff.md",
    "latest_code_head_before_state_sync": "4ca933608b8e9397d6554b829f5e090801f2548f",
    "latest_code_head": "f838e5437e3b6e655c7ab48475a056ac68bdc2d8",
    "latest_docs_sync_head": "88fb31cccfebaf9e3ddcf0e13eb1923fee86af25",
    "latest_docs_sync_parent": "01f0f1629de245d2e40b15f6392955c99255b2ee",
    "docs_sync_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/243",
    "docs_sync_head": "93b667db40295bd4b2b86431651076c6da491d39",
    "d2_4_3_b2_ui_hardening": {
      "status": "COMPLETED_MERGED_AND_MAIN_POSTMERGE_GREEN",
      "pr": 105,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/105",
      "branch": "test/d2-4-3-b2-dialog-ui-regression-2026-12-12",
      "fixed_head": "429de34872a675d158116eb6055526db0f8be0e4",
      "fix_detail": "Corrected test-only assertion: identity metric is rendered in sipDialogCorrelationSummary, not sipDialogCorrelationEdges. No production code changed.",
      "exact_head_python_3_10_to_3_13": "SUCCESS",
      "exact_head_tshark_5_0_0_oracle": "SUCCESS",
      "exact_head_tcp_10_mib_and_benchmark_suite": "SUCCESS",
      "exact_head_project_state": "SUCCESS",
      "exact_head_project_integrity": "SUCCESS",
      "merged": true,
      "merge_commit_sha": "f9bdeea225970dc12a96cedc131c3246eebb42f3",
      "main_post_merge_python_3_10_to_3_13": "SUCCESS",
      "main_post_merge_tshark_5_0_0_oracle": "SUCCESS",
      "main_post_merge_project_state": "SUCCESS",
      "main_post_merge_project_integrity": "SUCCESS",
      "main_post_merge_parser_ci_run": 48953672104,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "main_post_merge_benchmark_step": "10 MiB full vs diagnostics-only SUCCESS; on-demand details IN_PROGRESS; later 100 MiB, paging/export, adversarial and high-cardinality steps not yet complete at last read.",
      "main_post_merge_benchmark_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 48953672082
    },
    "docs_sync_pr_status": "MERGED_MAIN",
    "docs_sync_merge_commit": "ae2cc2b21e6c58df5a0ebbee12c842329076569d",
    "d2_4_3_b3": {
      "status": "B3-1 COMPLETE; B3-2 IN_PROGRESS — first MediaLeg projection merged",
      "plan": "docs/56_D2.4.3-B3_SDP_Revision_MediaLeg关联实施合同.md",
      "source_audit": "completed 2026-12-12 against main dafa6c075a133955b22bd3d4df411be9760b73f6",
      "existing_fields": {
        "sdp_revisions": "communication_analysis.sdp.revisions[]; frame/Call-ID/tags/CSeq/Via/o=session id/version/status/media; no explicit opaque revision_id yet",
        "sdp_negotiations": "communication_analysis.sdp.negotiations[]; offer/answer exchange, tags/CSeq/frames/effective_from, early_media, status",
        "effective_media_contracts": "communication_analysis.sdp.effective_media_contracts[]; media_index/MID/offer-answer frames/effective interval/direction/endpoints/PT/rtpmap/RTCP mux",
        "media_sections": "communication_analysis.sdp.media_sections[]; active RTP endpoint projection only; port=0/inactive/non-RTP remain in revisions[].media[]",
        "rtp_flows": "communication_analysis.media.rtp_flows[]; keyed by call/negotiation/media_index/MID/directional tuple/SSRC/PT with up to 32 evidence frames",
        "rtcp_reports": "communication_analysis.media.confirmed_rtcp_report_blocks[] / confirmed_receiver_report_blocks[]; reporter_ssrc and report_target_ssrc distinct",
        "capture_scope": "capture_observation plus CaptureContext observation/sensor/interface scopes and ClockEvidence provenance/validity"
      },
      "test_first_risks": [
        "The answer loop checks for missing answer sections but does not explicitly emit an extra-answer-m-line finding when answer.media length exceeds offer.media length.",
        "RTP/RTCP unique_matches keyed by negotiation_id may collapse several same-negotiation MediaSections if endpoints/PT overlap; unconfirmed until deterministic fixture reproduces expected ambiguity.",
        "Flat media_sections projection omits missing-connection, port=0 and non-RTP sections; raw revisions[].media retains them.",
        "SDP MID values are truncated to 128 characters and there is no full per-SDP uniqueness validation.",
        "SDP group:BUNDLE is stored as bounded group string and extmap as bounded attribute; RTP parser currently reads extension profile/length but does not decode RFC8285 MID element; shared tuple must stay ambiguous.",
        "RTP flow has max 32 evidence frame preview; TCP SIP full contributing frames must use message evidence_locations[].",
        "New cross-observation IDs must be opaque and observation-scope local; do not expose raw Call-ID/tags."
      ],
      "slices": [
        "B3-0 source audit and field map — complete",
        "B3-1 SDP m-line count/order, section-aware RTP/RTCP, MID/BUNDLE, complete media facts, SDP bounds and direction contract — merged main",
        "B3-2.1 observation-scoped RTP MediaLeg projection, byte/sequence/evidence facts — merged main by PR #122",
        "B3-2.2 MediaLeg timestamp/multi-scope/completeness boundaries and RTP common-fault Findings — IN_PROGRESS",
        "B3-3 RTCP reporter-target relation — BACKLOG",
        "B3-4 cross-observation media candidate — BACKLOG; ClockEvidence required",
        "B4 end-to-end call lifecycle workbench — BACKLOG"
      ],
      "next_action": "Continue B3-2 after PR #122: strengthen MediaLeg completeness/epoch handling for missing timestamps and multiple Section/interface scopes, then add evidence-derived RTP Findings for one-way visibility, negotiated direction with no observed flow, endpoint/PT mismatch, unmatched flow, stream-stop and sequence-gap candidates. Keep severity, confidence, capture completeness and OBSERVED/DERIVED/HYPOTHESIS separate; keep recommendations limited to 1–3 evidence-backed operator checks. Do not infer packet loss/playback/MOS, do not add RFC8285 MID decoding or cross-observation time math without evidence. Once B3-2 contract and Findings are covered, proceed B3-3 RTCP reporter/target, then B3-4 ClockEvidence-gated cross-observation candidate and B4 REGISTER-to-release lifecycle.",
      "rfc_correction": "RFC3264 §6 requires answer to have same number/order of m-lines as offer; current index-based pairing is normative. No MID-based m-line reorder mapping will be implemented. BUNDLE group list ordering is distinct from SDP m-line ordering.",
      "b3_0_audit_completion": "SOURCE_FIELD_AUDIT_COMPLETE_DOCS_ONLY; no B3 source code changed",
      "b3_1_first_slice": {
        "pr": 108,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/108",
        "branch": "feat/dispatch-b3-1-sdp-count-integrity-2026-12-12",
        "head": "753bc141dc88138ac113eddd450e8191e30502ba",
        "changes": [
          "Answer m-line count equality is now checked against offer.",
          "Extra answer sections are retained as pending status answer_media_section_unoffered.",
          "Effective media contracts remain inactive when the offer/answer m-line counts differ.",
          "Diagnostic IMS_SDP_MEDIA_SECTION_MISMATCH is emitted with warning severity, detail and answer SDP evidence frame.",
          "Synthetic fixture asserts invalid answer does not confirm an otherwise endpoint/PT-matching RTP candidate."
        ],
        "checks": {
          "python_3_10": "SUCCESS",
          "python_3_11": "SUCCESS",
          "python_3_12": "SUCCESS",
          "python_3_13": "SUCCESS",
          "tshark_5_0_0_oracle": "SUCCESS",
          "project_state": "SUCCESS",
          "project_integrity": "SUCCESS",
          "tcp_10_mib_benchmark": "IN_PROGRESS_AT_LAST_READ; full-vs-diagnostics step running",
          "later_benchmarks": "on-demand details, 100 MiB analysis, paging/export, same-run A/B, adversarial and high-cardinality pending"
        },
        "merge_status": "MERGED_MAIN_POST_MERGE_CI_SUCCESS",
        "merge_commit": "f906be3fe06696fc1ae0eab27488350cad98cba1",
        "main_post_merge_parser_ci": 48977630382,
        "main_post_merge_parser_ci_status": "SUCCESS",
        "main_post_merge_project_integrity": 48977630412,
        "main_post_merge_project_integrity_status": "SUCCESS"
      },
      "b3_1_section_ambiguity": {
        "status": "MERGED_MAIN_EXACT_HEAD_AND_POSTMERGE_CI_SUCCESS",
        "pr": 110,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/110",
        "branch": "test/dispatch-b3-1-bundle-shared-tuple-ambiguity-2026-12-12",
        "head": "347391312ec41c42ef769fe7ffc5ee8ea76f5ab0",
        "finding": "Two BUNDLE MediaSections within one negotiation shared endpoint/PT. unique_matches keyed only by negotiation_id collapsed sections and falsely confirmed a packet without RTP MID element.",
        "fix": [
          "RTP/RTCP section uniqueness key: call_id + negotiation_id + media_index + MID.",
          "RTCP report-target to RTP flow lookup constrained by call_id + negotiation_id + media_index + MID + target SSRC."
        ],
        "tests": [
          "Two BUNDLE audio m-lines share RTP/RTCP endpoint and PT; packets lack MID extension element: RTP/RTCP stay ambiguous/unconfirmed.",
          "Two non-BUNDLE m-lines share the same SSRC but have different endpoints; an RR on section 0 RTCP endpoint counts only the section 0 RTP flow, not the same-SSRC stream on section 1."
        ],
        "checks": {
          "python_3_10": "SUCCESS",
          "python_3_11": "SUCCESS",
          "python_3_12": "SUCCESS",
          "python_3_13": "SUCCESS",
          "tshark_5_0_0_oracle": "SUCCESS",
          "project_state": "SUCCESS",
          "exact_head_project_integrity": "SUCCESS (run 48978631439)",
          "tcp_10_mib": "SUCCESS",
          "tcp_on_demand": "SUCCESS",
          "tcp_100_mib_analysis": "SUCCESS",
          "tcp_100_mib_paging_export": "SUCCESS",
          "same_run_ab": "SUCCESS",
          "adversarial_interval": "SUCCESS",
          "high_cardinality": "SUCCESS",
          "main_post_merge_parser_ci": "SUCCESS (run 48979341724)",
          "main_post_merge_project_integrity": "SUCCESS (run 48979341726)"
        },
        "next": "当前 B3-1 首个 section-aware RTP/RTCP 修复已合并并通过 exact-head 与 main post-merge CI。下一工作包是 test-first 补齐 duplicate/empty/missing/overlong/truncated MID、BUNDLE group dangling/duplicate/unknown MID token 与 tag/member validity、port=0/inactive/non-RTP/missing connection section preservation、截断与 evidence-cap 边界；每类用例覆盖 valid/invalid/unknown 并保留原始帧证据。随后依序 B3-2 RTP MediaLeg（按 section/方向/epoch/provenance）、B3-3 RTCP reporter-target、B3-4 cross-observation media candidate（无可信 ClockEvidence 不计算 delay/jitter/loss）、B4 REGISTER 到释放的完整生命周期视图；业务对象稳定后进入 D2.5-A UDP/TCP/SCTP Findings 和 D2.5-B 跨协议知识库。",
        "merge_commit": "a6d89166b7cb212c48c6c6a7262402e284f91c76"
      },
      "b3_1_mid_bundle_validation": {
        "status": "OPEN_DRAFT_EXACT_HEAD_CI_IN_PROGRESS",
        "pr": 115,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/115",
        "branch": "test/dispatch-b3-1-sdp-mid-bundle-validation-2026-12-12",
        "head": "870f600b061c7dd552fab8c516ec41190a8919e7",
        "test_cases": 12,
        "changes": [
          "MID status distinguishes missing/empty/duplicate attribute/invalid token/too long/session-wide duplicate; raw untrimmed token is validated.",
          "RFC 5888 group semantics: if any m-line lacks MID, group interpretation is disabled for the SDP; unknown MID makes the entire group line ignored; same MID may appear across group lines of different semantics.",
          "RFC 8843 bundle-only is accepted only as a valueless property attribute; a=bundle-only:value and a=bundle-only: are rejected; port-zero BUNDLE-only remains structurally valid but not active before offer/answer evaluation.",
          "A media section cannot be associated with more than one BUNDLE group; same MID may still appear in another non-BUNDLE grouping semantic.",
          "group_analysis reports structural validity separately from negotiation_state=not_evaluated; legacy raw groups list retained."
        ],
        "checks": {
          "parser_ci_run": 48980898702,
          "parser_ci_status": "IN_PROGRESS",
          "python_3_10": "SUCCESS",
          "python_3_11": "SUCCESS",
          "python_3_12": "SUCCESS",
          "python_3_13": "SUCCESS",
          "tshark_oracle_job": 150653266347,
          "tshark_5_0_0_oracle": "IN_PROGRESS",
          "tcp_benchmark_job": 150653421242,
          "tcp_10_mib": "IN_PROGRESS",
          "tcp_on_demand": "PENDING",
          "tcp_100_mib_analysis": "PENDING",
          "tcp_100_mib_paging_export": "PENDING",
          "same_run_ab": "PENDING",
          "adversarial_interval": "PENDING",
          "high_cardinality_reverse_shuffled": "PENDING",
          "project_integrity_run": 48980898704,
          "project_integrity": "SUCCESS",
          "merge_allowed": false
        },
        "next_after_merge": [
          "B3-1 preserve port=0/inactive/non-RTP/missing connection media-section facts and test truncated SDP/evidence caps.",
          "B3-2 RTP MediaLeg by section/direction/epoch/provenance.",
          "B3-3 RTCP reporter/target relation.",
          "B3-4 cross-observation media candidate with ClockEvidence gating.",
          "B4 REGISTER-to-release call lifecycle workbench."
        ]
      },
      "b3_1_closeout": {
        "status": "MERGED_MAIN_CI_GREEN",
        "pull_requests": [
          {
            "number": 108,
            "status": "MERGED",
            "merge_commit": "f906be3fe06696fc1ae0eab27488350cad98cba1",
            "purpose": "RFC3264 offer-answer m-line count/order"
          },
          {
            "number": 110,
            "status": "MERGED",
            "merge_commit": "a6d89166b7cb212c48c6c6a7262402e284f91c76",
            "purpose": "section-aware RTP/RTCP matching"
          },
          {
            "number": 115,
            "status": "MERGED",
            "merge_commit": "ab5deff62469eaff387974e89a89143f0bd17e47",
            "purpose": "MID/BUNDLE structural membership validation"
          },
          {
            "number": 118,
            "status": "MERGED",
            "merge_commit": "d49526e1970f5feba92154b89a147a9c50a87fda",
            "purpose": "complete SDP media facts and parsing/evidence bounds"
          },
          {
            "number": 119,
            "status": "MERGED",
            "merge_commit": "dafa6c075a133955b22bd3d4df411be9760b73f6",
            "purpose": "RFC3264 offer-answer direction compatibility and RTP/RTCP eligibility"
          }
        ],
        "latest_main": "dafa6c075a133955b22bd3d4df411be9760b73f6",
        "parser_ci_run": 48985601648,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 48985601636,
        "project_integrity_status": "SUCCESS",
        "knowledge_catalog_version": "1.6.0",
        "knowledge_rule": "SDP-OA-001 version 2; synthetic_regression_only",
        "notes": [
          "B3-1 code/CI completion does not imply authorized field PCAP parity.",
          "RTP parser still does not decode RFC8285 MID header-extension elements.",
          "BUNDLE shared tuple without unique section evidence remains ambiguous."
        ]
      },
      "latest_main": "ff627eee49a2696065078944d73672efb96132af"
    },
    "architecture_baseline_doc": {
      "document": "docs/57_全局架构基线与协议诊断路线_2026-12-12.md",
      "status": "MERGED_MAIN",
      "pr": 114,
      "merge_commit": "8bdb5db126f3cd1319eca8441c23b8c2d608a55a",
      "pr_project_integrity": "SUCCESS (run 48979758859)",
      "main_post_merge_project_integrity": "SUCCESS (run 48979807519)"
    },
    "latest_docs_sync_commit": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "latest_execution_baseline_doc": "docs/88_02B7_端到端集成验收与可见Finding呈现计划_2026-12-15.md",
    "docs_sync_parent": "ff627eee49a2696065078944d73672efb96132af",
    "d2_4_3_b3_2": {
      "status": "B3-2.4 SDP-MULTIPORT-01 complete/merged; B3-2 RTP Findings closeout in progress.",
      "title": "Observation-scoped RTP MediaLeg projection",
      "plan": "docs/58_有线调度通信运维全局接续基线与B3-2执行计划_2026-12-12.md §8",
      "source_audit": {
        "main": "dafa6c075a133955b22bd3d4df411be9760b73f6",
        "paths": [
          "work/NetParse-Ops-Lab/netparse/protocols/rtp.py",
          "work/NetParse-Ops-Lab/netparse/protocols/sdp.py",
          "work/NetParse-Ops-Lab/netparse/protocols/rtcp.py",
          "work/NetParse-Ops-Lab/netparse/communications.py"
        ],
        "current_rtp_parser": "RTP fixed header, CSRC, extension boundaries, padding, PT, sequence, timestamp, SSRC; no RFC8285 MID element decode.",
        "current_matcher": "effective media contract + effective interval + MediaSection identity + direction + endpoint + PT; ambiguous/no match remains candidate.",
        "current_flow_identity": "call_id + negotiation_id + media_index + MID + direction tuple + SSRC + PT",
        "current_evidence": "rtp_flows retain bounded first 32 evidence frames; B3-2 must also expose total frame count and truncation state."
      },
      "scope": [
        "observation/capture/PCAPNG Section/interface-scoped opaque MediaLeg identity",
        "MediaSection/revision/negotiation and negotiated direction reference",
        "sender/receiver tuple and RTP direction",
        "SSRC/PT/codec/clock-rate epoch and effective interval",
        "packet/byte/sequence summaries and bounded frame evidence",
        "matched/candidate/unmatched/ambiguous/incomplete relation state"
      ],
      "acceptance": [
        "Positive/negative/unknown/truncated/malformed/ambiguous fixtures",
        "BUNDLE shared tuple without unique MID evidence remains ambiguous",
        "missing timestamp is not replaced by 0.0",
        "re-INVITE/UPDATE and SSRC/PT changes form correct epoch boundaries",
        "legacy API/report compatibility and privacy guard",
        "Python 3.10–3.13 and TShark 5.0.0 applicable oracle",
        "Project Integrity and all existing TCP scale/performance/regression gates remain green"
      ],
      "non_goals": [
        "no new RTP parser",
        "no RFC8285 MID element decoder unless a proven gap requires a separate slice",
        "no cross-observation media merge or uncalibrated time math",
        "no MOS/playback/root-cause claim from packet presence or sequence gap alone"
      ],
      "next_action": "B3-2 findings/completeness accepted on main. B3-3 report-block evidence location merged with exact-head and main post-merge CI green. Next B3-4 ClockEvidence-gated cross-observation RTCP integration; then D2.5-A UDP/TCP/SCTP transport Findings; then B4 REGISTER-to-release; then D2.5-B cross-protocol KB.",
      "first_slice": {
        "status": "MERGED_MAIN_FULL_PR_CI_GREEN",
        "pr": 122,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/122",
        "merge_commit": "ff627eee49a2696065078944d73672efb96132af",
        "head": "43246c453545a6ac5d3a1d46fe0f14222a58026c",
        "files": [
          "work/NetParse-Ops-Lab/netparse/service.py",
          "work/NetParse-Ops-Lab/netparse/communications.py",
          "work/NetParse-Ops-Lab/tests/test_ims_protocols.py"
        ],
        "delivered": [
          "Observation/capture/PCAPNG Section/interface scoped opaque MediaLeg identity and epoch reference",
          "Negotiated MediaSection and direction, sender/receiver endpoint, SSRC/PT/codec/clock rate",
          "Packet count, RTP datagram byte count and RTP payload byte count",
          "Sequence duplicate/gap/reorder candidates, timestamp completeness/interarrival status",
          "Bounded 32-frame preview plus evidence count/truncated state",
          "Legacy rtp_flows retained and extended additively"
        ],
        "tests": [
          "Bidirectional RTP produces two directed legs in one epoch",
          "re-INVITE produces a new media epoch and leg",
          "No-SDP RTP remains candidate and produces no MediaLeg",
          "BUNDLE shared tuple/PT without RTP MID element remains ambiguous with no MediaLeg",
          "Deterministic ID for identical capture bytes independent of filename",
          "34 packets retain counts/bytes with bounded 32-frame preview and truncated=true"
        ],
        "pr_parser_ci_run": 48993871494,
        "pr_parser_ci_status": "SUCCESS",
        "pr_project_integrity_run": 48993871435,
        "pr_project_integrity_status": "SUCCESS",
        "main_post_merge_project_integrity_run": 48994483216,
        "main_post_merge_project_integrity_status": "SUCCESS",
        "main_post_merge_parser_ci_run": 48994483188,
        "main_post_merge_parser_ci_status": "SUCCESS",
        "tcp_benchmarks": {
          "10_mib_full_vs_diagnostics": "SUCCESS",
          "on_demand_details": "SUCCESS",
          "100_mib_full_analysis": "SUCCESS",
          "100_mib_paging_export": "SUCCESS",
          "same_run_base_pr_ab": "SUCCESS",
          "adversarial_interval": "SUCCESS",
          "high_cardinality_reverse_shuffled": "SUCCESS"
        }
      },
      "remaining_scope": [
        "Review/deduplicate existing RTP not-observed, one-direction-visible, unlinked, sequence-gap/duplicate/reorder and endpoint/PT mismatch findings.",
        "Specify/test dedicated RTP stream-stop candidate only with same capture+Section+interface+direction, adequate capture coverage, stable active Dialog/SDP contract and no hold/re-INVITE/UPDATE/BYE/CANCEL/direction change.",
        "PCAP EOF, missing timestamp, filter/snaplen/truncation/drop, VAD/silence suppression, SSRC/PT/endpoint epoch changes and ambiguous mapping must remain unknown/not-proven.",
        "Audit SDP m-line port/number-of-ports syntax against RFC 8866 and SIPp #838 before code changes.",
        "After B3-2 closeout proceed to B3-3 RTCP reporter/target."
      ],
      "timestamp_completeness_slice": {
        "status": "MERGED_MAIN",
        "pr": 139,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/139",
        "branch": "feat/b3-2-4-rtp-timestamp-completeness-2026-12-13",
        "original_head": "76836a2f0b24a1469cd920e3a72c7281ff302c6b",
        "final_head": "689334756947ccba540fc68672a0af3ba910bc1a",
        "merge_commit": "a11e0cbe962759decc6f823a0a6c95563dd93435",
        "files": [
          "work/NetParse-Ops-Lab/netparse/communications.py",
          "work/NetParse-Ops-Lab/netparse/service.py",
          "work/NetParse-Ops-Lab/tests/test_rtp_timestamp_evidence.py"
        ],
        "behavior": [
          "RTP per-flow timestamp_completeness is complete / partial / unavailable.",
          "A missing, non-numeric or non-finite capture timestamp is not counted as valid.",
          "An explicitly null wall_timestamp never falls back to event-order/frame-index timestamp.",
          "first_timestamp, last_timestamp and median_interarrival_ms are emitted only when every RTP packet in the flow has a usable capture timestamp.",
          "timestamp_frame_count, timestamp_available_count, timestamp_missing_count and timing_evidence_frame_count are exposed on MediaLeg.",
          "Legacy timing_metrics_status=unavailable_timestamp_missing is preserved for API compatibility."
        ],
        "tests": [
          "complete timestamps",
          "partial timestamps",
          "all timestamps unavailable",
          "non-finite timestamp rejection",
          "MediaLeg projection"
        ],
        "validation": {
          "first_head_parser_ci_run": 49061462091,
          "first_head_parser_ci_status": "FAIL — existing test expected legacy timing_metrics_status token; no product logic defect.",
          "compatibility_fix": "Preserved unavailable_timestamp_missing token while using timestamp_completeness and counters for finer distinction.",
          "final_head_parser_ci_run": 49061547288,
          "final_head_parser_ci_status": "SUCCESS",
          "final_head_project_integrity_run": 49061547310,
          "final_head_project_integrity_status": "SUCCESS",
          "main_post_merge_project_integrity_run": 49062174047,
          "main_post_merge_project_integrity_status": "SUCCESS",
          "main_post_merge_parser_ci_run": 49062174072,
          "main_post_merge_parser_ci_status": "SUCCESS",
          "main_post_merge_parser_ci_url": "https://github.com/yqh-core/netparse-ops-lab/actions/runs/49062174072"
        }
      },
      "current_subpackage": "B3-2.4: timestamp completeness, Section/interface capture quality, Finding-level completeness and RTP endpoint/PT mismatch have merged; remaining closeout is evidence-quality audit, dedicated stream-stop candidate contract and SDP m-line port/count audit.",
      "capture_scope_slice": {
        "status": "MERGED_MAIN_FULL_EXACT_HEAD_AND_MAIN_PR_CI",
        "pr": 141,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/141",
        "merge_commit": "47e3f7dee6189e269943237eb0d3ed1002ac88e6",
        "delivered": [
          "Per-PCAPNG Section/interface EPB dropcount totals and observation counts.",
          "Exact capture + Section + interface evidence projection to corresponding MediaLeg.",
          "Packet/truncation/timestamp/snaplen/direction/drop-counter/filter-presence evidence without raw filter expression or subscriber identifiers.",
          "degraded_observed for positive drop/truncation; not_proven_complete otherwise; unknown for missing scope metadata."
        ],
        "main_post_merge_parser_ci_run": 49063587774,
        "main_post_merge_parser_ci_status": "SUCCESS",
        "main_post_merge_project_integrity_run": 49063587815,
        "main_post_merge_project_integrity_status": "SUCCESS"
      },
      "finding_capture_quality_slice": {
        "status": "MERGED_MAIN_AND_EXACT_HEAD_GATES_GREEN",
        "pr": 143,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/143",
        "merge_commit": "fea0aaffecde63cb7e2bf43359d1cb283058f541",
        "exact_head": "627f05e31f2cb91a017f07c15d558bcd95aaa159",
        "parser_ci_run": 49064140692,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49064140681,
        "project_integrity_status": "SUCCESS",
        "main_post_merge_parser_ci": 49065103196,
        "main_post_merge_parser_ci_status": "SUCCESS",
        "main_post_merge_project_integrity": 49065103213,
        "main_post_merge_project_integrity_status": "SUCCESS"
      },
      "endpoint_pt_mismatch_slice": {
        "status": "MERGED_MAIN_AND_EXACT_HEAD_GATES_GREEN",
        "pr": 144,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/144",
        "merge_commit": "914fef07b77756d60880e51deb606039e5dbff82",
        "exact_head": "fb8fcf811485262c01ca2c2bcbc7c015e4842285",
        "parser_ci_run": 49064311307,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49064311229,
        "project_integrity_status": "SUCCESS",
        "knowledge_rule": "RTP-MATCH-001",
        "catalog_version": "1.7.0",
        "constraints": [
          "Endpoint mismatch requires PT compatibility with exactly one effective active SDP section and no competing/unknown payload contract.",
          "PT mismatch requires exact equality of full observed endpoint pair, SDP-permitted direction and a unique effective section.",
          "Ambiguous/multiple section, partial tuple, disallowed direction or incomplete PT map remains generic unlinked candidate.",
          "info / low confidence / DERIVED; no confirmed RTP flow/MediaLeg, network loss, playback or MOS inference."
        ]
      },
      "sdp_multiport_slice": {
        "pr": 153,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/153",
        "branch": "feat/sdp-multiport-endpoint-association-2026-12-13",
        "head": "c444c24d25303c24ceadad24c7bb0ccf9732f925",
        "base_main": "600e94a88003427ffaeeae55cb82e01297e2c945",
        "unknown_cases": [
          "rtcp-mux multiport",
          "explicit a=rtcp multiport",
          "offer-answer count mismatch",
          "odd RTP base",
          "port range overflow",
          "repeated media-level c= lines",
          "c= address suffix/list semantics"
        ],
        "exact_head_checks": {
          "project_integrity_run": 49071676006,
          "project_integrity_status": "SUCCESS",
          "parser_ci_run": 49071676020,
          "parser_ci_status": "SUCCESS",
          "python_3_10": "SUCCESS",
          "python_3_11": "SUCCESS",
          "python_3_12": "SUCCESS",
          "python_3_13": "SUCCESS",
          "tshark_5_0_0": "SUCCESS",
          "ten_mib": "SUCCESS",
          "on_demand_details": "SUCCESS",
          "hundred_mib_full": "SUCCESS",
          "hundred_mib_paging_export": "SUCCESS",
          "same_run_base_pr_ab": "SUCCESS",
          "adversarial_interval": "SUCCESS",
          "high_cardinality_reverse_shuffled": "SUCCESS"
        },
        "merge_allowed": false,
        "status": "MERGED_MAIN",
        "merge_commit": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
        "post_merge_main": {
          "parser_ci_run": 49072296716,
          "parser_ci_status": "SUCCESS",
          "project_integrity_run": 49072296683,
          "project_integrity_status": "SUCCESS"
        }
      }
    },
    "current_subpackage": "PR #228 application provider/time-basis boundary merged; next protected keyring, issuer/collector registration and Service/Dialog/SDP integration.",
    "latest_main_after_docs_sync": {
      "main_sha": "a2a276994c72322cf1299859a035a03f5668d65b",
      "pr": 120,
      "merged_at": "2026-12-12T15:40:01Z",
      "exact_head_project_integrity": 48992756892,
      "exact_head_project_integrity_status": "SUCCESS",
      "main_post_merge_project_integrity": 48992793263,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "parser_ci": "NOT_RERUN_DOCS_ONLY_CHANGE",
      "product_code_baseline": "dafa6c075a133955b22bd3d4df411be9760b73f6",
      "parser_ci_run": 48985601648,
      "parser_ci_status": "SUCCESS"
    },
    "latest_main_after_b3_2": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
    "latest_session_memo": "docs/conversations/2026-12-15_02B7_02B6合并验收_开源复核与下一阶段接续纪要.md",
    "docs_sync_latest_pr": 148,
    "docs_sync_memo": "docs/conversations/2026-12-13_B3-2_RTP方向诊断纠偏与开源社区研究交接.md",
    "docs_sync_latest_head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c",
    "docs_sync_post_merge_integrity_run": 49313339484,
    "docs_sync_post_merge_integrity_status": "SUCCESS",
    "rtp_one_way_visibility_fix": {
      "status": "MERGED_MAIN",
      "pr": 126,
      "exact_head": "47c94526688dae9001bdb97e764de36d5ffb013a",
      "merge_commit": "e7abb4f836727d9ac395e9a7e9d0f4f5a3cc2fb4",
      "rule_id": "SDP-MEDIA-001",
      "rule_version": 2,
      "behavior": "Emit one-direction RTP visibility only when one unique active effective SDP media contract permits both RTP directions and only one direction is observed in the same capture scope; valid sendonly/recvonly is not a fault.",
      "exact_head_parser_ci": 49001655126,
      "exact_head_project_integrity": 49001655127,
      "main_post_merge_parser_ci": 49002409676,
      "main_post_merge_project_integrity": 49002409591
    },
    "market_research_refresh_2026_12_13": {
      "document": "docs/research/dispatch_oss_operator_signal_refresh_2026-12-13.md",
      "merge_commit": "5c497c522d4901519ee4c6c33fbf426bc1fe07a2",
      "merged_main": true,
      "evidence_scope": "Qualitative upstream issue reports, RFC references, mature tool capabilities and operator forum cases mapped to test requirements.",
      "no_rule_maturity_promoted": true,
      "license_note": "heplify AGPL-3.0; no binary/code integrated."
    },
    "rtp_no_flow_missing_timestamp_fix": {
      "status": "MERGED_MAIN",
      "pr": 134,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/134",
      "exact_head": "c32d52783de91e6ab2c408fdf37920789487ff5f",
      "merge_commit": "ab977cbe2ab4d262a164c02b7de775d07e826019",
      "behavior": "Use _event_order_timestamp(packet, frame_order_fallback) to choose the latest effective SDP interval, so active media is evaluated on the same chronology basis as SIP/SDP correlation when capture timestamps are unavailable.",
      "regression": "Two timestamp-unavailable SIP/SDP frames establish one active media contract; no RTP produces IMS_MEDIA_RTP_NOT_OBSERVED with evidence [1,2].",
      "exact_head_parser_ci_run": 49057960360,
      "exact_head_parser_ci_status": "SUCCESS",
      "exact_head_project_integrity_run": 49057960359,
      "exact_head_project_integrity_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 49058627644,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 49058627688,
      "main_post_merge_parser_ci_status": "IN_PROGRESS_AT_DOC_SYNC"
    },
    "latest_main_after_b3_2_no_rtp_timestamp_fix": {
      "main_sha": "ab977cbe2ab4d262a164c02b7de775d07e826019",
      "product_code_pr": 134,
      "product_code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/134",
      "product_code_pr_head": "c32d52783de91e6ab2c408fdf37920789487ff5f",
      "merge_commit": "ab977cbe2ab4d262a164c02b7de775d07e826019",
      "exact_head_parser_ci_run": 49057960360,
      "exact_head_parser_ci_status": "SUCCESS",
      "exact_head_project_integrity_run": 49057960359,
      "exact_head_project_integrity_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 49058627644,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 49058627688,
      "main_post_merge_parser_ci_status": "SUCCESS",
      "python_matrix": [
        "3.10",
        "3.11",
        "3.12",
        "3.13"
      ],
      "python_results": "480 passed, 2 skipped per Python version",
      "tshark_5_0_0": "SUCCESS",
      "tcp_gates": "10 MiB full/diagnostics; on-demand details; 100 MiB full analysis; paging/export; same-run A/B; adversarial interval; high-cardinality reverse/shuffled all SUCCESS.",
      "docs_handoff_pr": 135,
      "docs_handoff_pr_head": "8827c7014c311ca69cf099b9bd8d0cbea8f0f4e5",
      "docs_handoff_merge_commit": "09017182403a9adb72b2959bb31332ebb90ccc97",
      "docs_handoff_exact_head_integrity_run": 49058907331,
      "docs_handoff_exact_head_integrity_status": "SUCCESS",
      "main_post_handoff_integrity_run": 49059141297,
      "main_post_handoff_integrity_status": "SUCCESS"
    },
    "architecture_market_review_2026_12_13": {
      "document": "docs/61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md",
      "handoff": "docs/conversations/2026-12-13_架构复核_市场对标与B3-2.4执行接续纪要.md",
      "main_base_sha": "410cccb2eeb3e7bfd544dc53af2595f11b75346a",
      "product_code_baseline": "ab977cbe2ab4d262a164c02b7de775d07e826019",
      "repo_status_at_review": "No open PRs or issues on main before this documentation branch; latest main Project Integrity 49059459457 SUCCESS.",
      "conclusion": "Retain existing L0-L6 architecture and shared evidence model; no platform rewrite.",
      "next_unique_code_slice": "B3-2.4 MediaLeg timestamp completeness, observation scope/capture completeness/evidence caps and RTP common Findings.",
      "market_review": [
        "sngrep 1.10.0 offers Media Inspector and SIP-free RTP inspection; do not clone basic SIP ladder/RTP inspector.",
        "VoIPmonitor troubleshooting stresses capture interface, RX drops, SPAN direction/VLAN, filter/snaplen, NAT/relay and SDP/RTP tuple.",
        "HOMER 11.0.391 is a security release; HEP data/query platform, not offline PCAP parser.",
        "heplify 2.1.2 is HEP capture/forwarder under AGPL-3.0; no code/binary bundling without license review.",
        "SIPp 3.8.0 is a repeatable scenario generator, not a parser/diagnoser.",
        "sngrep issues #466/#499/#505/#428/#510 are qualitative engineering signals, not frequency or root-cause evidence."
      ],
      "architecture_hotspots": [
        "Preserve strict packet/observation/Section/interface/time provenance and distinguish duplicates from retransmissions.",
        "Preserve UDP datagram, TCP byte stream and SCTP association semantics.",
        "Keep registration binding, SIP transaction, Dialog/fork, SDP revision, MediaSection, RTP MediaLeg and RTCP reporter/target distinct.",
        "Keep Severity, Confidence, Completeness and OBSERVED/DERIVED/HYPOTHESIS independent.",
        "Gradually decompose communications.py only after characterization tests; no wholesale rewrite.",
        "main API currently reports protected=false; branch-protection/required-check governance remains follow-up."
      ],
      "validation_maturity": {
        "kb_rules": 20,
        "active": 12,
        "planned": 8,
        "field_confirmed": 0,
        "production_verified": 0,
        "field_pcap_parity": "BLOCKED",
        "production_decoder": "NOT_SELECTED"
      },
      "product_state": "v0.3.1 Preview; not production-ready."
    },
    "docs_sync_exact_head_integrity_run": 49061027509,
    "docs_sync_exact_head_integrity_status": "SUCCESS",
    "latest_code_pr": 244,
    "latest_code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/237",
    "latest_code_merge_commit": "b9e0c2a8fdcff0cfe4de70a278bd19a67e0369d6",
    "latest_main_after_b3_2_4": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
    "market_research_followup_2026_12_13": {
      "sources": [
        "https://www.voipmonitor.org/doc/Sniffer_troubleshooting",
        "https://github.com/irontec/sngrep/releases/tag/v1.10.0",
        "https://github.com/irontec/sngrep/issues/331",
        "https://github.com/sipcapture/homer/issues/536",
        "https://github.com/sipcapture/homer/issues/412",
        "https://github.com/SIPp/sipp/issues/838",
        "https://github.com/SIPp/sipp/releases/tag/v3.8.0",
        "https://www.wireshark.org/docs/man-pages/tshark.html",
        "https://ostinato.org/features",
        "https://scapy.readthedocs.io/en/stable/usage.html",
        "https://github.com/appneta/tcpreplay"
      ],
      "findings": [
        "Capture arrival, NIC drops, bidirectional SPAN, VLAN, filters and snaplen precede application root-cause claims.",
        "SDP advertised tuple vs observed RTP tuple, NAT/SBC/media relay, port reuse and observation point are distinct evidence.",
        "HOMER #536: malformed RTCP HEP JSON can break QoS presentation; distinguish parser/adapter/rendering failure from absent RTCP.",
        "HOMER #412: UI may omit one RTCP direction despite underlying bidirectional records.",
        "sngrep #331: SIP signaling and RTP media may use different IP families.",
        "SIPp #838 motivates audit of SDP m-line port/number-of-ports parsing.",
        "Use sngrep as UI reference, SIPp for dialog/media generation, Ostinato for L2/L3 load, Scapy for byte fixtures, Tcpreplay only in isolated labs and TShark as decoder oracle."
      ],
      "quality": "Qualitative upstream issue/release/operator evidence only; no prevalence, market-size or rate statistics; no field/production KB promotion.",
      "merged_pr": 146,
      "merged_commit": "efbbb5ab2d8f042c0fc63b196b4dfc72c31c2445",
      "research_doc": "docs/research/dispatch_oss_operator_signal_refresh_2026-12-13.md §8"
    },
    "latest_docs_sync_pr": 239,
    "latest_docs_sync_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/230",
    "latest_docs_sync_integrity_run": 49105746734,
    "latest_docs_sync_integrity_status": "SUCCESS",
    "latest_docs_sync_post_merge_integrity_run": 49073024658,
    "latest_docs_sync_post_merge_integrity_status": "SUCCESS",
    "latest_main_after_docs_review": "5e12de1ba5d72c873dc2fa2b812a60ea67ae8060",
    "latest_main_project_integrity_run": 49346968365,
    "latest_main_project_integrity_status": "SUCCESS",
    "code_audit_2026_12_13": {
      "sdp_multiport": "Parser protocol module exposes port_count, but effective MediaContract and RTP/RTCP endpoint matching currently model only the base pair; add explicit coverage and implementation/unknown behavior.",
      "rtcp_reporter_target": "SR/RR report-block parser and reporter_ssrc/report_target_ssrc association are present with basic MediaSection/SSRC tests; B3-3 is hardening, not greenfield parser work.",
      "rtp_stream_stop": "No dedicated stream-stop Finding found; define strict evidence gates before implementation.",
      "existing_rtp_findings": [
        "no-RTP visibility",
        "SDP-direction-gated one-direction visibility",
        "unlinked candidate",
        "sequence-gap/duplicate/reorder",
        "endpoint mismatch candidate",
        "payload-type mismatch candidate"
      ],
      "communications_module": "communications.py approximately 252 KB; gradual extraction only after characterization tests.",
      "knowledge_catalog": "Main commit 5e12de1 upgrades catalog to v1.8.0 and RTP-FLOW-001 v2 with reason-specific unlinked candidate guidance; no parser semantics or validation maturity changed."
    },
    "latest_main_after_parallel_kb_update": "5e12de1ba5d72c873dc2fa2b812a60ea67ae8060",
    "latest_kb_catalog_commit": "5e12de1ba5d72c873dc2fa2b812a60ea67ae8060",
    "validation_incident_2026_12_13": {
      "source_commit": "5e12de1ba5d72c873dc2fa2b812a60ea67ae8060",
      "main_parser_ci_run": 49066393709,
      "first_pr_parser_ci_run": 49066473010,
      "second_pr_parser_ci_run": 49066634099,
      "failure_class": "knowledge-catalog metadata/version tests not synchronized with catalog 1.8.0",
      "failures": [
        {
          "count": 5,
          "kind": "catalog_version expected value",
          "old": "1.7.0",
          "new": "1.8.0",
          "fixed_in": "0deb8666aae64900d4078fcce2be850cad8a3583"
        },
        {
          "count": 1,
          "kind": "rule version inventory",
          "rule_id": "RTP-FLOW-001",
          "old_version": 1,
          "new_version": 2,
          "fixed_in": "this PR follow-up"
        }
      ],
      "tshark_oracle": "SUCCESS in first main and PR runs",
      "correction": "Update five catalog_version expectations to 1.8.0; explicitly assert RTP-FLOW-001 version 2 and exclude it from the all-other-rules-v1 assertion.",
      "verification": "PENDING latest exact-head Parser CI"
    },
    "sdp_multiport_pr153": {
      "pr": 153,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/153",
      "branch": "feat/sdp-multiport-endpoint-association-2026-12-13",
      "head": "c444c24d25303c24ceadad24c7bb0ccf9732f925",
      "base_main": "600e94a88003427ffaeeae55cb82e01297e2c945",
      "unknown_cases": [
        "rtcp-mux multiport",
        "explicit a=rtcp multiport",
        "offer-answer count mismatch",
        "odd RTP base",
        "port range overflow",
        "repeated media-level c= lines",
        "c= address suffix/list semantics"
      ],
      "exact_head_checks": {
        "project_integrity_run": 49071676006,
        "project_integrity_status": "SUCCESS",
        "parser_ci_run": 49071676020,
        "parser_ci_status": "SUCCESS",
        "python_3_10": "SUCCESS",
        "python_3_11": "SUCCESS",
        "python_3_12": "SUCCESS",
        "python_3_13": "SUCCESS",
        "tshark_5_0_0": "SUCCESS",
        "ten_mib": "SUCCESS",
        "on_demand_details": "SUCCESS",
        "hundred_mib_full": "SUCCESS",
        "hundred_mib_paging_export": "SUCCESS",
        "same_run_base_pr_ab": "SUCCESS",
        "adversarial_interval": "SUCCESS",
        "high_cardinality_reverse_shuffled": "SUCCESS"
      },
      "merge_allowed": false,
      "status": "MERGED_MAIN",
      "merge_commit": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
      "post_merge_main": {
        "parser_ci_run": 49072296716,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49072296683,
        "project_integrity_status": "SUCCESS"
      },
      "repo_latest_main": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633"
    },
    "docs_handoff_pr154": {
      "head": "579db2889c878759cd22a7a2a1082c39e6abd8db",
      "status": "MERGED_MAIN",
      "merge_commit": "f5bebcf8710dc0ae432c75b47224ebe89271a76b",
      "post_merge_integrity_run": 49071914659,
      "post_merge_integrity_status": "SUCCESS"
    },
    "docs_state_pr155": {
      "status": "MERGED_MAIN",
      "merge_commit": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "post_merge_integrity_run": 49073024658,
      "post_merge_integrity_status": "SUCCESS"
    },
    "last_session": {
      "date": "2026-12-13",
      "current_work_package": "DISPATCH-IMS-D2.4.3-B3-2 / B3-2.4 closeout",
      "main_head_at_session_start": "600e94a88003427ffaeeae55cb82e01297e2c945",
      "main_head_after_code_merge": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
      "product_code_baseline": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
      "completed_work": [
        "Re-read PROJECT_STATE, docs/README, README, docs/11, docs/48/docs/62, active code/test modules, research register, open PRs and Actions.",
        "Identified the real gap: SDP parser had m-line port_count but the effective MediaContract only associated the base RTP/RTCP endpoint pair.",
        "Implemented bounded RFC 8866 default even/odd multi-port RTP/RTCP endpoint expansion through MediaContract, RTP direction matching and RTCP/reporter evidence.",
        "Added explicit unknown handling for rtcp-mux/explicit a=rtcp, count mismatch, odd base, port overflow, duplicate media-level c= and unmodeled c= address suffix/list cases; kept RTP/RTCP candidate status explicit.",
        "Added positive tests for both RTP and RTCP endpoint pairs and negative/unknown tests; corrected a test-only RTCP projection-path assertion based on CI evidence.",
        "Merged product PR #153 at 2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14.",
        "Exact PR-head Parser CI 49071676020 and Project Integrity 49071676006 SUCCESS. Exact-head gates included Python 3.10–3.13, TShark 5.0.0, 10/100 MiB, paging/export, same-run base/PR A/B, adversarial interval and high-cardinality reverse/shuffled tests.",
        "Post-merge main Parser CI 49072296716 and Project Integrity 49072296683 SUCCESS.",
        "Merged docs-only PR #154 at f5bebcf8710dc0ae432c75b47224ebe89271a76b; its post-merge Project Integrity 49071914659 SUCCESS.",
        "Updated README, docs index, long-term control console, architecture baseline, PROJECT_STATE and dated handoff."
      ],
      "current_code_change": "PR #153 merged; SDP multi-port supported-subset association is now part of main.",
      "main_post_sync_project_integrity": "SUCCESS run 49073024658",
      "next_action": "1) Rebuild the useful reason-specific RTP unlinked-candidate work from old PR #151 on current main; do not merge its stale branch. Preserve KB v1.8.0 / 21 rules / 13 active / 8 planned, add the multiport_endpoint_association_unresolved reason, and keep all active rules synthetic-only.\n2) Test-first RTP-STOP-01: require the same capture + PCAPNG Section + interface/sensor + direction scope, active/effective SDP revision and negotiated direction, continuous capture coverage, trustworthy timestamps and a meaningful observation interval. EOF, truncation, filter/drop uncertainty, one-way visibility, VAD/silence, missing timestamps, SSRC/tuple/epoch change or sequence gaps alone must remain unknown/not-proven.\n3) Then B3-3 RTCP reporter/target hardening → B3-4 ClockEvidence cross-observation time comparability → B4 REGISTER-to-release end-to-end lifecycle → D2.5-A UDP/TCP/SCTP transport findings → D2.5-B cross-protocol KB and operator guidance.\n4) Only raise KB rule maturity after authorized sanitized field-PCAP evidence and independent verification; keep D1-A field parity BLOCKED and D1-C production decoder NOT_SELECTED until their ADR/evidence gates close.",
      "latest_session_memo": "docs/conversations/2026-12-13_SDP多端口端到端关联PR153执行交接.md",
      "main_head_at_sync": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "knowledge_catalog_version": "1.8.0",
      "knowledge_catalog_commit": "5e12de1ba5d72c873dc2fa2b812a60ea67ae8060",
      "code_pr_153": {
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/153",
        "head": "c444c24d25303c24ceadad24c7bb0ccf9732f925",
        "merge_commit": "2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14",
        "parser_ci_run": 49071676020,
        "parser_ci_status": "SUCCESS",
        "project_integrity_run": 49071676006,
        "project_integrity_status": "SUCCESS",
        "post_merge_parser_ci_run": 49072296716,
        "post_merge_parser_ci_status": "SUCCESS",
        "post_merge_project_integrity_run": 49072296683,
        "post_merge_project_integrity_status": "SUCCESS"
      },
      "docs_pr_154": {
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/154",
        "merge_commit": "f5bebcf8710dc0ae432c75b47224ebe89271a76b",
        "post_merge_integrity_run": 49071914659,
        "post_merge_integrity_status": "SUCCESS"
      },
      "main_head_after_latest_docs_sync": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "latest_repository_main": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633",
      "latest_docs_sync_pr": 155,
      "latest_docs_sync_merge_commit": "268f68d3f4e9ce34a1fc41974b1ed6216a7a8633"
    },
    "current_branch_status": "Main HEAD 76d96f5f7ae676fa61304682f5ed1e819655e2bc. PR #166 merged with exact-head and main post-merge Parser CI/Project Integrity SUCCESS. PR #170 and #172 docs/state PRs merged; latest Project Integrity 49108019619 SUCCESS. Next slice is RTCP report-block evidence location; no active product PR for that slice yet.",
    "architecture_fault_bundle_flow_2026_12_13": {
      "document": "docs/66_有线调度故障包统一分析闭环与协议实施计划_2026-12-13.md",
      "decision": "Retain L0-L6 and dual entrypoints; one shared evidence model; no platform rewrite.",
      "pipeline": [
        "L0 capture integrity and observation provenance",
        "L1 link/network and fragment facts",
        "L2 UDP datagram / TCP byte stream / SCTP association-stream-chunk",
        "L3 protocol facts",
        "L4 registration, SIP transaction/Dialog/fork, SDP revision/MediaSection, RTP MediaLeg, RTCP reporter/target",
        "L5 evidence-linked fault rules, counter-evidence and risk",
        "L6 operator timeline, plain-language next checks and expert drilldown"
      ],
      "workflow": [
        "capture/access",
        "optional DNS/NTP/DHCP",
        "transport",
        "REGISTER/auth/refresh",
        "INVITE/progress/fork/PRACK",
        "final response/ACK or CANCEL",
        "SDP negotiation",
        "RTP/RTCP",
        "in-call change",
        "BYE/release"
      ],
      "no_false_inference": [
        "not observed in capture is not proof of not sent",
        "RTP at a capture point is not proof of playback",
        "sequence gap is not automatically network loss",
        "no RR/XR does not yield receiver QoS/MOS",
        "business BYE is distinct from TCP FIN/RST and PCAP EOF"
      ],
      "implementation_order": [
        "finish PR166 CI gate",
        "B3-3 capture scope/time/report evidence",
        "B3-4 ClockEvidence",
        "B4 REGISTER-to-release",
        "D2.5-A UDP/TCP/SCTP findings",
        "D2.5-B cross-protocol KB",
        "evidence-driven ARP/IP/DNS/NTP/SNMP/DHCP and conditional protocols"
      ],
      "product_code_changed": false
    },
    "latest_docs_sync_merge_commit": "d9d77fbace520cdd4372428d6f4c8317143e6d3c",
    "docs_state_pr167": {
      "status": "MERGED_MAIN",
      "merge_commit": "d9d77fbace520cdd4372428d6f4c8317143e6d3c",
      "exact_head": "a46fed3f1185aa41dc28cbaed14f69650def0ff9",
      "project_integrity_run": 49105746734,
      "project_integrity_status": "SUCCESS"
    },
    "latest_code_pr_status": "MERGED_MAIN; exact-head Parser CI 49344280746 SUCCESS; exact-head Project Integrity 49344280728 SUCCESS; main post-merge Project Integrity 49346014722 SUCCESS; main post-merge Parser CI 49346014222 IN_PROGRESS.",
    "latest_code_parser_ci_run": 49545586981,
    "latest_code_parser_ci_status": "SUCCESS",
    "pr166_ab_retest_failure_2026_12_13": {
      "source_head": "d89eccd39b4776e7826240f9567f0e9ffbc77615",
      "initial_job": 151047826442,
      "rerun_job": 151052674960,
      "rerun_status": "FAILURE",
      "baseline_median_peak_rss_bytes": 830439424,
      "pr_median_peak_rss_bytes": 868845568,
      "regression_ratio": 0.046248,
      "report_bytes_delta": 0,
      "session_json_bytes_delta": 0,
      "semantic_parity": true,
      "elapsed_change_ratio": -0.017092,
      "changed_tcp_pipeline_paths": [
        "netparse/communications.py",
        "netparse/decoder.py"
      ],
      "classification_status": "UNRESOLVED",
      "diagnostic_head": "84caf0ab4f1feb12b661a4bb071dcd97efe07839",
      "diagnostic_scope": "tools/compare_tcp_session_facts.py only; runtime parser unchanged",
      "diagnostic_parser_ci_run": 49106548411,
      "diagnostic_parser_ci_status": "IN_PROGRESS_A_B",
      "diagnostic_project_integrity_run": 49106548355,
      "diagnostic_project_integrity_status": "SUCCESS",
      "policy": "Do not relax strict TCP RSS gate. Diagnose exact runtime source paths/hashes or isolate RTCP projection.",
      "latest_result": {
        "parser_ci_run": 49106548411,
        "project_integrity_run": 49106548355,
        "changed_tcp_pipeline_paths": [],
        "tcp_pipeline_changed": false,
        "communications_scoped_insertion_eligible": true,
        "decoder_scoped_insertion_eligible": true,
        "rss_acceptance_mode": "non_tcp_change_5_percent_rss_budget",
        "baseline_median_peak_rss_bytes": 830410752,
        "pr_median_peak_rss_bytes": 868831232,
        "rss_regression_ratio": 0.046267,
        "rss_budget_ratio": 0.05,
        "rss_acceptable": true,
        "elapsed_increase_ratio": 0.017504,
        "elapsed_budget_ratio": 0.15,
        "elapsed_acceptable": true,
        "report_bytes_delta": 0,
        "session_json_bytes_delta": 0,
        "all_property_json_deltas": 0,
        "parity_all_true": true,
        "benchmark_steps": [
          "10 MiB full vs diagnostics-only",
          "inline fields vs selected-frame on-demand",
          "100 MiB full analysis",
          "100 MiB paging/export",
          "same-run base/PR A/B",
          "adversarial TCP interval insertion complexity",
          "high-cardinality reverse/shuffled intervals"
        ],
        "overall": "SUCCESS"
      }
    },
    "docs_state_pr168": {
      "status": "MERGED_MAIN",
      "branch": "docs/postmerge-state-pr167-2026-12-13",
      "exact_head": "38cc0336e9fefb5efee3040747109609a3215671",
      "merge_commit": "e83d494a5241e18226a587c685648a300556867c",
      "project_integrity_run": 49106481779,
      "project_integrity_status": "SUCCESS",
      "merged_at": "2026-12-13T11:55:57Z"
    },
    "main_head_before_pr169": "e83d494a5241e18226a587c685648a300556867c",
    "last_docs_sync_merge_commit": "ee66278b61a6769c408b697917431bd20e422471",
    "latest_code_project_integrity_run": 49545586994,
    "latest_code_project_integrity_status": "SUCCESS",
    "architecture_reuse_decision_2026_12_13": {
      "d2_4_1": "CaptureContext/ClockEvidence contract and compatibility integration already merged",
      "d2_4_2": "Independent raw observation timelines already merged, per capture/PCAPNG Section/interface",
      "b3_4": "Reuse D2.4.1/.2; only complete RTCP/report-time evidence and cross-observation candidate/NOT_COMPARABLE integration. Do not rebuild ClockEvidence or timeline DTOs.",
      "references": [
        "docs/50_D2.4_Multi_Observation与Clock_Evidence设计与实施计划.md",
        "docs/51_D2.4.2_Independent_Observation_Timeline_实施设计.md",
        "docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md"
      ]
    },
    "docs_state_pr170": {
      "status": "MERGED_MAIN",
      "branch": "docs/sync-final-status-architecture-correction-2026-12-13",
      "exact_head": "fda17ddbc456210b1c12ffe5ba6ca59ecd72a5c6",
      "merge_commit": "ee66278b61a6769c408b697917431bd20e422471",
      "project_integrity_pr_run": 49107251619,
      "project_integrity_pr_status": "SUCCESS",
      "project_integrity_main_run": 49107332537,
      "project_integrity_main_status": "SUCCESS"
    },
    "main_head_before_pr171": "ee66278b61a6769c408b697917431bd20e422471",
    "latest_main_parser_ci_run": 49346014222,
    "latest_main_parser_ci_status": "SUCCESS",
    "latest_code_validation": {
      "exact_head_parser_ci": 49106548411,
      "exact_head_project_integrity": 49106548355,
      "main_post_merge_parser_ci": 49107268375,
      "main_post_merge_project_integrity": 49107268405,
      "overall": "SUCCESS"
    },
    "next_implementation_scope": {
      "id": "DISPATCH-IMS-D2.4.3-B3-3-RTCP-EVIDENCE-SCOPE",
      "title": "RTCP report-block evidence location",
      "current_gap": "Each SR/RR report-block evidence object has frame, timestamp availability, reporter/peer tuple and report byte offsets; parent analysis has observation_scope/capture_completeness, but each item lacks a direct stable capture/Section/interface source location.",
      "implementation": "Add one compact canonical source location per report block binding capture ID, PCAPNG Section/interface, frame, UDP tuple, RTCP packet/subpacket offset/length, report-block index/offset/length and absolute frame byte span when available. Preserve raw capture timestamp and timestamp_available. Reuse existing parent scope/completeness and D2.4.1/.2 clock/timeline contracts. Avoid repeating large context in multiple filtered arrays.",
      "required_tests": [
        "single-scope and multi-scope PCAPNG with same interface IDs across Sections",
        "multiple uploaded captures with repeated frame indices",
        "missing/partial timestamp; frame-order fallback never presented as wall-clock time",
        "RTCP compound truncation/unknown member preserves bounded source byte spans",
        "SDP-linked, unlinked and ambiguous reporter/target relations",
        "ClockEvidence absent, unknown, incompatible time scale, outside validity and verified-with-uncertainty cases",
        "bounded output growth, paging/export, Python 3.10-3.13 and fixed TShark 5.0.0 oracle"
      ],
      "no_false_inference": [
        "do not merge captures/Sections by SSRC, tuple or timestamp proximity alone",
        "do not equate RTCP SR NTP time or RR LSR/DLSR with capture wall clock",
        "do not infer RTT/MOS/QoS without all required protocol/time/endpoint evidence",
        "do not rebuild D2.4.1 ClockEvidence or D2.4.2 independent timelines"
      ],
      "tracking": "GitHub Issues disabled (API 410); work is tracked through docs/66, PROJECT_STATE and PR workflow."
    },
    "latest_repository_main": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "latest_repository_main_source": "PR #172 merge",
    "latest_repository_main_project_integrity_run": 49108019619,
    "latest_repository_main_project_integrity_status": "SUCCESS",
    "main_head_before_pr173": "76d96f5f7ae676fa61304682f5ed1e819655e2bc",
    "docs_state_pr172": {
      "status": "MERGED_MAIN",
      "branch": "docs/finalize-rtcp-provenance-handoff-2026-12-13",
      "exact_head": "408efe3d046505192c891318f911ba81582f4117",
      "merge_commit": "76d96f5f7ae676fa61304682f5ed1e819655e2bc",
      "project_integrity_pr_run": 49107955883,
      "project_integrity_pr_status": "SUCCESS",
      "project_integrity_main_run": 49108019619,
      "project_integrity_main_status": "SUCCESS"
    },
    "protocol_plan_calibration_2026_12_13": {
      "document": "docs/68_有线调度通信运维全局需求复核与协议执行路线校准_2026-12-13.md",
      "handoff": "docs/conversations/2026-12-13_全局需求复核与协议计划校准接续纪要.md",
      "review_base_main": "ad61456610e75b8696625eec01d4e93428892ed6",
      "latest_main_after_code_merge": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
      "main_post_merge_validation": {
        "parser_ci": {
          "run": 49110126196,
          "status": "IN_PROGRESS_AT_LAST_QUERY"
        },
        "project_integrity": {
          "run": 49110126259,
          "status": "SUCCESS"
        }
      },
      "architecture_decision": "Retain L0-L6 and dual entrypoints; shared protocol facts, findings and evidence; no platform rewrite.",
      "execution_order": [
        "B3-3 RTCP report-block evidence location post-merge closeout",
        "B3-4 ClockEvidence and cross-observation RTCP integration",
        "D2.5-A UDP/TCP/SCTP transport Findings",
        "B4 REGISTER-to-release lifecycle",
        "D2.5-B cross-protocol knowledge base",
        "P2 evidence-driven auxiliary protocols and operator UI"
      ],
      "order_change_reason": "D2.5-A precedes B4 so the lifecycle state machine consumes explicit transport findings instead of misattributing transport issues to SIP or endpoint service.",
      "market_research_files": [
        "docs/research/dispatch_oss_operator_signal_refresh_2026-12-13.md",
        "docs/research/dispatch_market_signal_refresh_2026-12-12.md",
        "docs/research/dispatch_github_issue_signal_refresh_2026-12-12.md"
      ],
      "evidence_boundary": "Public issues, TODOs and operator anecdotes are qualitative engineering signals, not market-share or failure-rate statistics and not proof of the target deployment's root cause.",
      "knowledge_catalog": {
        "version": "1.8.0",
        "total": 21,
        "active": 13,
        "planned": 8,
        "field_confirmed": 0,
        "production_verified": 0,
        "active_validation": "synthetic_regression_only"
      },
      "product_state": "v0.3.1 local Preview; not production-ready",
      "current_code_pr": {
        "number": 177,
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/177",
        "head": "7a3fe04d2a556ed0e45c3014d7a9c4dadd8396df",
        "merge_commit": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
        "status": "MERGED_MAIN",
        "parser_ci_exact_head": {
          "run": 49109146633,
          "status": "SUCCESS"
        },
        "project_integrity_exact_head": {
          "run": 49109146722,
          "status": "SUCCESS"
        },
        "parser_ci_main": {
          "run": 49110126196,
          "status": "IN_PROGRESS_AT_LAST_QUERY"
        },
        "project_integrity_main": {
          "run": 49110126259,
          "status": "SUCCESS"
        }
      }
    },
    "d2_4_3_b3_3": {
      "status": "COMPLETED_MERGED_MAIN_ALL_GATES_GREEN",
      "pr": 177,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/177",
      "head": "7a3fe04d2a556ed0e45c3014d7a9c4dadd8396df",
      "merge_commit": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
      "parser_ci_exact_head": {
        "run": 49109146633,
        "status": "SUCCESS"
      },
      "project_integrity_exact_head": {
        "run": 49109146722,
        "status": "SUCCESS"
      },
      "parser_ci_main": {
        "run": 49110126196,
        "status": "SUCCESS"
      },
      "project_integrity_main": {
        "run": 49110126259,
        "status": "SUCCESS"
      },
      "delivered": [
        "UDP payload frame offset provenance",
        "canonical capture-scoped evidence location per surfaced SR/RR report block",
        "compact opaque report-row evidence references",
        "tests for frame/file spans, capture/Section/interface isolation, repeated frame identity, missing timestamp/file offset and invalid spans"
      ]
    },
    "d2_4_3_b3_4": {
      "status": "MERGED_TO_MAIN",
      "pr": 188,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/188",
      "exact_head": "050faf9add6d3f4838e769ea6d6445fb10152909",
      "merge_commit": "db07c168c4124c4743d8c611c5f50601d6c4117c",
      "parser_ci_run": 49120256118,
      "parser_ci_status": "SUCCESS",
      "project_integrity_run": 49120256067,
      "project_integrity_status": "SUCCESS",
      "main_post_merge_project_integrity_run": 49121883324,
      "main_post_merge_project_integrity_status": "SUCCESS",
      "main_post_merge_parser_ci_run": 49121883329,
      "main_post_merge_parser_ci_status": "IN_PROGRESS_AT_LAST_SYNC",
      "delivered": "Opt-in evidence-bound RTCP SR/RR report-block cross-observation candidates; complete report identity, dual source locations, duplicate ambiguity preserved; ClockEvidence time comparability separate; unknown precision/invalid or incompatible clocks remain NOT_COMPARABLE.",
      "non_goals": [
        "No clock drift model",
        "No one-way delay inference",
        "No packet loss inference",
        "No RTCP jitter-to-ms conversion",
        "No MOS inference",
        "No production decoder selection"
      ]
    },
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "global_architecture_review_2026_12_13": {
      "as_of": "2026-12-13",
      "main_head_at_session_start": "ea0654393d7433641dcde1920e953257b995700b",
      "latest_product_code_merge": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
      "product_code_pr": 177,
      "parser_ci_run": 49110126196,
      "parser_ci_status": "SUCCESS",
      "parser_ci_applies_to": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
      "project_integrity_run": 49111100697,
      "project_integrity_status": "SUCCESS",
      "project_integrity_applies_to": "ea0654393d7433641dcde1920e953257b995700b",
      "next_work_package": "DISPATCH-IMS-D2.4.3-B3-4",
      "implementation_status": "READY_NEXT; contract audited, code not yet started",
      "closed_superseded_pr": {
        "number": 180,
        "merged": false,
        "reason": "PR #177 already supplies canonical RTCP source locations; PR #180's additional report-row offset projection is not consumed by the canonical builder; branch was 55 commits behind main."
      },
      "knowledge_base": {
        "version": "1.8.0",
        "total_rules": 21,
        "active": 13,
        "planned": 8,
        "field_confirmed": 0,
        "production_verified": 0,
        "active_maturity": "synthetic_regression_only"
      },
      "production_gates": {
        "field_pcap_parity": "BLOCKED",
        "production_decoder": "NOT_SELECTED",
        "product_version": "0.3.1 local Preview"
      },
      "clock_model": {
        "existing": "fixed offset + uncertainty + reference clock + time scale + evidence refs + bounded validity window",
        "drift_model": "NOT_IMPLEMENTED",
        "policy": "do not infer or extrapolate drift"
      }
    },
    "latest_repository_main_at_session_start": "ea0654393d7433641dcde1920e953257b995700b",
    "latest_project_integrity_run": 49310312613,
    "latest_project_integrity_status": "SUCCESS on PR #228 exact head.",
    "latest_parser_ci_run": 49110126196,
    "latest_parser_ci_status": "SUCCESS_ON_PRODUCT_CODE_BASELINE_F633DAA; not rerun by documentation-only PR #186",
    "a0_inventory_2026_12_13": {
      "status": "COMPLETE_REVIEWED_FROM_LIVE_MAIN",
      "baseline_main": "0e5c504e0f7204358a131656cd1189df94c05a13",
      "source_files": {
        "netparse/decoder.py": "ef94e111208feb90f09f2ab3fe069613a0f24900",
        "netparse/protocols/tcp.py": "402c49dc1adbf862adacc049d3800b1ca2d1c3f8",
        "netparse/sessions.py": "ea92e4fc408273177f044e13d66bfdff28696987",
        "netparse/stream.py": "4ba7f416a92d690891c7c14386c817348ee72021",
        "netparse/triage.py": "d47e01fcd788ad55fd8c4e4a3ba9111298cf188f",
        "netparse/protocols/sctp.py": "170711b46f371dfc26c44a981e68aada294de3cb",
        "netparse/communications.py": "cc54c3dffbe4e5d7855cc2127425c42fb353e10a",
        "netparse/capture_observation.py": "32e0a11b66c428eda2806b49ce2c38a3d85166d6",
        "netparse/service.py": "fe9c66b37478cbcd784d9b65846494b932a93209",
        "netparse/models.py": "dfca34c83c39aa91b84ee80eeeade6e6b627242e",
        "tests/test_ims_protocols.py": "2a1f1db958fe33df0ff6525e9292a483d9eb10a5"
      },
      "findings": [
        "TCP parsing/session/reassembly is already mature enough for adapter; do not recreate.",
        "Service has Section/interface scoped capture-quality helper, but that capture-quality projection currently annotates communication diagnostics rather than TCP session findings.",
        "TCP findings retain legacy code/title/detail/recommendation/packet_indices and triage metadata; unified transport_finding contract is not projected yet.",
        "Technical alert info/warning/error cannot stand in for business impact P0-P3; uncorrelated L2 transport findings must have business_severity UNKNOWN.",
        "SIP/TCP framing and stream-gap boundaries already have synthetic regression in test_ims_protocols.py; A1 needs schema/compatibility/scope/completeness/bounds/privacy tests."
      ],
      "next_slice": "D2.5-A1 TCP compact transport_finding projection over existing sessions/stream/triage; preserve legacy finding and attach per-session scope-matched capture completeness."
    },
    "a2_acceptance_2026_12_14": {
      "pr": 197,
      "head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c",
      "merge": "ffb70f6af69dd7bac857a786d9d5432378838714",
      "parser_ci_run": 49131738940,
      "parser_ci_status": "SUCCESS",
      "project_integrity_run": 49131738970,
      "project_integrity_status": "SUCCESS",
      "python_versions": [
        "3.10",
        "3.11",
        "3.12",
        "3.13"
      ],
      "tshark_version": "5.0.0",
      "gate_jobs": [
        "Python 3.10–3.13",
        "TShark 5.0.0",
        "10 MiB benchmark/A-B",
        "100 MiB full",
        "paging/export",
        "adversarial interval",
        "high-cardinality"
      ],
      "benchmark_10_mib": {
        "baseline_median_rss_bytes": 831297536,
        "head_median_rss_bytes": 870031360,
        "rss_increase_ratio": 0.046594,
        "rss_budget_ratio": 0.05,
        "rss_acceptance_mode": "non_tcp_change_5_percent_rss_budget",
        "elapsed_baseline_seconds": 32.745688,
        "elapsed_head_seconds": 32.386607,
        "elapsed_increase_ratio": -0.010966,
        "report_bytes_delta": 0,
        "unexplained_report_bytes_delta": 0,
        "semantic_parity": true,
        "accepted": true,
        "note": "5% non-TCP budget applies only when both complete reviewed UTF-8 source-file SHA-256 pairs match exactly; global thresholds were not widened."
      },
      "required_main_post_merge": {
        "project_integrity_run": 49132906736,
        "project_integrity_status": "SUCCESS",
        "parser_ci_run": 49132906769,
        "parser_ci_status": "IN_PROGRESS_AT_SESSION_CHECK"
      }
    },
    "latest_code_commit_with_test_fix": "b2914fd0269ded0581a2437305ce23887720ff00",
    "a3_work_package_2026_12_14": {
      "pr": 203,
      "branch": "feat/dispatch-d2-5-a3-sctp-findings-2026-12-14",
      "base_main": "ee507ae81b148b98705f2791ecc5c4d136e4026d",
      "code_commit_after_initial_fixes": "b2914fd0269ded0581a2437305ce23887720ff00",
      "scope": [
        "Project SCTP INIT/INIT ACK, ABORT/SHUTDOWN, SACK gap blocks, DATA fragments, I-DATA unsupported, malformed/unknown chunks and decoder diagnostics into transport-finding.v1.",
        "Project association-level TSN conflicts, incomplete user messages, orphan fragments, ambiguous interleaving and resource limits as DERIVED Findings.",
        "Integrate Findings in packet inline output, on-demand summaries and Section/interface-scoped communication analysis.",
        "Bound evidence to 16 frames per Finding; do not copy SCTP user_data, payload bytes or Diameter AVPs.",
        "Reuse existing SCTP decoder and classic DATA/TSN reassembly; no new runtime dependencies."
      ],
      "initial_project_integrity": {
        "run": 49134011758,
        "status": "SUCCESS_ON_PRE_FIX_HEAD_9060EE3"
      },
      "initial_parser_ci": {
        "run": 49134011696,
        "status": "FAILURE_ON_PRE_FIX_HEAD_9060EE3",
        "reason": "Two test assertions expected interface_id=0 for classic PCAP although classic PCAP has no interface ID; product correctly preserves None."
      },
      "fixed_test_contract": "Classic PCAP interface_id=None; PCAPNG preserves exact interface scope and is covered by multi-section/interface test.",
      "exact_head_ci_status": "PENDING_AFTER_TEST_FIX",
      "next_order": "A3 complete/merge/main post-merge gates -> A4 shared transport Finding consumer API -> B4 REGISTER-to-release -> D2.5-B common faults KB."
    },
    "trust_key_boundary_2026_12_14": {
      "branch": "feat/dispatch-rtp-trust-keyring-separation-2026-12-14",
      "base_main": "606b6cf408751cf3b9d4ceab29ff8740713960e0",
      "final_head": "cf1fe7c5cf9c0299e72bb46443aa44ebc66393af",
      "merge_commit": "5ba20af1cd3764309d93181f4366cd6860bcef7c",
      "pr": 232,
      "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/232",
      "status": "MERGED_MAIN_ALL_EXACT_HEAD_GATES_GREEN",
      "parser_ci_exact_head": {
        "run": 49329432849,
        "status": "SUCCESS"
      },
      "project_integrity_exact_head": {
        "run": 49329432916,
        "status": "SUCCESS"
      },
      "parser_ci_main": {
        "run": 49331232123,
        "status": "SUCCESS"
      },
      "project_integrity_main": {
        "run": 49331232088,
        "status": "SUCCESS"
      },
      "implementation": [
        "Signed records no longer contain trusted_keys",
        "Independent RtpStopTrustKeyResolver",
        "Purpose/issuer/key ID exact resolution",
        "not-before/not-after and active/revoked checks",
        "Rotation/revocation by immutable snapshot replacement",
        "Keyring object itself cannot be reassigned/deleted; mapping content is read-only",
        "Provider/resolver failures fail closed; secrets and backend error details are redacted"
      ],
      "tests_added": [
        "Positive signed-record verification with independent keyring",
        "Purpose mismatch, expiry/future/revocation and rotation",
        "Weak/duplicate key rejection",
        "Missing resolver fail-closed and backend exception redaction",
        "Provider cannot supply trusted_keys",
        "Keyring attribute/mapping mutation, reassignment and deletion blocked"
      ],
      "exact_head_validation": {
        "python_matrix": "Python 3.10–3.13 each 633 passed, 2 skipped",
        "tshark_5_0_0": "IMS/D1-B/LinkType-PCAPNG/IPv4-IPv6 fragment fixtures SUCCESS",
        "tcp_benchmarks": "10 MiB full-vs-diagnostics and inline-vs-on-demand; 100 MiB full; paging/export; same-run A/B; adversarial interval; 64k high-cardinality reverse/shuffled all SUCCESS"
      },
      "production_boundary": "In-memory bootstrap keyring is not persistent Vault/KMS. Production Service wiring, collector registry/attestation, trusted clock and exact Dialog/SDP integration remain undone. RTP-stop stays not_assessed.",
      "exact_head": "cf1fe7c5cf9c0299e72bb46443aa44ebc66393af"
    },
    "docs_sync_2026_12_15": {
      "pr": 233,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/233",
      "exact_head": "67284653e6d8faf9c1cf85d9f6c0f4b70fc3bdcf",
      "merge_commit": "cd6f64b9b7319bae6279eae0993c7168989e2162",
      "exact_head_project_integrity": {
        "run": 49332418635,
        "status": "SUCCESS"
      },
      "main_post_merge_project_integrity": {
        "run": 49332575462,
        "status": "SUCCESS"
      }
    },
    "market_research_refresh_2026_12_15": {
      "document": "docs/research/dispatch_oss_market_signal_refresh_2026-12-15.md",
      "baseline_document": "docs/81_有线调度通信运维故障归因架构与实施基线_2026-12-15.md",
      "issue_api": "DISABLED_HTTP_410",
      "evidence_boundary": "Qualitative issue/forum signals, not market frequency or target field root cause.",
      "next_phase": "D2.5-B1 after Stage 02B closes"
    },
    "rtp_secret_source_02b2_2026_12_15": {
      "branch": "feat/rtp-secret-source-allowlist-2026-12-15",
      "base_main": "5ca948830ecbfa6d743f94d0503af0b88ba84e56",
      "final_head": "66391a417b71f718a9cb584af1035df1cba95686",
      "pr": 235,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/235",
      "merge_commit": "0ac2dff04d91cd13ae1883157d2fbb2be29d1671",
      "status": "MERGED_MAIN_EXACT_HEAD_AND_POST_MERGE_GATES_GREEN",
      "parser_ci_exact_head": {
        "run": 49335132445,
        "status": "SUCCESS"
      },
      "project_integrity_exact_head": {
        "run": 49335132637,
        "status": "SUCCESS"
      },
      "parser_ci_main": {
        "run": 49337265962,
        "status": "SUCCESS"
      },
      "project_integrity_main": {
        "run": 49337266080,
        "status": "SUCCESS"
      },
      "python_matrix": "Python 3.10–3.13 each 640 passed, 2 skipped",
      "validation": {
        "tshark_5_0_0": "IMS/D1-B/LinkType-PCAPNG/IPv4-IPv6 fragment suites SUCCESS",
        "tcp_suite": "10 MiB full-vs-diagnostics + inline/on-demand; 100 MiB full; paging/export; same-run A/B; adversarial interval; 64k high-cardinality reverse/shuffled all SUCCESS",
        "same_run_ab": {
          "baseline_peak_rss_bytes": 836831232,
          "pr_peak_rss_bytes": 830447616,
          "rss_reduction_ratio": 0.007628,
          "baseline_elapsed_seconds": 24.691781,
          "pr_elapsed_seconds": 24.579178,
          "elapsed_improvement_ratio": 0.00456,
          "report_bytes": 98183650,
          "report_bytes_delta": 0,
          "all_parity": true
        }
      },
      "implementation": [
        "Trusted bootstrap binding maps exact record_type/issuer_id/key_id to secret_reference",
        "Host-injected platform-neutral RtpStopSecretSource Protocol; no vendor SDK",
        "Allowlisted resolver validates exact purpose/issuer/key ID, active/revoked and validity before read",
        "Unknown/cross-purpose/revoked/future/expired do not trigger source reads",
        "No key cache; accepted bytes 32–4096",
        "Backend errors sanitized; snapshot sealed",
        "Signed envelopes do not contain secret_reference"
      ],
      "production_boundary": "No vendor KMS/Vault host adapter, workload identity or audit integration; no collector attestation or trusted CaptureObservation/Service wiring. RTP-stop remains not_assessed."
    },
    "collector_registry_02b3_2026_12_15": {
      "pr": 237,
      "merge_commit": "f3eecc177aaaca978bc82df629de2e4f2c63c6cb",
      "exact_head_parser_ci": {
        "run": 49344280746,
        "status": "SUCCESS"
      },
      "exact_head_project_integrity": {
        "run": 49344280728,
        "status": "SUCCESS"
      },
      "main_post_merge_parser_ci": {
        "run": 49346014222,
        "status": "IN_PROGRESS"
      },
      "main_post_merge_project_integrity": {
        "run": 49346014722,
        "status": "SUCCESS"
      },
      "python_matrix": "Python 3.10–3.13 each 658 passed / 2 skipped",
      "same_run_ab": {
        "baseline_rss_bytes": 831776768,
        "head_rss_bytes": 830398464,
        "rss_reduction_bytes": 1378304,
        "rss_reduction_ratio": 0.001657,
        "elapsed_increase_seconds": 0.063341,
        "elapsed_increase_ratio": 0.002984,
        "report_bytes_delta": 0,
        "all_parity": true
      },
      "runtime_wiring": "NOT_CONNECTED_TO_PRODUCTION_SERVICE_OR_NOC",
      "rtp_stop_status": "not_assessed",
      "next_design_doc": "docs/84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md"
    },
    "latest_docs_sync_merge": "ac5a750ca2a9a761301b13bb1cdacb536b799799",
    "dispatch_02b5_2026_12_15": {
      "status": "MERGED_MAIN_CI_GREEN",
      "pr": 242,
      "merge_commit": "42d4ed1036378e3011af3fceab0048d8a0cab103",
      "pr_head": "305ae44c7c48403a385f6388458f982f4c5f3c9c",
      "exact_head_parser_ci_run": 49475814355,
      "exact_head_project_integrity_run": 49475814310,
      "main_parser_ci_run": 49477144495,
      "main_project_integrity_run": 49477144580
    },
    "dispatch_02b6_contract": {
      "status": "READY",
      "document": "docs/86_有线调度通信运维全局架构校准与02B6执行计划_2026-12-15.md",
      "scope": "Fail-closed projection into transport-finding.v1; only candidate creates a local LOW-confidence DERIVED/candidate Finding; no external alert delivery.",
      "next": "Audit live consumers and goldens, implement smallest compatible projection, add privacy/negative/positive tests and run existing gates."
    },
    "docs_sync_initial_head": "8ad6d1241cd2038ef339227d6df3d9e4a8122b10"
  },
  "product_strategy_status": "Current product hypothesis: local-first evidence-driven wired-dispatch communications troubleshooting. Differentiator is cross-layer business lifecycle + capture quality + evidence-bound next checks, not decoder breadth. v0.3.1 local Preview; KB v1.8.0 21 rules with 13 active synthetic-only; field-confirmed=0, production-verified=0; authorized field parity D1-A BLOCKED; production decoder D1-C NOT_SELECTED. See docs/76.",
  "latest_repository_main": "11cbcf00456cfd89439f50be6f8c0283b00c4456",
  "main_head_at_sync": "11cbcf00456cfd89439f50be6f8c0283b00c4456",
  "latest_code_pr": 277,
  "latest_code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/277",
  "latest_code_head": "02c6d11650bd214db6c6cbdc9b7b32b8e4c1af5a",
  "latest_code_branch": "fix/ui-rtp-finding-cap-disclosure-2026-12-18",
  "latest_code_pr_status": "OPEN_EXACT_HEAD_PYTHON_MATRIX_TSHARK_PROJECT_INTEGRITY_GREEN_TCP_BENCHMARK_PENDING",
  "latest_sync_status": "PR #274 backend projection-cap accounting merged at 11cbcf0 after exact-head Python 3.10-3.13, TShark 5.0.0, Project Integrity and all TCP 10/100 MiB, paging/export, A/B, adversarial/high-cardinality benchmarks passed. Post-merge main Parser CI and Project Integrity are running. PR #277 UI consumes the metadata; exact head 02c6d116 has Python 3.10-3.13, TShark 5.0.0 and Project Integrity green; TCP benchmark queued/in progress. PR #277 base refreshed to main at 11cbcf0.",
  "rtcp_report_block_evidence_location_2026_12_13": {
    "branch": "feat/rtcp-report-block-evidence-locations-2026-12-13",
    "pr": 177,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/177",
    "exact_head": "7a3fe04d2a556ed0e45c3014d7a9c4dadd8396df",
    "base_main": "ad61456610e75b8696625eec01d4e93428892ed6",
    "commits": [
      "a7931cea431bd8cd437bf9f629da640efe8bdde3",
      "4a2ff421727a7a974f4e05426bd4ff5110192096",
      "231230092f2f677155eb1bf0d15d243fd7eba944",
      "93bf7071eb56cdad274060edd0c7d7f3d40852df",
      "7a3fe04d2a556ed0e45c3014d7a9c4dadd8396df"
    ],
    "files": [
      "work/NetParse-Ops-Lab/netparse/decoder.py",
      "work/NetParse-Ops-Lab/netparse/service.py",
      "work/NetParse-Ops-Lab/tests/test_rtcp_evidence_locations.py"
    ],
    "behavior": [
      "Store UDP payload start offset relative to captured frame in RTCP parser evidence.",
      "Create one canonical compact rtcp_evidence_locations catalog entry per surfaced SR/RR report block.",
      "Attach evidence_location_id and status to projected rows; do not duplicate large locations across arrays.",
      "Bind capture ID, PCAPNG Section/interface, frame/captured length, UDP endpoints, RTCP subpacket range, report-block index/range, frame byte span, optional capture-file byte span and raw timestamp availability.",
      "Reuse parent observation_scope/capture_completeness; no new ClockEvidence/timeline model.",
      "No frame-order-to-wall-clock conversion, no cross-capture/Section/interface inference, no RTT/MOS/QoS claims."
    ],
    "tests": [
      "Exact frame and capture-file byte ranges with UDP endpoints.",
      "Same frame index across distinct capture IDs yields separate location IDs.",
      "Distinct PCAPNG Sections/interfaces remain separate.",
      "Missing data_offset omits capture-file span rather than inventing it.",
      "Missing capture timestamp remains explicitly unavailable/null.",
      "Invalid byte spans do not create locations.",
      "Duplicate frame identities within one observation scope are rejected as ambiguous."
    ],
    "validation": {
      "parser_ci_exact_head": {
        "run": 49109146633,
        "status": "SUCCESS"
      },
      "project_integrity_exact_head": {
        "run": 49109146722,
        "status": "SUCCESS"
      },
      "parser_ci_main": {
        "run": 49110126196,
        "status": "SUCCESS"
      },
      "project_integrity_main": {
        "run": 49110126259,
        "status": "SUCCESS"
      }
    },
    "next_action": "Start B3-4: reuse D2.4.1 CaptureContext/ClockEvidence and D2.4.2 independent observation timelines to gate RTCP cross-observation comparability. Keep NOT_COMPARABLE when clocks are missing, invalid, or incompatible; do not infer delay/jitter/loss from frame order or SR/RR fields without valid evidence. Acceptance: positive/negative/unknown/wrong-scope/missing-clock cases, capture/Section/interface isolation, time offset/drift evidence, bounded findings, fixed TShark 5.0.0 oracle where applicable, Python 3.10–3.13, Project Integrity, and existing TCP 10/100 MiB/paging/export/A-B/adversarial/high-cardinality gates. After B3-4: D2.5-A UDP/TCP/SCTP transport Findings → B4 REGISTER-to-release lifecycle → D2.5-B cross-protocol KB. See docs/68.",
    "status": "MERGED_MAIN_ALL_GATES_GREEN",
    "merge_commit": "f633daa4f4735866e04007e0c25f8afe8f0fad41"
  },
  "latest_sync_branch": "docs/02b2-final-status-handoff-2026-12-15",
  "global_architecture_review_2026_12_13": {
    "as_of": "2026-12-13",
    "main_head_at_session_start": "ea0654393d7433641dcde1920e953257b995700b",
    "latest_product_code_merge": "8be08106904645a9f3c89bb21bf5f3eb001c3e82",
    "product_code_pr": 194,
    "parser_ci_run": 49110126196,
    "parser_ci_status": "SUCCESS",
    "parser_ci_applies_to": "f633daa4f4735866e04007e0c25f8afe8f0fad41",
    "project_integrity_run": 49111100697,
    "project_integrity_status": "SUCCESS",
    "project_integrity_applies_to": "ea0654393d7433641dcde1920e953257b995700b",
    "next_work_package": "DISPATCH-IMS-D2.5-A2",
    "implementation_status": "A0/A1 accepted and merged; A2 UDP adapter implemented in PR #197, functional CI green; performance/A-B/adversarial/high-cardinality pending.",
    "closed_superseded_pr": {
      "number": 180,
      "merged": false,
      "reason": "PR #177 already supplies canonical RTCP source locations; PR #180's additional report-row offset projection is not consumed by the canonical builder; branch was 55 commits behind main."
    },
    "knowledge_base": {
      "version": "1.8.0",
      "total_rules": 21,
      "active": 13,
      "planned": 8,
      "field_confirmed": 0,
      "production_verified": 0,
      "active_maturity": "synthetic_regression_only"
    },
    "production_gates": {
      "field_pcap_parity": "BLOCKED",
      "production_decoder": "NOT_SELECTED",
      "product_version": "0.3.1 local Preview"
    },
    "clock_model": {
      "existing": "fixed offset + uncertainty + reference clock + time scale + evidence refs + bounded validity window",
      "drift_model": "NOT_IMPLEMENTED",
      "policy": "do not infer or extrapolate drift"
    },
    "docs_sync_pr": 186,
    "docs_sync_head": "977dd3caabcd8f84bed32355d7955f32b3f66950",
    "docs_sync_status": "MERGED",
    "docs_sync_merge_sha": "7e51970ef33d5aa1ec591a1f90807a54364a0f83",
    "exact_head_project_integrity_run": 49114031286,
    "post_merge_project_integrity_run": 49114081281,
    "post_merge_project_integrity_status": "SUCCESS",
    "parser_ci_note": "Parser CI run 49110126196 passed on product code SHA f633daa4; PR #186 is docs/state-only, so it did not rerun Parser CI.",
    "b3_4_merge_commit": "db07c168c4124c4743d8c611c5f50601d6c4117c",
    "b3_4_exact_head": "050faf9add6d3f4838e769ea6d6445fb10152909",
    "b3_4_parser_ci_run": 49120256118,
    "b3_4_project_integrity_run": 49120256067,
    "main_post_merge_project_integrity_run": 49125627543,
    "main_post_merge_parser_ci_run": 49125627559,
    "main_post_merge_parser_ci_status": "SUCCESS",
    "latest_product_code_head": "f22a7b86e2ac8031cee90c8827283f20c66799bf",
    "latest_product_code_parser_ci_run": 49124615403,
    "latest_product_code_project_integrity_run": 49124615446,
    "main_post_merge_project_integrity_status": "SUCCESS",
    "current_code_pr": {
      "number": 197,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/197",
      "head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c",
      "branch": "feat/dispatch-d2-5-a2-udp-findings-2026-12-13",
      "status": "OPEN",
      "parser_ci_run": 49131738940,
      "parser_ci_status": "IN_PROGRESS",
      "project_integrity_run": 49131738970,
      "project_integrity_status": "SUCCESS"
    }
  },
  "latest_sync_pr_number": 236,
  "latest_sync_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/236",
  "latest_sync_commit": "67284653e6d8faf9c1cf85d9f6c0f4b70fc3bdcf",
  "latest_sync_exact_head": "654d41c74a58ada667778b3d1fac1b9a419be027",
  "latest_sync_merge_commit": "cd6f64b9b7319bae6279eae0993c7168989e2162",
  "latest_sync_exact_head_project_integrity_run": 49332418635,
  "latest_sync_post_merge_project_integrity_run": 49332575462,
  "latest_sync_post_merge_project_integrity_status": "SUCCESS",
  "session_state_sync_2026_12_13": {
    "pr": 187,
    "url": "https://github.com/yqh-core/netparse-ops-lab/pull/187",
    "branch": "docs/postmerge-sync-pr186-2026-12-13",
    "base_main": "7e51970ef33d5aa1ec591a1f90807a54364a0f83",
    "status": "open_at_state_commit_creation",
    "purpose": "Record PR #186 merged result and its exact-head/post-merge Project Integrity checks; sync PROJECT_STATE and session memo.",
    "exact_head_before_final_state_commit": "149b508c06431e96c9de9000a14d2df7d040dd12",
    "checks_required": [
      "Project Integrity exact-head",
      "Project Integrity main post-merge"
    ],
    "product_code_changed": false
  },
  "latest_code_merge_commit": "11cbcf00456cfd89439f50be6f8c0283b00c4456",
  "latest_code_parser_ci_run": 49722939727,
  "latest_code_parser_ci_status": "SUCCESS",
  "latest_code_project_integrity_run": 49722939776,
  "latest_code_project_integrity_status": "SUCCESS",
  "latest_parser_ci_run": 49557604490,
  "latest_parser_ci_status": "SUCCESS",
  "latest_project_integrity_run": 49799937077,
  "latest_project_integrity_status": "SUCCESS",
  "latest_main_parser_ci_run": 49977229312,
  "latest_main_parser_ci_status": "IN_PROGRESS_AT_SYNC",
  "latest_repository_main_project_integrity_run": 49977229480,
  "latest_repository_main_project_integrity_status": "SUCCESS",
  "latest_repository_main_source": "PR #266 merged at bf711d12955503d7b6a69286ffb22802b1b83109; main Project Integrity 49977229480 SUCCESS; main Parser CI 49977229312 IN_PROGRESS at session sync.",
  "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
  "current_work_package_status": "02B.7 remains the sole engineering P0. PR #266 merged at bf711d12955503d7b6a69286ffb22802b1b83109 after exact-head Parser CI and Project Integrity SUCCESS. PR #267 open on feat/operator-session-list-pagination-2026-12-17 at a5a573277441cf3e198567c8e5c1c243e322e997; adds presentation-only 50-session pagination, preserves full analysis/Finding/Evidence/export, and includes static bilingual/keyboard/responsive regressions. Exact-head gates pending. Remaining 02B.7: logs/tracebacks/provider-record/report-export privacy parity; integrated Finding/Evidence/report/UI cardinality/resource caps; full Service/API/export/UI unknown/ambiguity/scope parity; final DoD. UX browser matrix remains open. KB-A0–A4 stays blocked behind 02B.7.",
  "session_state_sync_2026_12_13_d2_5_a": {
    "branch": "docs/b3-4-closeout-d2-5a-transport-plan-2026-12-13",
    "pr": 189,
    "url": "https://github.com/yqh-core/netparse-ops-lab/pull/189",
    "base_main": "db07c168c4124c4743d8c611c5f50601d6c4117c",
    "code_pr": 188,
    "code_merge_commit": "db07c168c4124c4743d8c611c5f50601d6c4117c",
    "docs_head_before_state_update": "dec8028d72e9107acbcbbcf5d97ba3f9199095fa",
    "exact_head_project_integrity_run": 49122602275,
    "exact_head_project_integrity_status": "SUCCESS",
    "main_post_merge_project_integrity_run": 49122658591,
    "main_post_merge_project_integrity_status": "SUCCESS",
    "status": "PR #192 OPEN; exact-head Project Integrity pending",
    "files": [
      "docs/70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md",
      "docs/conversations/2026-12-13_B3-4合并与D2.5-A承载层计划接续纪要.md",
      "docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md",
      "docs/69_有线调度通信运维全局复核与B3-4执行设计_2026-12-13.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-13.md",
      "README.md",
      "docs/README.md",
      "docs/11_长期研发总控台.md",
      "docs/07_路线图.md",
      "PROJECT_STATE.json"
    ],
    "docs_merge_commit": "e1f8eca680af4423af51e0412c60de07849fd3e4",
    "main_post_merge_parser_ci_run": 49121883329,
    "main_post_merge_parser_ci_status": "SUCCESS",
    "final_ledger_pr": 196,
    "final_ledger_url": "https://github.com/yqh-core/netparse-ops-lab/pull/196",
    "final_ledger_base_main": "2c284a74cc935a0285d2e0dc16c6e45b1c8a0dfe",
    "final_ledger_head_before_state_update": "c05aff3e426b5c5113adf5ac125d28c9ae6f1b5c",
    "final_ledger_status": "OPEN; exact-head Project Integrity pending",
    "latest_main_after_pr190": "415b895691a20a8f95dc154f68ba8b35c70b3c9f",
    "pr190_exact_head_project_integrity_run": 49122814493,
    "pr190_exact_head_project_integrity_status": "SUCCESS",
    "pr190_main_post_merge_project_integrity_run": 49122882042,
    "pr190_main_post_merge_project_integrity_status": "SUCCESS",
    "final_state_correction_pr": 191,
    "final_state_correction_status": "OPEN; exact-head Project Integrity pending",
    "latest_main_after_pr191": "0e5c504e0f7204358a131656cd1189df94c05a13",
    "pr191_exact_head_project_integrity_run": 49123108051,
    "pr191_exact_head_project_integrity_status": "SUCCESS",
    "pr191_main_post_merge_project_integrity_run": 49123142320,
    "pr191_main_post_merge_project_integrity_status": "SUCCESS",
    "pr191_merge_commit": "0e5c504e0f7204358a131656cd1189df94c05a13",
    "current_step": "A2 UDP datagram Finding implemented in PR #197; latest head d31fc72. Project Integrity, Python 3.10–3.13 and TShark 5.0.0 SUCCESS. Resource/performance gates still in progress.",
    "docs_pr": 198,
    "docs_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/198",
    "docs_branch": "docs/d2-5-a2-session-sync-2026-12-13",
    "docs_exact_head_before_state_update": "f192ff0a8dd28b87a9d48623732bf9172fe2aec4",
    "docs_exact_head_project_integrity_status": "SUCCESS",
    "docs_post_merge_project_integrity_status": "PENDING",
    "latest_main_after_a1": "8be08106904645a9f3c89bb21bf5f3eb001c3e82",
    "a1_pr": 194,
    "a1_url": "https://github.com/yqh-core/netparse-ops-lab/pull/194",
    "a1_exact_head": "f22a7b86e2ac8031cee90c8827283f20c66799bf",
    "a1_merge_commit": "8be08106904645a9f3c89bb21bf5f3eb001c3e82",
    "a1_parser_ci_run": 49124615403,
    "a1_parser_ci_status": "SUCCESS",
    "a1_project_integrity_run": 49124615446,
    "a1_project_integrity_status": "SUCCESS",
    "a1_main_parser_ci_run": 49125627559,
    "a1_main_parser_ci_status": "SUCCESS",
    "a1_main_project_integrity_run": 49125627543,
    "a1_main_project_integrity_status": "SUCCESS",
    "final_docs_pr": 195,
    "final_docs_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/195",
    "final_docs_pr_exact_head": "b5ce915ec459d8653a259887ab63c4e799ede34e",
    "final_docs_pr_merge_commit": "2c284a74cc935a0285d2e0dc16c6e45b1c8a0dfe",
    "final_docs_pr_exact_integrity_run": 49126346719,
    "final_docs_pr_exact_integrity_status": "SUCCESS",
    "final_docs_pr_main_integrity_run": 49126450720,
    "final_docs_pr_main_integrity_status": "SUCCESS",
    "latest_main_after_final_docs_sync": "2c284a74cc935a0285d2e0dc16c6e45b1c8a0dfe",
    "a2_pr": 197,
    "a2_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/197",
    "a2_branch": "feat/dispatch-d2-5-a2-udp-findings-2026-12-13",
    "a2_exact_head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c",
    "a2_parser_ci_run": 49131738940,
    "a2_parser_ci_status": "IN_PROGRESS",
    "a2_project_integrity_run": 49131738970,
    "a2_project_integrity_status": "SUCCESS",
    "a2_status": "IMPLEMENTED_PR_OPEN_FUNCTIONAL_GATES_GREEN_RESOURCE_GATES_PENDING",
    "a2_old_head_ab_failure": {
      "run": 49128914217,
      "head": "1d9c1898e59d95b8ed53a5001e89370d2373d182",
      "base_rss_median_bytes": 831064064,
      "pr_rss_median_bytes": 869505024,
      "rss_increase_ratio": 0.046255,
      "elapsed_increase_ratio": 0.005916,
      "report_bytes_delta": 0,
      "semantic_parity": true,
      "waived": false
    },
    "handoff": "docs/conversations/2026-12-13_D2.5-A2_UDP-Datagram-Finding与A3接续纪要.md",
    "docs_exact_head_project_integrity_run": 49130592152,
    "docs_status": "OPEN_AWAITING_FINAL_STATE_UPDATE_AND_MERGE",
    "a2_last_ab": {
      "run": 49130110356,
      "head": "0f5cb9fee233a1ba7fb06a3b1d73fa9b321b9050",
      "base_rss_bytes": 831281152,
      "pr_rss_bytes": 869609472,
      "rss_increase_ratio": 0.046108,
      "base_elapsed_seconds": 24.09724,
      "pr_elapsed_seconds": 24.065765,
      "elapsed_change_ratio": -0.001306,
      "report_bytes_delta": 0,
      "semantic_parity": true,
      "classification": "TCP-sensitive zero RSS budget",
      "status": "FAILED_SCOPE_CLASSIFICATION_NOT_WAIVED"
    },
    "a2_exact_file_transition_policy": {
      "status": "EXACT_UTF8_HASHES_VERIFIED",
      "paths": [
        "netparse/service.py",
        "netparse/transport_findings.py"
      ],
      "service_baseline": "9bcc6fc0c3a448e0ce02fd4c2de971f00bb18333e810dc7b1990d5f5f843f7a9",
      "service_head": "ebf0faa7c5d394269fbcd0a23f168dac19bd97a12cb02624f4b63465cfe392ac",
      "transport_baseline": "ed6a24229eeb87c3b50e1c417bd55f3c13f75ac838d06b2d58bd1d3493551e0c",
      "transport_head": "e7549ca5fcba808c293477587735f3d57547970b8eae5255d254879c2c34fcb8",
      "budget": "existing non-TCP 5%",
      "fail_closed": true
    },
    "docs_pr_198": "MERGED",
    "docs_merge_sha": "bdbf1c5af75d32c345e92d71bef352187f935431",
    "docs_post_merge_integrity_run": 49131592163,
    "docs_post_merge_integrity_status": "SUCCESS",
    "docs_pr_199": "MERGED"
  },
  "latest_docs_sync_pr": 246,
  "latest_docs_sync_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/243",
  "latest_docs_sync_integrity_status": "SUCCESS",
  "latest_docs_sync_post_merge_integrity_status": "SUCCESS",
  "latest_sync_exact_head_project_integrity_status": "SUCCESS",
  "latest_docs_sync_integrity_run": 49542560357,
  "latest_docs_sync_post_merge_integrity_run": 49346968365,
  "latest_docs_sync_pr_status": "MERGED_MAIN_ALL_PROJECT_INTEGRITY_GATES_GREEN",
  "previous_a2_head_failure_2026_12_13": {
    "head": "8c3d949d0f279277a0c538238e71316006f492cc",
    "parser_ci_run": 49131289773,
    "status": "FAILURE",
    "baseline_median_rss_bytes": 836679680,
    "pr_median_rss_bytes": 869945344,
    "rss_increase_ratio": 0.039759,
    "elapsed_increase_ratio": 0.009143,
    "report_bytes_delta": 0,
    "semantic_parity": true,
    "rss_budget_ratio": 0,
    "note": "Failed old TCP-sensitive 0% RSS budget. Later comparator classification was corrected under exact dual-file hash allowlist; this failure remains historical and was not waived."
  },
  "architecture_review_2026_12_14": {
    "as_of": "2026-12-14",
    "latest_main": "a7c283425a057de7c8973b5410b2d41f2e69c9e2",
    "main_parser_ci_run": 49243292046,
    "main_parser_ci_status": "QUEUED_AT_SYNC",
    "main_project_integrity_run": 49243292037,
    "main_project_integrity_status": "IN_PROGRESS_AT_SYNC",
    "document": "docs/74_有线调度通信运维工具全局架构排障流程与执行基线_2026-12-14.md",
    "decisions": [
      "Retain L0-L6 and dual entrypoints: wired-dispatch business lifecycle for operators and protocol deep dive for experts; both share facts, EvidenceRefs, Findings, Rules and reports.",
      "Capture quality and observation scope are mandatory context before link, transport or business diagnosis.",
      "Keep TCP byte-stream, UDP datagram and SCTP association semantics separate while standardizing only the transport Finding contract.",
      "Treat SIP lifecycle per transaction and per Dialog/fork; never infer a single call state from Call-ID alone.",
      "Join SDP/media facts by Dialog, revision, media section and effective interval; do not infer endpoint playback or MOS from RTP visibility alone.",
      "Do not expand DNS/DHCP/SNMP/OSPF/HTTP/FTP without field demand evidence.",
      "Default NOC output remains short and operationally actionable: phase, finding, impact, confidence, capture completeness, evidence and max 1-3 next checks.",
      "No runtime integration of third-party tools until license, security, platform, privacy, resource and fallback review."
    ],
    "next_package": "B4-3 per-Dialog SDP revision/effective-media lifecycle join"
  },
  "market_research_refresh_2026_12_14": {
    "date": "2026-12-14",
    "document": "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
    "evidence_policy": "Public issues/TODOs/releases/vendor manuals and benchmarks are qualitative signals, not market size or incident-frequency statistics; a single issue does not prove a current release defect or target-site root cause.",
    "reviewed_sources": [
      {
        "name": "VoIPmonitor Sniffer troubleshooting",
        "url": "https://www.voipmonitor.org/doc/Sniffer_troubleshooting",
        "signal": "Capture interface first; SPAN/TAP direction, VLAN, snaplen, RX drops, bond/offload, packet ordering and processing buffers.",
        "grade": "B"
      },
      {
        "name": "HOMER HEP ingest performance",
        "url": "https://github.com/sipcapture/homer/blob/master/docs/HEP_INGEST_MPPS.md",
        "signal": "UDP HEP ingest can drop under receive-buffer/burst load; TCP avoids that specific UDP drop symptom but has throughput limits.",
        "grade": "B"
      },
      {
        "name": "sngrep issue #466",
        "url": "https://github.com/irontec/sngrep/issues/466",
        "signal": "Historical user report on multiple SIP messages in TCP stream; preserve stream/framing regression cases, not evidence latest release is defective.",
        "grade": "C"
      },
      {
        "name": "VoIPmonitor issue #117",
        "url": "https://github.com/voipmonitor/sniffer/issues/117",
        "signal": "Reported analyzer/media-quality mismatch under busy sensor/SBC load; separate instrumentation health from network-quality claims.",
        "grade": "C"
      },
      {
        "name": "VoIPmonitor issue #123",
        "url": "https://github.com/voipmonitor/sniffer/issues/123",
        "signal": "Reported B-leg linking affected by 100 Trying arriving before INVITE; call-leg correlation must handle reordering.",
        "grade": "C"
      },
      {
        "name": "sngrep v1.10.0",
        "url": "https://github.com/irontec/sngrep/releases/tag/v1.10.0",
        "published": "2026-11-25",
        "grade": "B"
      },
      {
        "name": "SIPp v3.8.0",
        "url": "https://github.com/SIPp/sipp/releases/tag/v3.8.0",
        "published": "2026-10-13",
        "grade": "B"
      },
      {
        "name": "HOMER v11.0.391 security release",
        "url": "https://github.com/sipcapture/homer/releases/tag/11.0.391",
        "published": "2026-12-11",
        "grade": "B"
      }
    ],
    "resulting_priority": "Capture/observation health first; distinguish capture, HEP transport, backend ingest/storage and query/display; retain SIP-over-TCP stream framing and call-leg reordering tests; keep third-party tools optional with license/security review.",
    "verified_additional_sources": [
      {
        "name": "sngrep 1.10.0",
        "url": "https://github.com/irontec/sngrep/releases/tag/v1.10.0",
        "signal": "Media Inspector, SIP-free RTP inspection and HEP3 TCP listener; release published 2026-11-25.",
        "evidence_class": "upstream release; capability evidence only"
      },
      {
        "name": "SIPp 3.8.0",
        "url": "https://github.com/SIPp/sipp/releases/tag/v3.8.0",
        "signal": "Repeatable SIP call/registration and media scenario generation; release published 2026-10-13.",
        "evidence_class": "upstream release; test-tool capability"
      },
      {
        "name": "VoIPmonitor troubleshooting",
        "url": "https://www.voipmonitor.org/doc/Sniffer_troubleshooting",
        "signal": "Capture interface, SPAN direction, VLAN, snaplen, drops and buffers before sensor tuning.",
        "evidence_class": "vendor operations documentation"
      },
      {
        "name": "HOMER HEP ingest benchmark",
        "url": "https://github.com/sipcapture/homer/blob/homer11/docs/HEP_INGEST_MPPS.md",
        "signal": "HEP receive, decode and writer stages have distinct throughput/drop behavior.",
        "evidence_class": "controlled benchmark; not field capacity"
      },
      {
        "name": "Zeek CaptureLoss",
        "url": "https://docs.zeek.org/en/master/scripts/policy/misc/capture-loss.zeek.html",
        "signal": "Capture-loss measurement does not locate physical/network segment of loss.",
        "evidence_class": "upstream documentation"
      }
    ],
    "decision": "Do not broaden protocol scope. Finish B4-3 Dialog media lifecycle, NOC workflow, field rule validation and production readiness before protocol expansion. Public signals are not market size/frequency data.",
    "competitive_review_document": "docs/76_产品竞争力未收尾事项与B4-3-B执行路线_2026-12-14.md",
    "verified_sources_added": [
      {
        "name": "Wireshark 5.0.0",
        "url": "https://www.wireshark.org/docs/relnotes/wireshark-5.0.0",
        "published": "2026-12-02",
        "signal": "compact JSON, PCAPNG process info, Zstandard save/export"
      },
      {
        "name": "sngrep 1.10.0",
        "url": "https://github.com/irontec/sngrep/releases/tag/v1.10.0",
        "published": "2026-11-25",
        "signal": "Media Inspector, RTP inspection, HEP3 TCP listener; Nov media-inspector/RTPengine development"
      },
      {
        "name": "sngrep issue 510",
        "url": "https://github.com/irontec/sngrep/issues/510",
        "published": "2025-06-19",
        "status_at_review": "open",
        "signal": "SCTP support feature request"
      },
      {
        "name": "sngrep issue 466",
        "url": "https://github.com/irontec/sngrep/issues/466",
        "published": "2023-12-07",
        "status_at_review": "open",
        "signal": "multiple SIP messages in TCP stream / truncated message report; historic user signal only"
      },
      {
        "name": "VoIPmonitor sniffer troubleshooting",
        "url": "https://www.voipmonitor.org/doc/Sniffer_troubleshooting",
        "signal": "capture interface first, SPAN direction, VLAN, snaplen, RX drops, offload, ordering"
      },
      {
        "name": "HOMER HEP ingest benchmark",
        "url": "https://sipcapture.github.io/homer/HEP_INGEST_MPPS/",
        "published": "2026-05-19",
        "signal": "controlled loopback UDP drop/TCP backpressure, decoder/writer bottlenecks"
      },
      {
        "name": "Arkime changelog",
        "url": "https://github.com/arkime/arkime/blob/main/CHANGELOG",
        "published": "2026-12-10 (6.9.3)",
        "signal": "capture PCAP finalization, Zstandard PCAP integrity and Viewer/index stability fixes"
      },
      {
        "name": "Zeek releases",
        "url": "https://github.com/zeek/zeek/releases",
        "signal": "current release family; TCP gap capture-loss telemetry"
      },
      {
        "name": "Suricata 8.0.8",
        "url": "https://suricata.io/news/",
        "published": "2026-10-29",
        "signal": "security maintenance release; IDS competitor not same dispatch workflow"
      },
      {
        "name": "PcapPlusPlus v26.07",
        "url": "https://github.com/seladb/PcapPlusPlus/releases",
        "published": "2026-07-23",
        "signal": "low-level portable packet processing library"
      }
    ],
    "addendum_document": "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14_addendum.md",
    "additional_issue_signals": [
      {
        "name": "heplify issue #357",
        "url": "https://github.com/sipcapture/heplify/issues/357",
        "created": "2026-08-14",
        "closed": "2026-09-04",
        "signal": "TCP reassembly batch incorrectly reused first segment timestamp across multiple messages; closed upstream. Preserve per-entry timestamp provenance in regression."
      },
      {
        "name": "sngrep issue #466",
        "url": "https://github.com/irontec/sngrep/issues/466",
        "created": "2023-12-07",
        "status": "open at review",
        "signal": "Multiple SIP messages in TCP byte stream; historical user report, not latest-version defect proof."
      },
      {
        "name": "VoIPmonitor issue #117",
        "url": "https://github.com/voipmonitor/sniffer/issues/117",
        "created": "2025-01-29",
        "status": "open at review",
        "signal": "Analyzer/media-quality discrepancy under high load; separate sensor processing health from actual network quality."
      },
      {
        "name": "VoIPmonitor issue #123",
        "url": "https://github.com/voipmonitor/sniffer/issues/123",
        "created": "2025-04-21",
        "status": "open at review",
        "signal": "B-leg 100 Trying preceding INVITE; tolerate reordered messages and delayed call-leg correlation."
      },
      {
        "name": "PcapPlusPlus issue #1979",
        "url": "https://github.com/seladb/PcapPlusPlus/issues/1979",
        "created": "2025-09-29",
        "status": "open at review",
        "signal": "FIN/RST late-data reassembly boundary; use as adversarial fixture candidate, not evidence of NetParse defect."
      }
    ],
    "verified_release_snapshot": [
      {
        "name": "Wireshark/TShark",
        "version": "5.0.0",
        "published": "2026-12-02",
        "decision": "Keep CI oracle pinned; reassess 5.0.1 only after official release and parity."
      },
      {
        "name": "sngrep",
        "version": "1.10.0",
        "published": "2026-11-25",
        "decision": "SIP/Media workflow reference, not embedded implementation."
      },
      {
        "name": "HOMER",
        "version": "11.0.391",
        "published": "2026-12-11",
        "decision": "Security release; isolate and revalidate before deployment."
      },
      {
        "name": "heplify",
        "version": "2.1.2",
        "published": "2026-11-25",
        "decision": "Optional HEP capture/forwarding only."
      },
      {
        "name": "SIPp",
        "version": "3.8.0",
        "published": "2026-10-13",
        "decision": "Synthetic scenario generator."
      },
      {
        "name": "Arkime",
        "version": "6.9.3",
        "published": "2026-12-10",
        "decision": "Stable PCAP indexing/search reference; do not expand local tool into data lake."
      },
      {
        "name": "Zeek",
        "version": "9.0.2",
        "published": "2026-12-02",
        "decision": "Capture-loss/security semantics reference; no runtime dependency."
      },
      {
        "name": "PcapPlusPlus",
        "version": "26.07",
        "published": "2026-07-23",
        "decision": "Optional packet library candidate; no runtime dependency without proven gap and license review."
      }
    ]
  },
  "session_state_sync_2026_12_14": {
    "branch": "docs/dispatch-architecture-refresh-2026-12-14-v3",
    "base_main": "ffb70f6af69dd7bac857a786d9d5432378838714",
    "current_branch_head": "0b4278eedd66434bb96625ee904d0932dfb27289",
    "pr_number": 202,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/202",
    "status": "PR_OPEN_AWAITING_EXACT_HEAD_PROJECT_INTEGRITY",
    "files": [
      "README.md",
      "docs/README.md",
      "docs/07_路线图.md",
      "docs/11_长期研发总控台.md",
      "docs/72_有线调度通信运维全局架构复核与下一阶段实施基线_2026-12-14.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
      "docs/conversations/2026-12-14_架构复核_开源市场对标与A3执行计划接续纪要.md",
      "PROJECT_STATE.json"
    ],
    "latest_code_merge": "ffb70f6af69dd7bac857a786d9d5432378838714",
    "main_project_integrity_run": 49132906736,
    "main_project_integrity_status": "SUCCESS",
    "main_parser_ci_run": 49132906769,
    "main_parser_ci_status": "IN_PROGRESS_AT_SESSION_CHECK",
    "note": "Documentation-only update; product code A2 is merged and fully accepted. Main post-merge Parser CI must pass before A3.",
    "branch_head_before_final_state_update": "4b554a11c577dea68b0187669c1dcc917a8c8cf0",
    "state_commit_after_pr_create": "4b554a11c577dea68b0187669c1dcc917a8c8cf0"
  },
  "previous_last_session_2026_12_14_a2_complete": {
    "date": "2026-12-14",
    "current_work_package": "DISPATCH-IMS-D2.5-A2-POSTMERGE",
    "initial_main_head": "bdbf1c5af75d32c345e92d71bef352187f935431",
    "latest_main_head": "ffb70f6af69dd7bac857a786d9d5432378838714",
    "main_project_integrity_run": 49132906736,
    "current_docs_branch": "docs/dispatch-architecture-refresh-2026-12-14-v3",
    "current_docs_pr": 202,
    "current_code_pr": 197,
    "current_code_head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c",
    "current_code_merge": "ffb70f6af69dd7bac857a786d9d5432378838714",
    "completed_work": [
      "Re-read live repository and current branches/PRs/Actions; main moved first through PR #200 and then A2 PR #197.",
      "Completed global L0-L6 / dual-entry architecture review and mature tool/community research.",
      "Added docs/72, dated OSS/operator research and session handoff; synchronized README, docs index, roadmap, R&D control tower and PROJECT_STATE.",
      "Verified A2 exact-head Parser CI and Project Integrity all SUCCESS; PR #197 merged as ffb70f6.",
      "Verified A2 10 MiB A/B: RSS +4.6594% within exact non-TCP 5% allowlist budget; elapsed -1.0966%; report delta 0 and semantic parity true; adversarial/high-cardinality complete.",
      "Verified main post-merge Project Integrity SUCCESS; main Parser CI remains IN_PROGRESS at last check."
    ],
    "validation_status": {
      "main_project_integrity": {
        "run": 49132906736,
        "status": "SUCCESS",
        "head": "ffb70f6af69dd7bac857a786d9d5432378838714"
      },
      "main_parser_ci": {
        "run": 49132906769,
        "status": "IN_PROGRESS_AT_SESSION_CHECK",
        "head": "ffb70f6af69dd7bac857a786d9d5432378838714"
      },
      "a2_exact_head_parser_ci": {
        "run": 49131738940,
        "status": "SUCCESS",
        "head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c"
      },
      "a2_exact_head_project_integrity": {
        "run": 49131738970,
        "status": "SUCCESS",
        "head": "d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c"
      }
    },
    "next_action": "Verify main Parser CI run 49132906769; if SUCCESS start A3 SCTP; if FAILURE repair the main merge regression first.",
    "docs_files": [
      "README.md",
      "docs/README.md",
      "docs/07_路线图.md",
      "docs/11_长期研发总控台.md",
      "docs/72_有线调度通信运维全局架构复核与下一阶段实施基线_2026-12-14.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
      "docs/conversations/2026-12-14_架构复核_开源市场对标与A3执行计划接续纪要.md",
      "PROJECT_STATE.json"
    ],
    "note": "Session summary, not a verbatim transcript.",
    "current_docs_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/202",
    "docs_pr_status": "OPEN_AWAITING_EXACT_HEAD_PROJECT_INTEGRITY"
  },
  "latest_repository_main_parser_ci_run": 49847124867,
  "latest_repository_main_parser_ci_status": "IN_PROGRESS_AT_SYNC",
  "session_state_sync_2026_12_14_a3_postmerge": {
    "branch": "docs/a3-postmerge-a4-index-plan-2026-12-14",
    "base_main": "82e4c68feaca40f58e85fea36b75a98d6bef9d9d",
    "code_pr_number": 203,
    "code_pr_head": "d835d03e8addbf8eaf319cf5103d5d079c045405",
    "code_pr_merge": "82e4c68feaca40f58e85fea36b75a98d6bef9d9d",
    "exact_head_parser_ci": 49134291774,
    "exact_head_parser_ci_status": "SUCCESS",
    "exact_head_project_integrity": 49134291767,
    "exact_head_project_integrity_status": "SUCCESS",
    "main_postmerge_project_integrity": 49136093654,
    "main_postmerge_project_integrity_status": "SUCCESS",
    "main_postmerge_parser_ci": 49136093604,
    "main_postmerge_parser_ci_status": "IN_PROGRESS_AT_SYNC",
    "next_work_package": "DISPATCH-IMS-D2.5-A4-TRANSPORT-FINDING-READER",
    "next_work_package_start_gate": "Main Parser CI 49136093604 and Project Integrity 49136093654 must both be SUCCESS; otherwise fix current main on a separate PR first.",
    "files": [
      "README.md",
      "docs/07_路线图.md",
      "docs/11_长期研发总控台.md",
      "docs/70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md",
      "docs/72_有线调度通信运维全局架构复核与下一阶段实施基线_2026-12-14.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
      "docs/README.md",
      "docs/conversations/2026-12-14_A3合并后验证与A4统一接口设计接续纪要.md",
      "PROJECT_STATE.json"
    ]
  },
  "session_state_sync_2026_12_14_a4_b4": {
    "branch": "docs/a4-merge-b4-lifecycle-plan-2026-12-14",
    "base_main": "a6ced5840f933e701df805929f6c2d2f0d92e2eb",
    "code_pr_number": 205,
    "code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/205",
    "code_pr_head": "ad7a56b96a2284bc47e17ffe0ed0478eaf7825c0",
    "code_pr_merge": "a6ced5840f933e701df805929f6c2d2f0d92e2eb",
    "exact_head_parser_ci": 49137552403,
    "exact_head_parser_ci_status": "SUCCESS",
    "exact_head_project_integrity": 49137552415,
    "exact_head_project_integrity_status": "SUCCESS",
    "main_postmerge_parser_ci": 49138417019,
    "main_postmerge_parser_ci_status": "SUCCESS",
    "main_postmerge_project_integrity": 49138416965,
    "main_postmerge_project_integrity_status": "SUCCESS",
    "next_work_package": "DISPATCH-IMS-B4-REGISTER-TO-RELEASE-LIFECYCLE",
    "next_work_package_start_gate": "Re-read main Parser CI 49138417019 terminal conclusion; both main post-merge Parser CI and Project Integrity must be SUCCESS before B4 code implementation.",
    "docs_handoff": "docs/conversations/2026-12-14_A4合并与B4生命周期实施计划接续纪要.md",
    "files": [
      "README.md",
      "docs/07_路线图.md",
      "docs/11_长期研发总控台.md",
      "docs/70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md",
      "docs/72_有线调度通信运维全局架构复核与下一阶段实施基线_2026-12-14.md",
      "docs/README.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
      "docs/28_有线调度协议分析矩阵与验收计划.md",
      "docs/48_有线调度通信运维全局架构与协议执行计划.md",
      "PROJECT_STATE.json",
      "docs/conversations/2026-12-14_A4合并与B4生命周期实施计划接续纪要.md"
    ],
    "main_postmerge_parser_ci_status_detail": "SUCCESS on a6ced584; Python 3.10-3.13, TShark 5.0.0, 10/100 MiB, on-demand, paging/export, same-run A/B, adversarial and high-cardinality passed."
  },
  "session_state_sync_2026_12_14_b4_1": {
    "docs_branch": "docs/b4-1-register-bindings-merge-2026-12-14",
    "code_pr_number": 207,
    "code_pr_head": "ce025a45b89913113d85bd68b726995f02bd96c6",
    "code_pr_merge": "bcef137bda6123c151a42e566d270cc9ee5ad72e",
    "exact_head_parser_ci": 49140414253,
    "exact_head_parser_ci_status": "SUCCESS",
    "exact_head_project_integrity": 49140414239,
    "exact_head_project_integrity_status": "SUCCESS",
    "main_postmerge_parser_ci": 49141195758,
    "main_postmerge_parser_ci_status": "SUCCESS",
    "main_postmerge_project_integrity": 49141195773,
    "main_postmerge_project_integrity_status": "SUCCESS",
    "next_work_package": "DISPATCH-IMS-B4-2-PER-DIALOG-CALL-RELEASE-LIFECYCLE",
    "next_work_package_start_gate": "Re-read main Parser CI 49141195758 terminal state; both main post-merge Parser CI and Project Integrity must be SUCCESS before starting B4-2 product code.",
    "handoff": "docs/conversations/2026-12-14_B4-1_REGISTER-Contact绑定实现与B4-2接续纪要.md",
    "files": [
      "README.md",
      "docs/07_路线图.md",
      "docs/11_长期研发总控台.md",
      "docs/28_有线调度协议分析矩阵与验收计划.md",
      "docs/48_有线调度通信运维全局架构与协议执行计划.md",
      "docs/70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md",
      "docs/72_有线调度通信运维全局架构复核与下一阶段实施基线_2026-12-14.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
      "docs/README.md",
      "PROJECT_STATE.json",
      "docs/conversations/2026-12-14_B4-1_REGISTER-Contact绑定实现与B4-2接续纪要.md"
    ],
    "main_postmerge_parser_ci_status_detail": "SUCCESS on main merge bcef137; Python 3.10-3.13, TShark 5.0.0, 10/100 MiB, on-demand, paging/export, same-run A/B, adversarial and high-cardinality passed."
  },
  "session_state_sync_2026_12_14_b4_2": {
    "date": "2026-12-14",
    "base_main": "8c4f868efcef16e5f5dfd5b166b3b91eb84329d0",
    "current_work_package": "DISPATCH-IMS-B4-2-PER-DIALOG-CALL-RELEASE-LIFECYCLE",
    "code_pr_number": 209,
    "code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/209",
    "code_branch": "feat/b4-2-communication-lifecycle-v1-2026-12-14",
    "exact_head": "87f97fe02b69c9ec2b148b1feb39c467af4fa02a",
    "status": "MERGED_EXACT_HEAD_GATES_SUCCESS_MAIN_POSTMERGE_IN_PROGRESS_AT_SYNC",
    "exact_head_validation": {
      "parser_ci": {
        "run": 49214362813,
        "status": "SUCCESS",
        "python_matrix": {
          "3.10": "591 passed, 2 skipped",
          "3.11": "591 passed, 2 skipped",
          "3.12": "591 passed, 2 skipped",
          "3.13": "591 passed, 2 skipped"
        },
        "tshark_5_0_0_oracle": "SUCCESS",
        "scale_and_performance": "10 MiB / 100 MiB / paging-export / same-run A-B / adversarial / high-cardinality all SUCCESS",
        "benchmark_metrics": {
          "on_demand_100_mib_peak_rss_bytes": 830644224,
          "paging_query_median_ms": 8.322,
          "ab_baseline_median_peak_rss_bytes": 831320064,
          "ab_pr_median_peak_rss_bytes": 830390272,
          "ab_rss_reduction_ratio": 0.001118,
          "ab_elapsed_increase_ratio": 0.002863
        }
      },
      "project_integrity": {
        "run": 49214362845,
        "status": "SUCCESS"
      }
    },
    "delivered": [
      "Added communication_lifecycle.v1 from existing Calls/Dialogs/timeline facts; no second SIP parser.",
      "Added scope-bound opaque call/dialog/transaction refs and evidence-linked per-dialog lifecycle events/checks.",
      "Preserved fork isolation, unknown/missing evidence states, output bounds and privacy constraints.",
      "Completed exact-head Python 3.10-3.13, TShark 5.0.0, Project Integrity, 10/100 MiB and performance/scale gates.",
      "Merged PR #209 to main at a7c283425a057de7c8973b5410b2d41f2e69c9e2."
    ],
    "market_research": {
      "evidence_sources": [
        "VoIPmonitor official sniffer troubleshooting/configuration documentation",
        "sngrep GitHub issue #466 (single-user report, qualitative only)",
        "VoIPmonitor GitHub issues #117 and #123 (qualitative operator/engineering signals)",
        "RFC 3261 dialog/fork/ACK semantics",
        "SIPp and HOMER project capability/role review"
      ],
      "evidence_boundary": "Public issues and manuals are qualitative engineering signals, not representative market-share or target-site fault-frequency statistics."
    },
    "product_maturity": {
      "version": "v0.3.1 local Preview",
      "knowledge_base": "v1.8.0; 21 rules, 13 active / 8 planned; active synthetic-only",
      "field_confirmed": 0,
      "production_verified": 0
    },
    "next_action": "Verify main post-merge Parser CI 49243292046 and Project Integrity 49243292037. If both pass, start B4-3 per-Dialog SDP revision/effective-media lifecycle join; do not add new protocol families without field-demand evidence.",
    "handoff_files": [
      "README.md",
      "docs/07_路线图.md",
      "docs/11_长期研发总控台.md",
      "docs/README.md",
      "PROJECT_STATE.json",
      "docs/74_有线调度通信运维工具全局架构排障流程与执行基线_2026-12-14.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
      "docs/conversations/2026-12-14_全局架构复核_B4-2合并与B4-3接续纪要.md"
    ],
    "merge_commit": "a7c283425a057de7c8973b5410b2d41f2e69c9e2",
    "main_post_merge": {
      "parser_ci": {
        "run": 49243292046,
        "status": "QUEUED_AT_SYNC"
      },
      "project_integrity": {
        "run": 49243292037,
        "status": "IN_PROGRESS_AT_SYNC"
      }
    }
  },
  "session_state_sync_2026_12_14_global_review": {
    "date": "2026-12-14",
    "branch": "docs/2026-12-14-global-architecture-progress-sync",
    "base_main": "a7c283425a057de7c8973b5410b2d41f2e69c9e2",
    "docs": [
      "README.md",
      "docs/07_路线图.md",
      "docs/11_长期研发总控台.md",
      "docs/README.md",
      "PROJECT_STATE.json",
      "docs/74_有线调度通信运维工具全局架构排障流程与执行基线_2026-12-14.md",
      "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md",
      "docs/conversations/2026-12-14_全局架构复核_B4-2合并与B4-3接续纪要.md"
    ],
    "architecture_decision": "Retain L0-L6 and dual entry; no rewrite. Capture quality first, transport semantics distinct, Dialog/fork-specific lifecycle, concise NOC output.",
    "next_package": "B4-3 per-Dialog SDP revision/effective-media lifecycle join",
    "maturity": "v0.3.1 local Preview; KB v1.8.0 21 rules, 13 active synthetic-only; field-confirmed 0; production-verified 0; D1-A BLOCKED; D1-C NOT_SELECTED.",
    "docs_pr_number": 211,
    "docs_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/211",
    "docs_branch": "docs/2026-12-14-global-architecture-progress-sync",
    "docs_exact_head": "42ce97c4465980cf678294dc062834b7a06e7d88",
    "docs_project_integrity_run": 49244434050,
    "docs_project_integrity_status": "SUCCESS",
    "b4_3_contract": "docs/75_B4-3_per_Dialog_SDP有效媒体生命周期关联实施合同_2026-12-14.md",
    "last_docs_head_with_integrity_success": "0af963f044e547635f9ee29349dcd30ecebf9f66",
    "main_post_merge_parser_ci": 49243292046,
    "main_post_merge_parser_ci_status": "SUCCESS",
    "main_post_merge_project_integrity": 49243292037,
    "main_post_merge_project_integrity_status": "SUCCESS",
    "docs_merge_commit": "e687158a1cf629784ef2959e575b8293e8d74b47",
    "docs_post_merge_project_integrity_run": 49244503983,
    "docs_post_merge_project_integrity_status": "SUCCESS"
  },
  "session_state_sync_2026_12_14_b4_3": {
    "date": "2026-12-14",
    "code_main": "a7c283425a057de7c8973b5410b2d41f2e69c9e2",
    "code_pr": 209,
    "code_pr_status": "MERGED",
    "main_parser_ci": {
      "run": 49243292046,
      "status": "SUCCESS",
      "notes": "Python matrix, TShark 5.0.0, 100 MiB, paging/export, adversarial/high-cardinality passed; push workflow skips PR-only same-run A/B and exact PR head passed that check."
    },
    "main_project_integrity": {
      "run": 49243292037,
      "status": "SUCCESS"
    },
    "docs_pr": 211,
    "docs_pr_head": "42ce97c4465980cf678294dc062834b7a06e7d88",
    "docs_project_integrity": {
      "run": 49244434050,
      "status": "SUCCESS"
    },
    "implementation_contract": "docs/75_B4-3_per_Dialog_SDP有效媒体生命周期关联实施合同_2026-12-14.md",
    "inventory": {
      "communications_py_sha": "e9ff228bd21dbf5ce0a1fad4dc3b92b01e74faef",
      "communication_lifecycle_py_sha": "970a675f6d56186890b23c4ff3a210b3b633c448",
      "sdp_py_sha": "dab21a7c0c21c6cd0aa37b581b79c60ddcb08dab"
    },
    "next_package": "B4-3-A characterization tests, followed by a minimal exact tag-set/scope effective-media contract projection into per-Dialog lifecycle.",
    "guardrails": [
      "Reuse current SDP negotiations/effective media contracts; no parser rewrite.",
      "Join same capture scope using Call-ID plus exact unique Dialog tag-set; roles validate where reliable.",
      "Do not join by time/IP/port/SSRC/PT alone.",
      "Preserve fork, m-line/MID, revision and BYE release boundary.",
      "No user playback, MOS, or on-wire loss claim from packet visibility alone.",
      "Start code only after main Parser CI 49243292046 is terminal SUCCESS."
    ],
    "last_docs_head_with_integrity_success": "0af963f044e547635f9ee29349dcd30ecebf9f66",
    "status": "B4-2_MAIN_GATES_CLOSED_B4-3_PLAN_READY_DOCS_PR_211_MERGED",
    "docs_merge_commit": "e687158a1cf629784ef2959e575b8293e8d74b47",
    "docs_post_merge_project_integrity": {
      "run": 49244503983,
      "status": "SUCCESS"
    }
  },
  "latest_main_project_integrity_status": "SUCCESS",
  "latest_main_project_integrity_run": 49847124802,
  "latest_updated": "2026-12-17",
  "latest_b4_3a_pr": 213,
  "latest_b4_3a_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/213",
  "latest_b4_3a_pr_head": "c9fd2032fb0d696b87ae8c2b9832a28c4ab5f93c",
  "latest_b4_3a_parser_ci_run": 49245062402,
  "latest_b4_3a_parser_ci_status": "IN_PROGRESS_ON_EXACT_HEAD; four Python versions and TShark 5.0.0 oracle SUCCESS; performance job currently at same-run base-vs-PR on-demand TCP session-facts A/B after 100 MiB analysis and paging/export passed.",
  "latest_b4_3a_project_integrity_run": 49245062452,
  "latest_b4_3a_project_integrity_status": "SUCCESS",
  "session_state_sync_2026_12_14_b4_3a": {
    "date": "2026-12-14",
    "main_base": "33d80732e18b2f0456fa6b4f2c5506ddb227dd48",
    "pr_number": 213,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/213",
    "pr_branch": "test/b4-3-a-sdp-dialog-lifecycle-characterization",
    "exact_head": "c9fd2032fb0d696b87ae8c2b9832a28c4ab5f93c",
    "changes": [
      "Extended existing forked early-media test to assert unique one-to-one mapping from negotiation tag sets and answer frames to B4-2 opaque Dialog refs.",
      "Added re-INVITE plus matching BYE 2xx characterization to assert non-overlapping effective media intervals and exact release_frame, while lifecycle output remains anonymized.",
      "Tests only; no production parser or service code changed."
    ],
    "validation": {
      "project_integrity": {
        "run": 49245062452,
        "status": "SUCCESS"
      },
      "parser_ci": {
        "run": 49245062402,
        "status": "SUCCESS"
      },
      "python_matrix": {
        "3.10": "592 passed, 2 skipped",
        "3.11": "592 passed, 2 skipped",
        "3.12": "592 passed, 2 skipped",
        "3.13": "592 passed, 2 skipped"
      },
      "tshark_5_0_0_oracle": "SUCCESS",
      "performance_job": {
        "run": 151501100842,
        "status": "SUCCESS",
        "steps": [
          "10 MiB full-vs-diagnostics",
          "10 MiB inline-vs-on-demand",
          "100 MiB on-demand analysis",
          "100 MiB paging/export",
          "same-run 100 MiB base-vs-PR A/B",
          "adversarial TCP interval complexity",
          "high-cardinality reverse/shuffled intervals"
        ],
        "ab": {
          "baseline_peak_rss_median_bytes": 831270912,
          "head_peak_rss_median_bytes": 830396416,
          "peak_rss_reduction_ratio": 0.001052,
          "baseline_elapsed_median_seconds": 30.628986,
          "head_elapsed_median_seconds": 30.224454,
          "elapsed_reduction_seconds": 0.404532
        }
      }
    },
    "next_action": "Let exact-head Parser CI 49245062402 finish. If SUCCESS and PR exact head is unchanged, merge PR #213. If failure, inspect the exact failing step, fix without weakening thresholds, and rerun. After merge, verify main post-merge Parser CI and Project Integrity. Then proceed to B4-3-B minimal per-Dialog effective-media lifecycle projection based on docs/75.",
    "no_merge_reason": "Parser CI remains IN_PROGRESS; the performance and same-run A/B gate has not yet closed.",
    "merge_commit": "33d80732e18b2f0456fa6b4f2c5506ddb227dd48",
    "status": "MERGED_B4_3_A_EXACT_HEAD_GATES_SUCCESS_MAIN_POSTMERGE_PARSER_IN_PROGRESS_AT_SYNC",
    "main_parser_ci": {
      "run": 49255214906,
      "status": "SUCCESS"
    },
    "main_project_integrity_after_code_merge": {
      "run": 49255214945,
      "status": "SUCCESS"
    },
    "docs_review_pr": 215,
    "docs_review_pr_head": "53d6ca9432a620b21a6ab9fbc2289ea67872f85f",
    "docs_review_pr_merge": "9d112def4371af1b491bfe6902679b635e9dea9d",
    "docs_review_integrity": {
      "run": 49255851270,
      "status": "SUCCESS"
    },
    "docs_review_post_merge_integrity": {
      "run": 49255979813,
      "status": "QUEUED_AT_FINAL_SYNC"
    },
    "b4_3_b_contract": "docs/75_B4-3_per_Dialog_SDP有效媒体生命周期关联实施合同_2026-12-14.md",
    "competitive_review": "docs/76_产品竞争力未收尾事项与B4-3-B执行路线_2026-12-14.md"
  },
  "competitive_review_2026_12_14": {
    "document": "docs/77_2026-12-14_当前主线复核_产品竞争力与下一阶段执行基线.md",
    "summary": "B4-3 per-Dialog SDP/media lifecycle projection and bilingual NOC view are merged. Product differentiation is evidence-driven wired-dispatch business workflow, not dissector breadth. Differentiation is plausible but not field-proven.",
    "strengths": [
      "L0-L6 evidence-linked capture, network, transport and wired-dispatch lifecycle workflow",
      "SIP transaction/Dialog/fork, SDP effective media contracts, RTP/RTCP evidence and per-Dialog lifecycle",
      "UDP/TCP/SCTP transport semantics remain distinct",
      "Conservative scope, unknown/candidate handling, frame provenance and privacy-safe NOC projection",
      "Main Python/TShark/performance/integrity automation gates green"
    ],
    "gaps": [
      "RTP stop evaluator and unit tests exist, but trusted policy/continuity/Dialog inputs are not wired in Service and no NOC view exists.",
      "Knowledge rules are synthetic-only: field_confirmed=0, production_verified=0",
      "Authorized sanitized field-PCAP TShark parity remains blocked",
      "Production decoder and deployment/packaging ADR not selected",
      "Public repository LICENSE decision outstanding",
      "100 MiB/file and packet/resource caps remain local Preview limits"
    ],
    "evidence_boundary": "Public releases, issues, manuals and controlled benchmarks are qualitative design/engineering signals, not representative market share or target-site fault-frequency statistics.",
    "status": "UPDATED_AFTER_PR_218_MERGE_5775b3373a06b795e0a9110f764ca5545638c69b"
  },
  "session_state_sync_2026_12_14_post_b4_3": {
    "date": "2026-12-14",
    "source_main": "5775b3373a06b795e0a9110f764ca5545638c69b",
    "open_prs_at_review": 0,
    "merged_work": [
      {
        "pr": 217,
        "work_package": "B4-3-B",
        "merge_commit": "b9de591d169ac7c49defd9cdb08c22a1fdb5848d",
        "result": "per_dialog_media_lifecycle.v1 read-only projection; exact Dialog/scope/frame evidence"
      },
      {
        "pr": 218,
        "work_package": "B4-3-C",
        "merge_commit": "5775b3373a06b795e0a9110f764ca5545638c69b",
        "result": "bilingual per-Dialog NOC lifecycle view; clickable frame evidence; ambiguity/XSS/50-event cap regression"
      }
    ],
    "latest_main_checks": {
      "parser_ci": {
        "run": 49262851601,
        "status": "SUCCESS"
      },
      "project_integrity": {
        "run": 49262851596,
        "status": "SUCCESS"
      }
    },
    "pr_218_exact_head": {
      "head": "401ca7e1d5314c90efe0787f46f12ae580b443e",
      "parser_ci": {
        "run": 49261078755,
        "status": "SUCCESS"
      },
      "project_integrity": {
        "run": 49261078367,
        "status": "SUCCESS"
      },
      "python_matrix": "Python 3.10–3.13 each 601 passed / 2 skipped",
      "tshark_5_0_0": "118 and 46 field comparisons; zero mismatches",
      "performance_and_regression": "10/100 MiB, paging/export, same-run A/B, adversarial and high-cardinality gates SUCCESS"
    },
    "product_maturity": {
      "release": "v0.3.1 local Preview; not production",
      "knowledge_base": "v1.8.0 / 21 rules / 13 active / 8 planned",
      "field_confirmed": 0,
      "production_verified": 0,
      "authorized_field_pcap_parity": "BLOCKED",
      "production_decoder": "NOT_SELECTED"
    },
    "corrections": [
      "Old docs/76, docs/11, docs/README, README and PROJECT_STATE described B4-3-B as not started; superseded by PRs #217/#218.",
      "RTP reason-specific candidate diagnosis is already implemented in current main and KB RTP-FLOW-001 v2; stale backlog item closed.",
      "Further live source audit found netparse/rtp_stop.py and 15 pure unit tests already exist. The actual gap is trusted-input, Service/report and NOC UI integration; old status 'planned' is incomplete."
    ],
    "next_work_package": "DISPATCH-IMS-RTP-STOP-01-INTEGRATION",
    "handoff_document": "docs/77_2026-12-14_当前主线复核_产品竞争力与下一阶段执行基线.md",
    "next_package_guardrail": "Existing pure helper exists; do not rewrite it. Service currently omits expected_media_policy, continuity_evidence and dialog_state, so assessment remains not_assessed. First design trusted policy and collector continuity evidence sources; then exact Dialog/service/report/UI integration. No candidate without those inputs.",
    "rtp_stop_source_audit": {
      "module": "work/NetParse-Ops-Lab/netparse/rtp_stop.py",
      "module_sha": "198ad9439074467af7e7e7167f7b15a318eeca93",
      "test": "work/NetParse-Ops-Lab/tests/test_rtp_stop_assessment.py",
      "test_sha": "59f2270568e5566db6a2e557ba201f044bcbffeb",
      "pure_helper_tests": 15,
      "service": "work/NetParse-Ops-Lab/netparse/service.py",
      "service_sha": "b429792dd0740cf2c0325e325c039eaa717772fe",
      "service_call_arguments": [
        "media_leg",
        "capture_quality"
      ],
      "missing_service_inputs": [
        "expected_media_policy",
        "continuity_evidence",
        "dialog_state"
      ],
      "current_behavior": "not_assessed when policy is absent",
      "ui_sha": "2d3693907edd5a901197f496b03704f704cae076",
      "ui_has_assessment_rendering": false
    },
    "main_after_docs_merge": "4a65135dcd6fb0b8369279c9f3e104c179b9d086",
    "docs_sync_pr": {
      "number": 219,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/219",
      "merged_at": "2026-12-14T12:41:36Z",
      "merge_commit": "63ce526117e9fd7d43bfe32347f9dab905bff06b",
      "exact_head_project_integrity": {
        "run": 49288557345,
        "status": "SUCCESS"
      },
      "post_merge_main_project_integrity": {
        "run": 49288621039,
        "status": "SUCCESS"
      },
      "changes": "docs/77; README; docs/README; docs/11; docs/76 historical note; PROJECT_STATE"
    },
    "latest_parser_ci": {
      "run": 49262851601,
      "status": "SUCCESS",
      "parser_code_head": "5775b3373a06b795e0a9110f764ca5545638c69b",
      "note": "PR #219 was documentation/state only."
    },
    "final_state_pr": {
      "number": 220,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/220",
      "merged_at": "2026-12-14T12:44:26Z",
      "merge_commit": "4a65135dcd6fb0b8369279c9f3e104c179b9d086",
      "exact_head_project_integrity": {
        "run": 49288916461,
        "status": "SUCCESS"
      },
      "post_merge_main_project_integrity": {
        "run": 49289117458,
        "status": "SUCCESS"
      },
      "changes": "README; docs/README; docs/11; docs/77; PROJECT_STATE"
    }
  },
  "latest_docs_sync_merge_commit": "ac5a750ca2a9a761301b13bb1cdacb536b799799",
  "latest_docs_sync_exact_head_project_integrity": {
    "run": 49313270399,
    "status": "SUCCESS"
  },
  "latest_docs_sync_post_merge_project_integrity": {
    "run": 49313339484,
    "status": "SUCCESS"
  },
  "session_state_sync_2026_12_14_rtp_projection": {
    "branch": "docs/2026-12-14-rtp-projection-and-dispatch-roadmap",
    "code_pr": 222,
    "code_head": "a1f53bb1948eb70f62f691cb990323e046556b77",
    "merge_commit": "aa42fa3d9ad27bfd3e5359529ceb36a5335ea380",
    "exact_head_project_integrity": {
      "run": 49295272868,
      "status": "SUCCESS"
    },
    "exact_head_parser_ci": {
      "run": 49295272562,
      "status": "SUCCESS",
      "python": "3.10–3.13; 604 passed/2 skipped each",
      "tshark": "Wireshark 5.0.0 SUCCESS",
      "performance": "10 MiB comparison; 100 MiB full/on-demand; paging/export; same-run base-vs-PR A/B; adversarial and high-cardinality SUCCESS"
    },
    "main_post_merge_project_integrity": {
      "run": 49296921369,
      "status": "SUCCESS"
    },
    "main_post_merge_parser_ci": {
      "run": 49296921660,
      "status": "SUCCESS"
    },
    "next_code_package": "DISPATCH-IMS-RTP-STOP-02-TRUSTED-INPUTS",
    "release_maturity": "v0.3.1 local Preview; KB v1.8.0 21 rules (13 active/8 planned), active synthetic-only, field-confirmed=0, production-verified=0",
    "constraints": [
      "no WSL",
      "no direct main writes",
      "no global RTP timeout",
      "no self-asserted verified=true",
      "unknown evidence remains not_assessed",
      "no inference of audible silence/on-wire loss/physical fault location"
    ]
  },
  "session_state_sync_2026_12_14_rtp_trust_contracts": {
    "branch": "docs/2026-12-14-rtp-trust-contracts-handoff",
    "code_pr": 224,
    "code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/224",
    "code_head": "40af472ee7f80cb534a79b8f597dd254c07c27c2",
    "code_branch": "feat/dispatch-ims-rtp-stop-trust-contracts-2026-12-14",
    "exact_head_project_integrity": {
      "run": 49301229398,
      "status": "SUCCESS"
    },
    "exact_head_parser_ci": {
      "run": 49301229386,
      "status": "SUCCESS",
      "python": "3.10–3.13 each 620 passed / 2 skipped",
      "tshark": "Wireshark 5.0.0 oracle SUCCESS",
      "performance": "10 MiB full/diagnostics and inline/on-demand; 100 MiB full/on-demand; 100 MiB paging/export; same-run A/B; adversarial and high-cardinality all SUCCESS"
    },
    "implementation": [
      "purpose-separated HMAC-SHA256 media_policy and capture_continuity envelopes",
      "site/service/device policy scope, validation reference/version and validity window",
      "explicit VAD and DTX suppression disabled, RTP direction and normalized UTC capture assessment time",
      "exact capture/Section/interface scope and signed collector identity",
      "integer zero drop/truncation/non-monotonic counters; no filter; complete timestamps",
      "timestamp-basis ID and resolution match; coverage spans last RTP to observation end",
      "normalized verifier output only; secret and complete manifest are not returned"
    ],
    "not_yet_done": [
      "protected keyring loading/rotation/revocation in Service",
      "collector attestation issuance and registration",
      "trusted timestamp-basis derivation from actual CaptureObservation",
      "exact Dialog active/held/released/fork/SDP revision mapping into Service",
      "production/field validation"
    ],
    "next_code_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION",
    "product_boundary": "Until protected keyring, registered issuers, signed live collector records and exact Dialog/time context are wired to Service, existing app must keep RTP-stop assessment not_assessed.",
    "constraints": [
      "no WSL",
      "no direct main writes",
      "no per-request verified=true",
      "no global RTP silence timeout",
      "no candidate without authenticated policy and continuity",
      "no inference of audible silence, on-wire loss or physical fault location"
    ],
    "main_code_merge_commit": "8e9a70b2c6b526de212b68c6b30db7f38bacbf3f",
    "code_pr_status": "MERGED",
    "main_post_merge_project_integrity": {
      "run": 49304624117,
      "status": "SUCCESS"
    },
    "main_post_merge_parser_ci": {
      "run": 49303022279,
      "status": "SUCCESS",
      "product_code_merge": "8e9a70b2c6b526de212b68c6b30db7f38bacbf3f"
    },
    "main_head": "96e5a77da822188fe6e09142a1fe2c7763cd7cb2",
    "final_docs_sync_pr": 226,
    "final_docs_sync_merge": "96e5a77da822188fe6e09142a1fe2c7763cd7cb2"
  },
  "latest_execution_baseline_doc": "docs/92_通信运维筛选恢复与窄屏体验优化实施计划_2026-12-17.md",
  "session_state_sync_2026_12_14_global_ops_refresh": {
    "date": "2026-12-14",
    "source_main": "96e5a77da822188fe6e09142a1fe2c7763cd7cb2",
    "code_pr": 228,
    "code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/228",
    "code_head": "b7aee1a1531469d48deb40c72c1c1889669979df",
    "code_merge": "02d07ee6d95e0d568e01fe0e20a6cb0f5e3e41d0",
    "code_branch": "feat/dispatch-ims-rtp-service-provider-2026-12-14",
    "exact_head_parser_ci": {
      "run": 49310312476,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49310312613,
      "status": "SUCCESS"
    },
    "main_post_merge_project_integrity": {
      "run": 49311655475,
      "status": "SUCCESS"
    },
    "main_post_merge_parser_ci": {
      "run": 49311655638,
      "status": "SUCCESS"
    },
    "research_addendum": "docs/research/dispatch_oss_operator_signal_refresh_2026-12-14_addendum.md",
    "global_plan": "docs/79_有线调度通信运维工具全局架构校准_开源证据与下一阶段执行基线_2026-12-14.md",
    "handoff": "docs/conversations/2026-12-14_通信运维工具全局复核与GitHub接续纪要.md",
    "docs_branch": "docs/2026-12-14-final-pr230-handoff-sync",
    "docs_sync_status": "PR #230 final status sync merged; follow-up session index refresh in current docs PR",
    "architecture_decisions": [
      "Retain L0-L6 and dual entrypoints; no rebuild.",
      "Capture quality/observation scope first.",
      "Reuse D2.5-A A0-A4; do not reimplement transport parsers.",
      "After Stage02B RTP-stop trusted Service integration, proceed to D2.5-B common Finding/KB closure.",
      "No protocol expansion without field/independent operator evidence and a validated integration gap."
    ],
    "product_maturity": {
      "release": "v0.3.1 local Preview",
      "knowledge_base": "v1.8.0 / 21 rules / 13 active / 8 planned",
      "active_rule_validation": "synthetic_regression_only",
      "field_confirmed": 0,
      "production_verified": 0,
      "D1_A": "BLOCKED",
      "D1_C": "NOT_SELECTED"
    },
    "next_action": "Implement protected server-side key storage and issuer allowlist with rotation/revocation; wire registered collector attestations and trusted CaptureObservation timestamp basis into Service; resolve exactly one policy + continuity envelope for the exact Dialog/fork/SDP/media epoch; add fail-closed report/NOC output and positive/negative/unknown integration tests. Keep not_assessed until every trust input is authenticated.",
    "final_main": "8012b33b97e99eb5da5197a723c55a570d30b0fd",
    "docs_pr": 230,
    "docs_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/230",
    "docs_pr_head": "86c431eacc457a8eb04a9918f7404b2062fe094b",
    "docs_pr_merge": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "docs_exact_head_project_integrity": {
      "run": 49313270399,
      "status": "SUCCESS"
    },
    "docs_main_post_merge_project_integrity": {
      "run": 49313339484,
      "status": "SUCCESS"
    },
    "docs_final_state_sync_commit": "654d41c74a58ada667778b3d1fac1b9a419be027",
    "final_main_at_sync": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e"
  },
  "latest_session_memo": "docs/conversations/2026-12-18_RTP-Finding投影计数与界面接续纪要.md",
  "previous_last_session_2026_12_14": {
    "date": "2026-12-14",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION",
    "latest_main_head": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "code_pr_number": 228,
    "code_pr_head": "b7aee1a1531469d48deb40c72c1c1889669979df",
    "code_pr_merge": "02d07ee6d95e0d568e01fe0e20a6cb0f5e3e41d0",
    "exact_head_parser_ci": {
      "run": 49310312476,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49310312613,
      "status": "SUCCESS"
    },
    "main_parser_ci": {
      "run": 49311655638,
      "status": "SUCCESS"
    },
    "main_project_integrity": {
      "run": 49311655475,
      "status": "SUCCESS"
    },
    "docs_pr_number": 230,
    "docs_pr_head": "86c431eacc457a8eb04a9918f7404b2062fe094b",
    "docs_pr_merge": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "docs_exact_head_integrity": {
      "run": 49313270399,
      "status": "SUCCESS"
    },
    "main_project_integrity_after_docs_merge": {
      "run": 49313339484,
      "status": "SUCCESS"
    },
    "completed_work": [
      "PR #228 merged: application-side RtpStopTrustProvider and CaptureTimestampBasis boundary.",
      "Market/community evidence addendum and docs/79 global architecture/implementation plan merged.",
      "README, docs index, roadmap, control tower, PROJECT_STATE and final session handoff synchronized via PR #229/#230.",
      "PR #228 main post-merge Parser CI/Project Integrity and PR #229/#230 exact-head and main post-merge Project Integrity all SUCCESS."
    ],
    "next_action": "Implement protected server-side key storage and issuer allowlist with rotation/revocation; wire registered collector attestations and trusted CaptureObservation timestamp basis into Service; resolve exactly one signed media policy + continuity envelope for the exact Dialog/fork/SDP/media epoch; add fail-closed report/NOC output and positive/negative/unknown integration tests. Keep not_assessed until every trust input is authenticated.",
    "code_main_head": "02d07ee6d95e0d568e01fe0e20a6cb0f5e3e41d0",
    "final_main_head": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "final_docs_pr_merge": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e"
  },
  "last_updated_at": "2026-12-17",
  "market_research_refresh_2026_12_15": {
    "document": "docs/research/dispatch_oss_market_signal_refresh_2026-12-15.md",
    "date": "2026-12-15",
    "conclusions": [
      "Community/GitHub signals are qualitative, not market share or failure-frequency statistics.",
      "Keep distinct roles: TShark oracle, sngrep ladder, VoIPmonitor capture telemetry, heplify HEP agent, HOMER HEP ingest/storage/query, Arkime/Malcolm/Zeek search, PcapPlusPlus reassembly comparator.",
      "Prioritize capture trust and stage-of-failure explanation before protocol breadth."
    ],
    "next_use": "Create synthetic regression only after verifying a concrete NetParse code/test gap."
  },
  "latest_session": {
    "date": "2026-12-16",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "base_main": "fab32a408965d6d52142c103e2a0eb3baa5d8136",
    "branch": "feat/02b7-api-exception-redaction-2026-12-16",
    "status": "PR264_OPEN_DRAFT_FINAL_DOCS_SYNC_EXACT_HEAD_CHECKS_PENDING; UX02A_PR263_MERGED",
    "completed_work": [
      "Merged UX-02A PR #263 at main fab32a408965d6d52142c103e2a0eb3baa5d8136; exact-head Parser CI 49798567210 and Project Integrity 49798567297 SUCCESS.",
      "Verified main post-merge Project Integrity 49799937077 SUCCESS; main Parser CI 49799937036 was still in progress at sync.",
      "Audited API single analyze, batch analyze, packet detail and sample routes; identified catch-all exception text and seek-error text being returned to clients.",
      "Updated API responses to use stable static messages for unexpected exceptions and upload seek failures.",
      "Added test_unexpected_analysis_exceptions_are_redacted_from_api_responses with a synthetic private marker across four endpoint paths.",
      "Refreshed mature-tool research with current Wireshark, sngrep, HOMER, Arkime and VoIPmonitor release/issue signals and recorded decisions in docs/research.",
      "Updated docs/88, docs/90, docs/11, README and docs index; created the dated session handoff.",
      "Second-pass review found internal ValueError and JSONDecodeError response leaks missed by the initial catch-all-only fix.",
      "Changed analyze, batch and packet-detail internal ValueError handling to fixed safe messages; preserved separately reviewed ReportStoreError status messages; sanitized batch metadata and upload seek errors.",
      "Added test_unexpected_value_errors_are_redacted_from_api_responses with a secret marker across /api/analyze, /api/analyze-batch, /api/packet-detail and /api/sample; retained RuntimeError regression.",
      "CI found a ValueError regression-test fixture omission: the batch path had not patched analyze_capture_batch. Fixed on b8171b2; Python 3.10 and 3.13 passed on that intermediate head.",
      "Added malformed JSON marker coverage for single-capture context, batch capture-points metadata and packet-detail capture warnings.",
      "Updated docs/88, docs/11, docs/90-linked UX notes, README, docs index, research report, handoff memo and machine state to record the exact scope and CI feedback.",
      "Reviewed sngrep issue #275 comments and PR #564: separately documented QinQ/multi-tag VLAN and VXLAN; added explicit capability boundary and capture-quality follow-up, without adding new P0.",
      "Recorded sngrep #504 logical-node display request and #510 SCTP request as qualitative community signals; prohibited automatic endpoint merging and overclaiming full SCTP diagnostics."
    ],
    "non_changes": [
      "No parser, trust verifier/provider, Dialog/SDP correlation, Finding schema/rules, KB, TCP, report/export schema or version changes.",
      "No change to batch single-capture trust boundary or fail-closed RTP-stop semantics."
    ],
    "validation": {
      "ux02a_pr263_exact_head_parser_ci": {
        "run": 49798567210,
        "status": "SUCCESS"
      },
      "ux02a_pr263_exact_head_project_integrity": {
        "run": 49798567297,
        "status": "SUCCESS"
      },
      "main_post_merge_parser_ci": {
        "run": 49799937036,
        "status": "SUCCESS"
      },
      "main_post_merge_project_integrity": {
        "run": 49799937077,
        "status": "SUCCESS"
      },
      "pr264_exact_head_parser_ci": "PENDING_AFTER_FINAL_DOCS_AND_STATE_SYNC",
      "pr264_exact_head_project_integrity": "PENDING_AFTER_FINAL_DOCS_AND_STATE_SYNC"
    },
    "remaining_02b7": [
      "Service logs, tracebacks, host provider-record diagnostics and report/JSON export privacy redaction plus API/report parity",
      "Integrated Finding/Evidence/UI cardinality and resource caps",
      "Full Service/API/export/UI unknown/ambiguity parity",
      "Final 02B.7 Definition of Done and main post-merge gates"
    ],
    "stage_order": {
      "phase1": "02B.7 remains sole engineering P0 until full DoD",
      "phase2": "docs/91 D2.5-B1 KB-A0–A4 remains BACKLOG until 02B.7 closes",
      "phase3": "Complete UX-02 business-readable result page after KB audit",
      "phase4": "Build common troubleshooting guide and handoff report after full UX-02"
    },
    "maturity": {
      "release": "v0.3.1 local Preview; non-production",
      "kb": "21 rules / 13 active, 8 planned; active synthetic-regression-only",
      "field_confirmed": 0,
      "production_verified": 0
    },
    "next_action": "Refresh final PR #264 live head and exact-head Parser CI + Project Integrity after this additional OSS research/document sync. Merge only if both latest-head gates pass. Continue remaining 02B.7 privacy/resource/unknown-ambiguity gates.",
    "pr": 264,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/264",
    "head": "e9943ac5977cd55aaeb02a0586c00b828371166f",
    "main_post_merge": "fab32a408965d6d52142c103e2a0eb3baa5d8136",
    "handoff": "docs/conversations/2026-12-16_02B7_API异常脱敏与上游信号刷新纪要.md",
    "branch_head_before_state_update": "664deb412cb42f27c24f83b660fe47706f9e32f2",
    "latest_code_commit": "e9943ac5977cd55aaeb02a0586c00b828371166f",
    "latest_api_commit": "b0d9d70ceab248beb380af3ef130a2b801a57bc9",
    "latest_test_commit": "2dca9a08e5ad482b2fa73950d4160cdceddf1079",
    "additional_regression_test": "test_unexpected_value_errors_are_redacted_from_api_responses",
    "value_error_redaction": "implemented; exact-head CI pending",
    "additional_regression_tests": [
      "test_unexpected_analysis_exceptions_are_redacted_from_api_responses",
      "test_unexpected_value_errors_are_redacted_from_api_responses",
      "test_malformed_request_json_is_redacted_from_api_responses"
    ],
    "previous_head_ci": {
      "head": "e9943ac5977cd55aaeb02a0586c00b828371166f",
      "parser_run": 49802758011,
      "parser_status": "IN_PROGRESS_AT_PRE_STATE_SYNC",
      "project_integrity_run": 49802758469,
      "project_integrity_status": "SUCCESS"
    },
    "oss_research": {
      "sngrep_issue_275": {
        "created": "2019-07-11",
        "updated": "2026-08-24",
        "finding": "maintainer discussion distinguishes QinQ/multi-tag VLAN from AWS VXLAN capture"
      },
      "sngrep_pr_564": {
        "created": "2026-08-24",
        "updated": "2026-11-25",
        "state": "OPEN_NOT_MERGED_AT_REVIEW",
        "purpose": "nested VLAN / Q-in-Q parsing fix"
      },
      "sngrep_issue_504": "logical IP / node column request; future aliasing must be explicit topology map",
      "sngrep_issue_510": "SCTP support request; keep current NetParse capability claim at SCTP chunk facts",
      "decision": "separate single VLAN, QinQ/multi-tag VLAN and VXLAN test fixtures; unknown encapsulation must not be interpreted as no application traffic"
    },
    "latest_docs_changes": [
      "docs/research/dispatch_api_error_redaction_and_upstream_refresh_2026-12-16.md",
      "docs/90_通信数通运维工具用户体验与结果展示优化计划_2026-12-15.md",
      "docs/88_02B7_端到端集成验收与可见Finding呈现计划_2026-12-15.md",
      "README.md",
      "docs/README.md",
      "docs/conversations/2026-12-16_02B7_API异常脱敏与上游信号刷新纪要.md"
    ]
  },
  "last_session_date": "2026-12-17",
  "previous_last_session_2026_12_15_before_final_sync": {
    "date": "2026-12-14",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION",
    "latest_main_head": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "code_pr_number": 228,
    "code_pr_head": "b7aee1a1531469d48deb40c72c1c1889669979df",
    "code_pr_merge": "02d07ee6d95e0d568e01fe0e20a6cb0f5e3e41d0",
    "exact_head_parser_ci": {
      "run": 49310312476,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49310312613,
      "status": "SUCCESS"
    },
    "main_parser_ci": {
      "run": 49311655638,
      "status": "SUCCESS"
    },
    "main_project_integrity": {
      "run": 49311655475,
      "status": "SUCCESS"
    },
    "docs_pr_number": 230,
    "docs_pr_head": "86c431eacc457a8eb04a9918f7404b2062fe094b",
    "docs_pr_merge": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "docs_exact_head_integrity": {
      "run": 49313270399,
      "status": "SUCCESS"
    },
    "main_project_integrity_after_docs_merge": {
      "run": 49313339484,
      "status": "SUCCESS"
    },
    "completed_work": [
      "PR #228 merged: application-side RtpStopTrustProvider and CaptureTimestampBasis boundary.",
      "Market/community evidence addendum and docs/79 global architecture/implementation plan merged.",
      "README, docs index, roadmap, control tower, PROJECT_STATE and final session handoff synchronized via PR #229/#230.",
      "PR #228 main post-merge Parser CI/Project Integrity and PR #229/#230 exact-head and main post-merge Project Integrity all SUCCESS."
    ],
    "next_action": "Implement protected server-side key storage and issuer allowlist with rotation/revocation; wire registered collector attestations and trusted CaptureObservation timestamp basis into Service; resolve exactly one signed media policy + continuity envelope for the exact Dialog/fork/SDP/media epoch; add fail-closed report/NOC output and positive/negative/unknown integration tests. Keep not_assessed until every trust input is authenticated.",
    "code_main_head": "02d07ee6d95e0d568e01fe0e20a6cb0f5e3e41d0",
    "final_main_head": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e",
    "final_docs_pr_merge": "ca0e3c8efe156eb8c1ef7edee77c0f841b0e7d7e"
  },
  "latest_main_sync_commit": "fab32a408965d6d52142c103e2a0eb3baa5d8136",
  "session_state_sync_2026_12_15_02b3": {
    "date": "2026-12-15",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.4",
    "latest_main_head": "ac5a750ca2a9a761301b13bb1cdacb536b799799",
    "code_pr_number": 237,
    "code_pr_head": "da856fc25d78ddb2db1dd5d21a89cb67f0632663",
    "code_pr_merge": "f3eecc177aaaca978bc82df629de2e4f2c63c6cb",
    "exact_head_parser_ci": {
      "run": 49344280746,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49344280728,
      "status": "SUCCESS"
    },
    "main_parser_ci": {
      "run": 49346014222,
      "status": "SUCCESS"
    },
    "main_project_integrity": {
      "run": 49346968365,
      "status": "SUCCESS"
    },
    "docs_pr_number": 239,
    "docs_pr_merge": "ac5a750ca2a9a761301b13bb1cdacb536b799799",
    "docs_exact_head_project_integrity": {
      "run": 49346693357,
      "status": "SUCCESS"
    },
    "docs_main_post_merge_integrity": {
      "run": 49346968365,
      "status": "SUCCESS"
    },
    "completed_work": [
      "02B.3 immutable trusted-bootstrap collector/sensor/site registry merged",
      "PR #237 exact-head and main post-merge Parser CI/Project Integrity all SUCCESS",
      "Python 3.10–3.13 each 658 passed / 2 skipped; TShark 5.0.0 selected suites pass",
      "10 MiB, 100 MiB, paging/export, A/B, adversarial and high-cardinality TCP benchmarks pass",
      "PR #239 final docs and state sync merged to main"
    ],
    "critical_runtime_boundary": "service.py still does not call resolve_rtp_stop_trust_inputs and has no authenticated policy/continuity provider wired to NOC; RTP-stop remains not_assessed.",
    "next_action": "Begin 02B.4 Trusted Capture Time Provenance using docs/84 and existing D2.4 ClockEvidence. Authenticate host UTC separately from capture clock calibration. Do not trust client CaptureContext validity=verified.",
    "latest_session_memo": "docs/conversations/2026-12-15_02B3_CollectorRegistry实现与CI接续纪要.md",
    "baseline_doc": "docs/81_有线调度通信运维故障归因架构与实施基线_2026-12-15.md",
    "next_design_doc": "docs/84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md"
  },
  "capture_clock_02b4_2026_12_15": {
    "date": "2026-12-15",
    "branch": "feat/dispatch-02b4-trusted-capture-clock-2026-12-15",
    "pr": 240,
    "url": "https://github.com/yqh-core/netparse-ops-lab/pull/240",
    "base_main": "94b0455fcd9cf4ba8c69bf9c3fa83882818a34e5",
    "validated_head": "6ae638a99d5acbd24a72d5e825dad6fbd86e3ca0",
    "merge_commit": "2daab1734fad666765addf097897a76f5a0ec2e0",
    "status": "MERGED_MAIN_ALL_EXACT_HEAD_AND_POST_MERGE_GATES_GREEN",
    "exact_head_parser_ci": {
      "run": 49471922071,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49471922098,
      "status": "SUCCESS"
    },
    "main_post_merge_parser_ci": {
      "run": 49473203092,
      "status": "SUCCESS"
    },
    "main_post_merge_project_integrity": {
      "run": 49473203073,
      "status": "SUCCESS"
    },
    "implemented": [
      "host-injected TrustedUtcTimeSource/TrustedUtcReading",
      "signed capture_clock_calibration purpose and 30-day envelope lifetime",
      "existing protected allowlist/key resolver/keyring and collector registry reused",
      "exact input SHA-256, capture_id, PCAPNG Section/interface, collector/sensor/site binding",
      "existing ClockEvidence reused, verified UTC-to-UTC only",
      "key, signed record and collector registry validity cover the whole host UTC uncertainty interval",
      "raw timestamps preserved; normalized UTC window only when calibration covers the whole observation interval"
    ],
    "tests_and_gates": {
      "python_matrix": "Python 3.10–3.13 SUCCESS",
      "tshark_5_0_0": "46 selected field comparisons; 0 value/offset/width mismatches; SUCCESS",
      "tcp_10_mib": "full vs diagnostics-only SUCCESS; inline vs on-demand SUCCESS",
      "tcp_100_mib": "full on-demand SUCCESS; 82,578 packet baseline fixture; report 98,183,248 bytes; elapsed 32.217649 s; peak RSS 830,832,640 bytes",
      "paging_export": "analysis 34.64189 s; page-query median 8.365 ms; full export 2.748841 s; peak RSS 564,477,952 bytes; SUCCESS",
      "same_run_ab": "baseline RSS 831,432,704 B; PR RSS 830,457,856 B; reduction 974,848 B / 0.1172%; elapsed 32.232510 s -> 32.215101 s; report bytes delta 0; semantic parity true; SUCCESS",
      "adversarial_intervals": "SUCCESS",
      "high_cardinality": "16k/32k/64k reverse-disjoint and random-shuffle; full and diagnostics-only; SUCCESS"
    },
    "runtime_boundary": "No production service.py/NOC wiring; no production host UTC/calibration provider or vendor KMS/Vault/workload identity; no authorized field validation. RTP-stop remains not_assessed.",
    "research_document": "docs/research/dispatch_02b4_clock_provenance_and_operator_signal_addendum_2026-12-15.md",
    "design_document": "docs/84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md",
    "handoff": "docs/conversations/2026-12-15_02B4_TrustedCaptureClock_实施与CI接续纪要.md",
    "next_action": "Start 02B.5 exact Dialog/Fork/SDP revision/MediaLeg runtime wiring from main 2daab1734fad666765addf097897a76f5a0ec2e0."
  },
  "session_state_sync_2026_12_15_02b4": {
    "date": "2026-12-15",
    "branch": "feat/dispatch-02b4-trusted-capture-clock-2026-12-15",
    "pr": 240,
    "url": "https://github.com/yqh-core/netparse-ops-lab/pull/240",
    "base_main": "94b0455fcd9cf4ba8c69bf9c3fa83882818a34e5",
    "validated_head": "6ae638a99d5acbd24a72d5e825dad6fbd86e3ca0",
    "merge_commit": "2daab1734fad666765addf097897a76f5a0ec2e0",
    "status": "MERGED_MAIN_ALL_EXACT_HEAD_AND_POST_MERGE_GATES_GREEN",
    "exact_head_parser_ci": {
      "run": 49471922071,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49471922098,
      "status": "SUCCESS"
    },
    "main_post_merge_parser_ci": {
      "run": 49473203092,
      "status": "SUCCESS"
    },
    "main_post_merge_project_integrity": {
      "run": 49473203073,
      "status": "SUCCESS"
    },
    "implemented": [
      "host-injected TrustedUtcTimeSource/TrustedUtcReading",
      "signed capture_clock_calibration purpose and 30-day envelope lifetime",
      "existing protected allowlist/key resolver/keyring and collector registry reused",
      "exact input SHA-256, capture_id, PCAPNG Section/interface, collector/sensor/site binding",
      "existing ClockEvidence reused, verified UTC-to-UTC only",
      "key, signed record and collector registry validity cover the whole host UTC uncertainty interval",
      "raw timestamps preserved; normalized UTC window only when calibration covers the whole observation interval"
    ],
    "tests_and_gates": {
      "python_matrix": "Python 3.10–3.13 SUCCESS",
      "tshark_5_0_0": "46 selected field comparisons; 0 value/offset/width mismatches; SUCCESS",
      "tcp_10_mib": "full vs diagnostics-only SUCCESS; inline vs on-demand SUCCESS",
      "tcp_100_mib": "full on-demand SUCCESS; 82,578 packet baseline fixture; report 98,183,248 bytes; elapsed 32.217649 s; peak RSS 830,832,640 bytes",
      "paging_export": "analysis 34.64189 s; page-query median 8.365 ms; full export 2.748841 s; peak RSS 564,477,952 bytes; SUCCESS",
      "same_run_ab": "baseline RSS 831,432,704 B; PR RSS 830,457,856 B; reduction 974,848 B / 0.1172%; elapsed 32.232510 s -> 32.215101 s; report bytes delta 0; semantic parity true; SUCCESS",
      "adversarial_intervals": "SUCCESS",
      "high_cardinality": "16k/32k/64k reverse-disjoint and random-shuffle; full and diagnostics-only; SUCCESS"
    },
    "runtime_boundary": "No production service.py/NOC wiring; no production host UTC/calibration provider or vendor KMS/Vault/workload identity; no authorized field validation. RTP-stop remains not_assessed.",
    "research_document": "docs/research/dispatch_02b4_clock_provenance_and_operator_signal_addendum_2026-12-15.md",
    "design_document": "docs/84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md",
    "handoff": "docs/conversations/2026-12-15_02B4_TrustedCaptureClock_实施与CI接续纪要.md",
    "next_action": "Start 02B.5 exact Dialog/Fork/SDP revision/MediaLeg runtime wiring from main 2daab1734fad666765addf097897a76f5a0ec2e0."
  },
  "latest_docs_sync_branch": "docs/2026-12-15-02b7-market-refresh-acceptance-plan",
  "latest_docs_sync_initial_head": "8ad6d1241cd2038ef339227d6df3d9e4a8122b10",
  "dispatch_02b6_implementation_2026_12_15": {
    "status": "MERGED_MAIN_CI_GREEN_EXACT_HEAD",
    "pr": 244,
    "url": "https://github.com/yqh-core/netparse-ops-lab/pull/244",
    "head": "f838e5437e3b6e655c7ab48475a056ac68bdc2d8",
    "merge": "b9e0c2a8fdcff0cfe4de70a278bd19a67e0369d6",
    "exact_head_parser_ci": {
      "run": 49543814851,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49543814833,
      "status": "SUCCESS"
    },
    "main_post_merge_project_integrity": {
      "run": 49545586994,
      "status": "SUCCESS"
    },
    "main_post_merge_parser_ci": {
      "run": 49545586981,
      "status": "IN_PROGRESS_AT_LAST_CHECK"
    },
    "scope": "Candidate-only RTP-stop projection into transport-finding.v1; LOW confidence, UNKNOWN business severity, DERIVED/candidate; opaque refs and last-RTP evidence; unknown/not_assessed/not_triggered never create Finding; no external NOC."
  },
  "latest_docs_sync_head": "7022049690d77d6d0709d4a0b6d8acee251fcd4b",
  "market_research_refresh_2026_12_15_postmerge": {
    "date": "2026-12-15",
    "document": "docs/research/dispatch_oss_market_signal_postmerge_2026-12-15.md",
    "facts": {
      "homer": "11.0.392 released; #1160/#1162 closed and fixes listed in release notes",
      "heplify": "2.1.2; #422 open RTCP BPF/filter concern; #411 closed",
      "sngrep": "1.10.0 with codec/media inspector/RTPengine/HEP TCP additions; #275 QinQ open signal",
      "pcapplusplus": "26.07; #2444 open unknown PCAPNG LinkType crash report"
    },
    "next": "Use issue reports as test candidates only; no claim NetParse has same bug."
  },
  "session_state_sync_2026_12_15_ux01": {
    "main_head": "ad9fda67341b4db1eeda89c015fb6755ff4e90e6",
    "session_memo": "docs/conversations/2026-12-15_UX01_operator-first首轮实施与02B7接续.md",
    "ux_plan": "docs/90_通信数通运维工具用户体验与结果展示优化计划_2026-12-15.md",
    "ux_research": "docs/research/operator_ux_community_signal_2026-12-15.md",
    "practice_requirements": "docs/89_实战案例提炼_IMS_Cx-SIP注册诊断与群组呼叫关联_2026-12-15.md",
    "ux_pr": {
      "number": 256,
      "branch": "feat/operator-ux-01-final-2026-12-15",
      "head": "725191c53acffc4b5b3101564360e73fc310f7f7",
      "merge_sha": "ad9fda67341b4db1eeda89c015fb6755ff4e90e6",
      "status": "MERGED"
    },
    "exact_head": {
      "parser_ci": {
        "run": 49555932503,
        "status": "SUCCESS"
      },
      "project_integrity": {
        "run": 49555932502,
        "status": "SUCCESS"
      }
    },
    "post_merge": {
      "parser_ci": {
        "run": 49557604490,
        "status": "SUCCESS"
      },
      "project_integrity": {
        "run": 49557604391,
        "status": "SUCCESS"
      }
    },
    "superseded_prs": [
      252,
      255
    ],
    "ux_changes": [
      "First-use flow: load capture → optional troubleshooting focus → analyze; Analyze button beside scenario selector.",
      "TCP analysis mode remains visible; default full unchanged.",
      "Three experimental multi-point SIP transaction/Dialog/RTCP controls collapsed by default.",
      "File input help linked with aria-describedby; selected count announced with aria-live.",
      "Capture quality/evidence coverage precedes aggregate metrics.",
      "Four default communication counters; advanced protocol counts preserved on demand.",
      "Bilingual UI and keyboard focus/narrow-screen presentation; raw packet/field/bytes drilldown preserved."
    ],
    "maturity": "v0.3.1 local Preview, non-production. KB active synthetic-only. field-confirmed=0; production-verified=0.",
    "next_p0": "02B.7 fail-closed negative matrix, unknown/ambiguity, scope/batch isolation, privacy/resource caps, API/export/UI parity, full gates."
  },
  "session_state_sync_2026_12_16_02b7_batch": {
    "date": "2026-12-16",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "base_main": "01cf44b71de39c2c746f929aa2d05522e415f02a",
    "branch": "feat/02b7-batch-trust-boundary-and-api-parity-2026-12-16",
    "pr": 259,
    "status": "MERGED_MAIN_PR_AND_EXACT_HEAD_GATES_SUCCESS_MAIN_POSTMERGE_PARSER_RUNNING",
    "completed_work": [
      "Re-read live main, 02B.7 end-to-end acceptance contract, trust runtime implementation, API, batch service and existing negative/unit suites.",
      "Confirmed RtpStopTrustRuntime is explicitly single-capture-only; /api/analyze injects host runtime while /api/analyze-batch intentionally does not reuse it.",
      "Added batch API regression: configured host runtime is not called for two identical synthetic dispatch PCAPNG files; each file retains independent capture scope; assessments remain not_assessed; no RTP-stop Finding is emitted; client clock.validity=verified metadata cannot enable the trusted path.",
      "Added single-capture on-demand API + streamed JSON export regression: normalized transport-finding.v1 is identical in API and export, with HMAC key bytes absent.",
      "Added API boundary comment and updated docs/88, docs/README, README and dated handoff.",
      "Added full analyze_capture() integration regressions for clock and signed-record provider exceptions; verifies not_assessed, 0 Finding, sanitized reason codes and no exception secret text in serialized reports.",
      "Added full analyze_capture() service negatives for tampered policy signature, expired media-policy envelope, and unregistered collector; each must remain not_assessed and emit zero Finding.",
      "Corrected the unregistered-collector negative test to assert the collector registry's actual stable reason code capture_continuity_collector_unregistered; no implementation logic was changed."
    ],
    "non_changes": [
      "No RTP-stop runtime expansion to batch; this is intentionally deferred until a per-capture trust contract exists.",
      "No parser, correlation, trust verification algorithm, Finding schema/rules, confidence/severity, KB or TCP changes.",
      "No production/field-validation claim and no version bump."
    ],
    "source_paths": [
      "work/NetParse-Ops-Lab/netparse/api.py",
      "work/NetParse-Ops-Lab/tests/test_rtp_stop_service_integration.py",
      "docs/88_02B7_端到端集成验收与可见Finding呈现计划_2026-12-15.md",
      "docs/conversations/2026-12-16_02B7_Batch信任边界与API导出一致性实施接续纪要.md"
    ],
    "test_names": [
      "test_batch_api_keeps_single_capture_trust_runtime_isolated_per_file",
      "test_single_capture_on_demand_api_and_json_export_keep_identical_rtp_finding",
      "test_full_analyze_capture_fails_closed_and_sanitizes_clock_provider_exceptions",
      "test_full_analyze_capture_fails_closed_and_sanitizes_record_provider_exceptions",
      "test_full_analyze_capture_rejects_tampered_policy_signature_before_finding_projection",
      "test_full_analyze_capture_rejects_expired_policy_record_before_finding_projection",
      "test_full_analyze_capture_rejects_unregistered_collector_before_policy_lookup"
    ],
    "validation": {
      "previous_head_parser_ci": "FAILURE: one assertion expected incorrect reason-code prefix",
      "fix_commit": "21678710acc690c2b34b3f6c5221e4581ba72f7f",
      "latest_head_parser_ci": "PENDING",
      "latest_head_project_integrity": "PENDING",
      "main_post_merge": "NOT_APPLICABLE_UNTIL_MERGED"
    },
    "engineering_p0": "02B.7 remains the sole engineering P0. Remaining: fail-closed negative matrix/clock-provider errors, unknown and ambiguity, exact per-Dialog scope isolation across sections/interfaces, privacy/resource caps and complete API/export/UI parity, then all exact-head and main post-merge gates.",
    "next_action": "Confirm new-head Parser CI and Project Integrity after the reason-code correction and final docs/state sync; only merge PR #259 after all test and performance gates are green.",
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/259",
    "head_before_final_state_sync": "f25aeadea2781964535d8f2754c37466cc719136",
    "merge_sha": "5a96dfcd5aec6dbbb7d1dd816e37aa12443c8ba0",
    "exact_head": "0ba3ca59d962943f33d39943b70ce015f0a1183e",
    "exact_head_parser_ci": {
      "run": 49721076322,
      "status": "SUCCESS"
    },
    "exact_head_project_integrity": {
      "run": 49721076352,
      "status": "SUCCESS"
    },
    "main_post_merge_project_integrity": {
      "run": 49722162342,
      "status": "SUCCESS"
    },
    "main_post_merge_parser_ci": {
      "run": 49722162329,
      "status": "IN_PROGRESS_AT_SYNC"
    },
    "product_maturity": "v0.3.1 local Preview / non-production; KB active synthetic-only; field-confirmed=0; production-verified=0"
  },
  "session_state_sync_2026_12_16_02b7_clock_key_negative": {
    "date": "2026-12-16",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "main_head": "5a96dfcd5aec6dbbb7d1dd816e37aa12443c8ba0",
    "branch": "feat/02b7-clock-key-continuity-negative-e2e-2026-12-16",
    "pr": 260,
    "status": "PR_OPEN_EXACT_HEAD_CHECKS_RUNNING",
    "prior_slice": {
      "pr": 259,
      "merge_sha": "5a96dfcd5aec6dbbb7d1dd816e37aa12443c8ba0",
      "exact_head_parser_ci": {
        "run": 49721076322,
        "status": "SUCCESS"
      },
      "exact_head_project_integrity": {
        "run": 49721076352,
        "status": "SUCCESS"
      },
      "main_post_merge_project_integrity": {
        "run": 49722162342,
        "status": "SUCCESS"
      },
      "main_post_merge_parser_ci": {
        "run": 49722162329,
        "status": "IN_PROGRESS_AT_SYNC"
      }
    },
    "completed_work": [
      "Confirmed PR #259 merged and exact-head Parser CI / Project Integrity both SUCCESS.",
      "Confirmed main post-merge Project Integrity SUCCESS; main Parser CI was still running, with Python 3.10–3.13 and TShark oracle success already observed at sync time.",
      "Continued 02B.7 in a new branch from merged main; added nine full analyze_capture() synthetic negative tests for clock digest/sensor/calibration-window, wrong-purpose policy key, policy scope, signed drop/filter/continuity scope, and revoked Collector registration.",
      "Added correctly re-signed mutated envelopes so scope/drop/filter tests reach the intended verifier path and cannot pass merely because an HMAC is invalid.",
      "Updated docs/88, created docs/91 KB audit plan (BACKLOG only), refreshed README/docs index/docs/11 and a dated handoff.",
      "Kept PR #258 UX-02A Draft and downstream of current 02B.7 P0."
    ],
    "explicit_non_changes": [
      "No trust verification implementation, parser, correlation, Finding schema/rules/thresholds, KB active rules, TCP or version changes.",
      "No batch RTP-stop trusted runtime enablement.",
      "No production or field validation claims."
    ],
    "new_test_names": [
      "test_full_analyze_capture_rejects_clock_capture_digest_mismatch",
      "test_full_analyze_capture_rejects_clock_collector_sensor_mismatch",
      "test_full_analyze_capture_rejects_clock_calibration_not_covering_capture_window",
      "test_full_analyze_capture_rejects_wrong_purpose_policy_signing_key",
      "test_full_analyze_capture_rejects_policy_scope_mismatch",
      "test_full_analyze_capture_rejects_signed_continuity_nonzero_drop_count",
      "test_full_analyze_capture_rejects_signed_continuity_filter_applied",
      "test_full_analyze_capture_rejects_signed_continuity_scope_mismatch",
      "test_full_analyze_capture_rejects_revoked_collector_registration"
    ],
    "validation": {
      "branch_source_readback": "SUCCESS",
      "exact_head_parser_ci": "IN_PROGRESS",
      "exact_head_project_integrity": "IN_PROGRESS",
      "main_post_merge_parser_ci": "IN_PROGRESS",
      "main_post_merge_project_integrity": "SUCCESS"
    },
    "stage_order": {
      "phase1": "02B.7 remains active; do not close until all negative/unknown/ambiguity/scope/privacy/resource/API-export-UI gates pass.",
      "phase2": "docs/91 KB-A0..A4 audit plan is BACKLOG; start only after 02B.7 DoD.",
      "phase3": "Full UX-02 business result page; PR #258 remains Draft/parked.",
      "phase4": "Common troubleshooting guide and handoff report after KB audit."
    },
    "product_maturity": {
      "release": "v0.3.1 local Preview; non-production",
      "kb": "v1.8.0 / 21 rules (13 active / 8 planned), active synthetic regression only",
      "field_confirmed": 0,
      "production_verified": 0
    },
    "next_action": "Review exact-head PR #260 Parser CI and Project Integrity; fix only real failures without weakening tests. Then verify main post-merge checks and continue remaining 02B.7 unknown/ambiguity, privacy/resource and API/export/UI gates.",
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/260",
    "head": "f50f098d06e5bb38befadc76487b7c0330bf0fb9"
  },
  "session_state_sync_2026_12_16_pr260_closeout": {
    "date": "2026-12-16",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "main_head": "7cf48b3057643c3a3309a2a6efc59521aa8fac93",
    "last_pr": 260,
    "last_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/260",
    "last_pr_head": "9cf2bb62ef86dcafbb27b01caad0f5f887fc3207",
    "last_pr_merge": "7cf48b3057643c3a3309a2a6efc59521aa8fac93",
    "last_pr_exact_head_parser_ci": {
      "run": 49722939727,
      "status": "SUCCESS"
    },
    "last_pr_exact_head_project_integrity": {
      "run": 49722939776,
      "status": "SUCCESS"
    },
    "last_pr_test_matrix": {
      "python_3_10": "704 passed / 2 skipped",
      "python_3_11": "704 passed / 2 skipped",
      "python_3_12": "704 passed / 2 skipped",
      "python_3_13": "704 passed / 2 skipped",
      "tshark_5_0_0": "SUCCESS",
      "tcp_10_mib": "full_vs_diagnostics_and_inline_vs_on_demand_SUCCESS",
      "tcp_100_mib": "full_on_demand_SUCCESS",
      "paging_export": "100_mib_SUCCESS",
      "same_run_ab": "SUCCESS",
      "adversarial_interval": "SUCCESS",
      "high_cardinality": "16k_32k_64k_reverse_and_shuffled_full_and_diagnostics_only_SUCCESS"
    },
    "main_post_merge": {
      "parser_ci": {
        "run": 49724218995,
        "status": "IN_PROGRESS_AT_DOCS_SYNC"
      },
      "project_integrity": {
        "run": 49724218905,
        "status": "SUCCESS"
      }
    },
    "completed_work": [
      "PR #259 merged: single-capture trust boundary is enforced; batch cannot reuse the trusted runtime; API and streamed JSON export normalized Finding parity; provider exception/signature/expiry/unregistered Collector full-service negatives.",
      "PR #260 merged: nine full analyze_capture() fail-closed negatives for clock digest/sensor/calibration window, purpose-bound key, policy scope, non-zero drop, filter applied, continuity scope mismatch, and revoked Collector.",
      "PR #260 exact-head full Parser CI and Project Integrity passed; all Python versions, TShark 5.0.0, TCP performance, A/B, adversarial and high-cardinality gates passed.",
      "Created docs/91 KB audit plan as BACKLOG; updated docs/88, README/docs index/docs/11 and handoff."
    ],
    "remaining_02b7_gates": [
      "Unknown/ambiguity across full Service/API/export/UI path, including Dialog/Fork/SDP ambiguity and no-Finding/not_assessed parity.",
      "Exact PCAPNG Section/interface and per-capture scope isolation across multi-observation cases.",
      "Privacy/log/traceback/provider-record redaction across API/report/export.",
      "Finding/Evidence/UI event/cardinality and report resource caps in integrated service paths.",
      "Final complete 02B.7 Definition of Done and main post-merge gates."
    ],
    "stage_order": {
      "phase1": "02B.7 remains the sole engineering P0; do not close until all DoD gates pass.",
      "phase2": "docs/91 KB-A0 through KB-A4 audit plan is BACKLOG; start only after 02B.7 closes.",
      "phase3": "Full UX-02 business lifecycle result page after KB audit; PR #258 UX-02A remains Draft.",
      "phase4": "Common troubleshooting wizard and handoff report after full UX-02."
    },
    "maturity": {
      "release": "v0.3.1 local Preview; non-production",
      "kb": "v1.8.0 / 21 rules (13 active / 8 planned); active synthetic regression only",
      "field_confirmed": 0,
      "production_verified": 0
    },
    "next_action": "Refresh main post-merge Parser CI 49724218995. Then continue 02B.7 with full Service ambiguity/unknown and Section/interface scope cases, followed by privacy/log/export and integrated resource/cardinality gates. Do not start KB-A0 or full UX-02 before all 02B.7 DoD closes."
  },
  "session_state_sync_2026_12_16_02b7_ambig_scope": {
    "date": "2026-12-16",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "base_main": "4a84111e0a1a18827ea5bc81d8930de1876bd040",
    "branch": "feat/02b7-service-ambiguity-section-isolation-2026-12-16",
    "status": "PR_OPEN_TEST_COLLECTION_ORDER_FIXED_FINAL_CHECKS_PENDING",
    "completed_work": [
      "PR #259 and #260 merged; exact-head Parser CI/Project Integrity and main post-merge gates are green.",
      "Added full analyze_capture() test for duplicated internal Dialog/MediaLeg binding; trusted provider must not be queried and no RTP-stop Finding may be projected.",
      "Added full analyze_capture() test for CANDIDATE internal association; trusted provider must not be queried and no RTP-stop Finding may be projected.",
      "Added a PCAPNG fixture with identical synthetic SIP/SDP/RTP traffic on interface 0 and 1; asserts two independent observations, provider lookup per scope, distinct opaque refs and no cross-scope correlation.",
      "Updated docs/88, README, docs index, docs/11 and dated session handoff."
    ],
    "test_names": [
      "test_full_analyze_capture_skips_trusted_provider_for_ambiguous_internal_binding",
      "test_full_analyze_capture_skips_trusted_provider_for_candidate_internal_binding",
      "test_full_analyze_capture_keeps_identical_dialogs_isolated_by_pcapng_interface_scope"
    ],
    "non_changes": [
      "No parser, trust verifier, correlation algorithm, Finding schema/rules, KB or TCP changes.",
      "No cross-interface auto-correlation and no batch trusted runtime enablement."
    ],
    "validation": {
      "first_head_parser_ci": "FAILURE_PY313_TEST_COLLECTION_NAMEERROR",
      "correction_commit": "ea99d729aff24fcf77762bc355ff9e81da5c3cc0",
      "latest_head_parser_ci": "PENDING",
      "latest_head_project_integrity": "PENDING",
      "main_post_merge_parser_ci": "SUCCESS",
      "main_post_merge_project_integrity": "SUCCESS"
    },
    "remaining_02b7": [
      "Privacy/log/traceback/provider-record redaction",
      "Integrated Finding/Evidence/report/UI/cardinality resource caps",
      "Full Service/API/export/UI unknown/ambiguity parity",
      "Final 02B.7 Definition of Done"
    ],
    "stage_order": {
      "phase1": "02B.7 remains sole engineering P0 until full DoD",
      "phase2": "docs/91 KB audit remains BACKLOG until 02B.7 closes",
      "phase3": "full UX-02 after KB audit; PR #258 remains Draft",
      "phase4": "troubleshooting wizard and handoff after full UX-02"
    },
    "maturity": {
      "release": "v0.3.1 local Preview; non-production",
      "kb": "21 rules / 13 active, 8 planned; active synthetic only",
      "field_confirmed": 0,
      "production_verified": 0
    },
    "next_action": "Refresh exact-head PR #262 Parser CI and Project Integrity for the corrected provider declaration order. Fix any genuine fixture/assertion issue found next; do not weaken scope or fail-closed expectations. Merge only when all gates green.",
    "pr": 262,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/262",
    "head": "ea99d729aff24fcf77762bc355ff9e81da5c3cc0"
  },
  "session_state_sync_2026_12_16_ux02a": {
    "main": "c52370b9a4e25419c477d75a4e0d26a3d1f4fd9c",
    "pr": 263,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/263",
    "branch": "feat/ux-02a-dialog-summary-disclosure-mainline-2026-12-16",
    "head": "5c082578bc89f725676acc10a5a9f80a743f0cd0",
    "previous_pr_258": "CLOSED_SUPERSEDED",
    "pr_262_merge": "c52370b9a4e25419c477d75a4e0d26a3d1f4fd9c",
    "pr_262_parser_ci_run": 49726008465,
    "pr_262_parser_ci_status": "SUCCESS",
    "pr_262_project_integrity_run": 49726008470,
    "pr_262_project_integrity_status": "SUCCESS",
    "main_post_merge_parser_ci_run": 49797836746,
    "main_post_merge_parser_ci_status": "IN_PROGRESS",
    "main_post_merge_project_integrity_run": 49797837059,
    "main_post_merge_project_integrity_status": "SUCCESS",
    "ux_scope": [
      "per-Dialog concise bilingual summary",
      "collapsed-by-default Non-2xx ACK/PRACK/media lifecycle details",
      "diagnostic-Finding-only selector semantics"
    ],
    "maturity": {
      "release": "v0.3.1 local Preview; non-production",
      "field_confirmed": 0,
      "production_verified": 0
    },
    "next": "refresh current main and PR #263 exact-head checks; continue remaining 02B.7 gates"
  },
  "session_state_sync_2026_12_16_02b7_api_redaction": {
    "main": "fab32a408965d6d52142c103e2a0eb3baa5d8136",
    "branch": "feat/02b7-api-exception-redaction-2026-12-16",
    "pr": 264,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/264",
    "head_before_state_update": "664deb412cb42f27c24f83b660fe47706f9e32f2",
    "ux02a_pr263_merge": "fab32a408965d6d52142c103e2a0eb3baa5d8136",
    "ux02a_parser_ci_run": 49798567210,
    "ux02a_parser_ci_status": "SUCCESS",
    "ux02a_project_integrity_run": 49798567297,
    "ux02a_project_integrity_status": "SUCCESS",
    "main_post_merge_parser_ci_run": 49799937036,
    "main_post_merge_parser_ci_status": "SUCCESS",
    "main_post_merge_project_integrity_run": 49799937077,
    "main_post_merge_project_integrity_status": "SUCCESS",
    "api_endpoints": [
      "/api/analyze",
      "/api/analyze-batch",
      "/api/packet-detail",
      "/api/sample"
    ],
    "regression_test": "test_unexpected_analysis_exceptions_are_redacted_from_api_responses",
    "exact_head_checks": "PENDING_AFTER_RESEARCH_AND_DOCS_SYNC",
    "research": "docs/research/dispatch_api_error_redaction_and_upstream_refresh_2026-12-16.md",
    "handoff": "docs/conversations/2026-12-16_02B7_API异常脱敏与上游信号刷新纪要.md",
    "additional_regression_test": "test_unexpected_value_errors_are_redacted_from_api_responses",
    "value_error_redaction": "implemented; exact-head CI pending",
    "additional_regression_tests": [
      "test_unexpected_analysis_exceptions_are_redacted_from_api_responses",
      "test_unexpected_value_errors_are_redacted_from_api_responses",
      "test_malformed_request_json_is_redacted_from_api_responses"
    ],
    "latest_code_head": "e9943ac5977cd55aaeb02a0586c00b828371166f",
    "oss_research": {
      "sngrep_issue_275": {
        "created": "2019-07-11",
        "updated": "2026-08-24",
        "finding": "maintainer discussion distinguishes QinQ/multi-tag VLAN from AWS VXLAN capture"
      },
      "sngrep_pr_564": {
        "created": "2026-08-24",
        "updated": "2026-11-25",
        "state": "OPEN_NOT_MERGED_AT_REVIEW",
        "purpose": "nested VLAN / Q-in-Q parsing fix"
      },
      "sngrep_issue_504": "logical IP / node column request; future aliasing must be explicit topology map",
      "sngrep_issue_510": "SCTP support request; keep current NetParse capability claim at SCTP chunk facts",
      "decision": "separate single VLAN, QinQ/multi-tag VLAN and VXLAN test fixtures; unknown encapsulation must not be interpreted as no application traffic"
    }
  },
  "session_state_sync_2026_12_17_ux_file_input_accessibility": {
    "date": "2026-12-17",
    "base_main": "0079f4f7bf9f51a9444fa5823e6d817257ca755a",
    "branch": "fix/ux-file-input-keyboard-accessibility-2026-12-17",
    "ui_commit": "1064fb3a4c3564ea1beb4926a94980381b6dd54d",
    "test_commit": "5a0780aca4101aee33fa22dffc75f75b334b9e3e",
    "scope": "Keep native file input keyboard reachable and visibly focused; no upload, API, parser, Finding, trust or report semantics changed.",
    "files": [
      "work/NetParse-Ops-Lab/web/index.html",
      "work/NetParse-Ops-Lab/tests/test_operator_first_ui.mjs",
      "docs/90_通信数通运维工具用户体验与结果展示优化计划_2026-12-15.md",
      "docs/conversations/2026-12-17_UX-file-input-keyboard-accessibility.md"
    ],
    "regression": "test_operator_first_ui.mjs: file input must not be display:none; clipped input stays focusable; visible focus-within outline; label and uploadHelp association retained.",
    "validation": {
      "base_parser_ci": 49823159736,
      "base_parser_ci_status": "SUCCESS",
      "base_project_integrity": 49823159476,
      "base_project_integrity_status": "SUCCESS",
      "exact_head_parser_ci": "PENDING_LATEST_HEAD_AFTER_TEST_ASSERTION_FIX",
      "exact_head_project_integrity": "PENDING_LATEST_HEAD_AFTER_TEST_ASSERTION_FIX",
      "main_post_merge": "NOT_RUN"
    },
    "remaining_02b7": [
      "logs/tracebacks/provider-record/report-export privacy parity",
      "integrated Finding/Evidence/report/UI/cardinality caps (current TCP reassembly budget does not bound all pipeline/report/UI memory)",
      "full Service/API/export/UI unknown/ambiguity/scope parity",
      "final 02B.7 DoD"
    ],
    "stage_order": [
      "02B.7 full DoD",
      "docs/91 KB-A0 to KB-A4",
      "full UX-02",
      "UX-03 troubleshooting wizard",
      "UX-04 handoff report"
    ],
    "maturity": {
      "release": "v0.3.1 local Preview; non-production",
      "kb": "21 rules / 13 active / 8 planned; active synthetic-only",
      "field_confirmed": 0,
      "production_verified": 0
    },
    "next_action": "Use latest PR head 5a0780aca4101aee33fa22dffc75f75b334b9e3e for Parser CI and Project Integrity. Merge only after both pass, then refresh main post-merge checks.",
    "pr": 265,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/265",
    "latest_head": "5a0780aca4101aee33fa22dffc75f75b334b9e3e"
  },
  "session_state_sync_2026_12_17_operator_ux_02b_empty_states": {
    "date": "2026-12-17",
    "current_work_package": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "latest_main_head": "2d3a02ff7283301b0d9ac5269ad2e76156ec85a1",
    "code_pr_number": 266,
    "code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/266",
    "code_pr_head_before_state_sync": "ede56088e3610adc175fe785a82dae3070ddec38",
    "code_pr_branch": "feat/operator-ux-empty-states-responsive-2026-12-17",
    "code_pr_status": "OPEN_CLEAN_EXACT_HEAD_PARSER_CI_IN_PROGRESS_AT_SYNC",
    "exact_head_parser_ci": {
      "run": 49847405139,
      "status": "IN_PROGRESS_AT_SYNC"
    },
    "exact_head_project_integrity": {
      "run": 49847405003,
      "status": "SUCCESS"
    },
    "main_parser_ci": {
      "run": 49847124867,
      "status": "IN_PROGRESS_AT_SYNC"
    },
    "main_project_integrity": {
      "run": 49847124802,
      "status": "SUCCESS"
    },
    "merged_ux_pr_265": {
      "merge_commit": "2d3a02ff7283301b0d9ac5269ad2e76156ec85a1",
      "parser_ci_latest": "SUCCESS",
      "project_integrity_latest": "SUCCESS"
    },
    "completed_work": [
      "Merged PR #265 after latest exact-head Parser CI and Project Integrity passed; native capture file input is keyboard focusable and exposes visible focus-within.",
      "Integrated main/PR #265 into PR #266 with a two-parent commit; PR #266 now clean and includes keyboard accessibility plus UX-02B filter recovery/mobile layout.",
      "Combined UI regressions cover keyboard file chooser, packet/Finding reset, bilingual copy and <=420px layout.",
      "Refreshed README, docs index, roadmap, R&D control desk, UX plan, PROJECT_STATE and handoff."
    ],
    "perf_matrix": {
      "full_vs_diag_10MiB": "SUCCESS",
      "inline_vs_on_demand": "SUCCESS",
      "full_100MiB": "SUCCESS",
      "paging_export_100MiB": "SUCCESS",
      "same_run_ab": "IN_PROGRESS_AT_SYNC",
      "adversarial_intervals": "PENDING_AT_SYNC",
      "high_cardinality": "PENDING_AT_SYNC",
      "run": 49845383942
    },
    "browser_validation": "Not performed; static UI/DOM/CSS assertions only. Real 360px/resize/DevTools/keyboard browser matrix remains open.",
    "remaining_p0": "02B.7 logs/traceback/provider-record/report-export privacy; Finding/Evidence/UI cardinality/resource caps; unknown/ambiguity/scope parity across Service/API/export/UI; final DoD.",
    "next_action": "Refresh final-head Parser CI and Project Integrity after docs sync; merge only after both pass. Verify main post-merge and continue 02B.7. After closure start docs/91 KB-A0-A4 then full UX-02 and UX-03/04."
  },
  "session_state_sync_2026_12_17_session_pagination": {
    "date": "2026-12-17",
    "main_head": "bf711d12955503d7b6a69286ffb22802b1b83109",
    "pr": 267,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/267",
    "branch": "feat/operator-session-list-pagination-2026-12-17",
    "head": "04a65d945f882e01d0927c6b162aa6a146587921",
    "ui_commit": "29ec9bb24650bacbd8877c8c6c6243b8624be8cd",
    "test_commit": "a5a573277441cf3e198567c8e5c1c243e322e997",
    "scope": "Presentation-only 50-session page; no parser, TCP semantics, Finding schema, Evidence identity, API, report data or export changes.",
    "research_doc": "docs/93_TCP会话列表分页与大抓包交互性能优化_2026-12-17.md",
    "handoff": "docs/conversations/2026-12-17_TCP会话列表分页实施与接续纪要.md",
    "status": "OPEN_EXACT_HEAD_CHECKS_PENDING",
    "next": "Exact-head Parser CI + Project Integrity, then merge and main post-merge verification; resume 02B.7.",
    "code_head": "a5a573277441cf3e198567c8e5c1c243e322e997",
    "docs_sync_head": "a6d3e33cb097775ce0d78d32c0bb9d5c81cf7e73",
    "parser_ci_run": 49977525671,
    "parser_ci_status": "IN_PROGRESS_AT_SYNC",
    "project_integrity_run": 49977525664,
    "project_integrity_status": "SUCCESS"
  },
  "session_state_sync_2026_12_18_mainline": {
    "date": "2026-12-18",
    "main_before_sync": "2f2018c637a9a1c7aec87537877dfe9697d6a75c",
    "docs_pr_270": {
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/270",
      "merged": true,
      "merge_commit": "2fb0b3b2695f05883b337b11e9f91acfbf106d7f",
      "exact_head": "2a3a55d450b3687ff345c26f16fe7bd1f5e82b65",
      "project_integrity_run": 50206980662,
      "exact_head_project_integrity": "SUCCESS",
      "scope": "Documentation-only: operator UX workflow, competitor research, evidence/privacy/UI-cap requirements, Windows preview gates and session handoff."
    },
    "main_after_sync": "2fb0b3b2695f05883b337b11e9f91acfbf106d7f",
    "main_post_merge_project_integrity_run": 50209410755,
    "main_post_merge_project_integrity_status": "QUEUED_AT_LAST_CHECK",
    "current_engineering_p0": "DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7",
    "confirmed_completed_slices": [
      "02B.6 RTP-stop normalized Finding projection",
      "PR #247 bilingual UI consumption of normalized media_lifecycle.transport_findings with evidence-frame navigation",
      "PR #248 synthetic full Service positive path through host-injected trust runtime",
      "PR #259/#260 synthetic fail-closed trust, clock, key, collector, continuity, batch-isolation and API/JSON export parity regressions",
      "PR #264 API error response redaction hardening",
      "PR #263/265/266 operator-first UX: per-Dialog progressive disclosure, file input keyboard accessibility, empty-filter reset and narrow-screen layout",
      "PR #267 bounded TCP session-card pagination"
    ],
    "remaining_02b7_gates": [
      "Full end-to-end unknown/not_assessed/ambiguous parity across Service, API, JSON export and UI",
      "Privacy review for server logs, tracebacks, provider records and report/export, not only HTTP error responses",
      "Finding/Evidence/UI event/cardinality and high-cardinality resource caps",
      "Final exact-head Parser CI, Project Integrity and post-merge main checks for the closing code slice"
    ],
    "release_boundary": {
      "current_package": "v0.3.1 local Preview / non-production; older TCP-focused release snapshot",
      "sip_experience_package": "NOT_READY",
      "active_kb": "synthetic regression only",
      "field_confirmed": 0,
      "production_verified": 0,
      "production_decoder": "NOT_SELECTED"
    },
    "next_action": "Do not add protocols or start KB-A0 yet. Read live main code/tests for the remaining 02B.7 privacy/resource/unknown parity gaps; implement one bounded code+test slice on a clean branch; run exact-head Parser CI and Project Integrity; merge only after gates pass; verify post-merge main. After Stage 02B DoD closes, start docs/91 KB-A0, then complete UX-02/03/04 and build a fresh Windows SIP Preview package.",
    "no_wsl": true,
    "evidence_note": "This session merged PR #270 documentation only. No runtime code was changed and no Parser CI was run for PR #270. Main post-merge Project Integrity was queued at last check; do not mark it passed until terminal result is read."
  },
  "session_state_sync_2026_12_18_media_finding_count": {
    "date": "2026-12-18",
    "main_head": "fe4987cd20d6c28827280e009a74881ffd72c754",
    "pr": 272,
    "pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/272",
    "branch": "fix/ui-media-finding-count-visibility-2026-12-18",
    "head": "ff451c24882a75539c33328bf128253f10622815",
    "scope": "Per-Dialog normalized RTP media Finding preview now explicitly shows visible / total count in Chinese and English. Existing 12-card UI cap and complete report/export remain unchanged.",
    "files": [
      "work/NetParse-Ops-Lab/web/index.html",
      "work/NetParse-Ops-Lab/tests/test_communication_media_lifecycle_ui.mjs"
    ],
    "tests": [
      "bilingual 14-Finding preview count regression"
    ],
    "validation": {
      "parser_python_3_11": "SUCCESS",
      "parser_python_3_12": "SUCCESS",
      "parser_python_3_10": "SUCCESS",
      "parser_python_3_13": "SUCCESS",
      "tshark_5_0_0": "SUCCESS",
      "project_state": "SUCCESS",
      "exact_head": "ff451c24882a75539c33328bf128253f10622815",
      "note": "All four Python parser matrix jobs and TShark 5.0.0 oracle passed; 10 MiB TCP mode benchmark remained in progress at final live check. Do not merge until it completes successfully.",
      "tcp_mode_benchmark_10_mib": "IN_PROGRESS"
    },
    "non_changes": [
      "No parser, trust, Finding schema, Service, API, report/export or KB semantics changed.",
      "No production or field-validation claim; v0.3.1 remains local Preview/non-production.",
      "No WSL used."
    ],
    "remaining_02b7": [
      "Privacy/log/traceback/provider-record/report-export parity",
      "Integrated Finding/Evidence/report/UI cardinality and resource caps",
      "Full Service/API/export/UI unknown/ambiguity/scope parity",
      "Final 02B.7 DoD and main post-merge gates"
    ],
    "next_action": "Finish exact-head PR #272 checks; merge only if all required checks pass. Then continue the remaining 02B.7 integrated privacy/resource/unknown-parity gate. KB-A0 and full UX-02 remain downstream of 02B.7 closure."
  },
  "session_state_sync_2026_12_18_rtp_finding_cap": {
    "date": "2026-12-18",
    "main_head": "44f0b83a33f60f03e0dc04fbddc4bcb5e5aa6cae",
    "code_pr": 274,
    "code_pr_url": "https://github.com/yqh-core/netparse-ops-lab/pull/274",
    "code_branch": "fix/rtp-stop-finding-cap-accounting-2026-12-18",
    "code_head": "33c69b6a3ff35d81ca3b62f8e7c826918c295427",
    "scope": "Make existing RTP-stop Finding projection caps observable: per-Dialog eligible/returned counts, lifecycle total/returned counts, explicit lower-bound when >2,000 Dialogs, preserving 4,000 Finding and 2,000 Dialog caps.",
    "files": [
      "work/NetParse-Ops-Lab/netparse/transport_findings.py",
      "work/NetParse-Ops-Lab/tests/test_transport_findings.py"
    ],
    "tests": [
      "6,000 eligible RTP-stop Findings against 4,000 projection cap",
      "2,001 Dialog input against 2,000 inspection cap"
    ],
    "validation": {
      "exact_head": "33c69b6a3ff35d81ca3b62f8e7c826918c295427",
      "parser_matrix": "RUNNING_AT_SYNC",
      "tshark_5_0_0": "RUNNING_AT_SYNC",
      "project_integrity": "RUNNING_AT_SYNC",
      "local_tests": "NOT_RUN",
      "note": "No merge until all exact-head required checks pass."
    },
    "preceding_pr272": {
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/272",
      "head": "ff451c24882a75539c33328bf128253f10622815",
      "python_3_10_to_3_13": "SUCCESS",
      "tshark_5_0_0": "SUCCESS",
      "tcp_mode_benchmark": "IN_PROGRESS",
      "note": "Benchmark includes 10 MiB, 100 MiB, on-demand details, paging/export, base-vs-PR and adversarial/high-cardinality intervals. It is not yet complete."
    },
    "next_actions": [
      "Refresh PR #272 benchmark and PR #274 exact-head checks; merge each only after its full required gates pass.",
      "Connect per-Dialog transport_finding_projection metadata to bilingual UI, including clear count/limit wording without implying missing Findings do not exist.",
      "Complete 02B.7 privacy/log/traceback/provider-record/report-export parity and unknown/ambiguity parity.",
      "Update project state and dated handoff after each completed batch."
    ],
    "non_changes": [
      "No parser or trust-verifier semantics changed.",
      "No Finding schema/rule meaning changed; metadata is additive report projection accounting.",
      "No WSL.",
      "No field-confirmed or production-verified claim."
    ]
  },
  "session_state_sync_2026_12_18_ui_projection": {
    "date": "2026-12-18",
    "main_head": "11cbcf00456cfd89439f50be6f8c0283b00c4456",
    "backend_pr": {
      "number": 274,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/274",
      "branch": "fix/rtp-stop-finding-cap-accounting-2026-12-18",
      "head": "33c69b6a3ff35d81ca3b62f8e7c826918c295427",
      "scope": "Preserve 4,000 Finding / 2,000 Dialog / 64 assessment caps; add per-Dialog eligible/returned/status and lifecycle total/returned plus lower-bound semantics when dialog input exceeds 2,000.",
      "validation": {
        "python_3_10": "SUCCESS",
        "python_3_11": "SUCCESS",
        "python_3_12": "SUCCESS",
        "python_3_13": "SUCCESS",
        "tshark_5_0_0": "SUCCESS",
        "project_integrity": "SUCCESS",
        "tcp_mode_benchmark": "SUCCESS",
        "benchmark_last_completed": "10 MiB mode comparison, on-demand frame details, 100 MiB full on-demand analysis",
        "benchmark_current": "all exact-head benchmark steps completed SUCCESS: 10 MiB modes, on-demand details, 100 MiB full analysis, paging/export, same-run A/B, adversarial and high-cardinality reverse/shuffled intervals",
        "benchmark_pending": "same-run base-vs-PR session facts A/B; adversarial interval complexity; high-cardinality reverse/shuffled intervals",
        "local_tests": "NOT_RUN",
        "post_merge_parser_ci": "IN_PROGRESS",
        "post_merge_project_integrity": "IN_PROGRESS"
      },
      "status": "MERGED",
      "merge_sha": "11cbcf00456cfd89439f50be6f8c0283b00c4456"
    },
    "ui_pr": {
      "number": 277,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/277",
      "branch": "fix/ui-rtp-finding-cap-disclosure-2026-12-18",
      "head": "02c6d11650bd214db6c6cbdc9b7b32b8e4c1af5a",
      "scope": "Bilingual visible/emitted/eligible counts; explicit per-Dialog truncation warning including zero-emitted cases; once-per-capture warning when >2,000 Dialogs make total counts a lower bound; keep 12-card preview; backward-compatible if metadata absent.",
      "tests": [
        "12 visible / 15 emitted / 20 eligible",
        "0 visible / 0 emitted / 3 eligible",
        "complete 12 visible / 14 emitted / 14 eligible",
        "bilingual output",
        "2,000 inspected / 2,001 input Dialogs; lifecycle-level lower-bound warning"
      ],
      "validation": {
        "exact_head": "02c6d11650bd214db6c6cbdc9b7b32b8e4c1af5a",
        "python_3_10": "SUCCESS",
        "python_3_11": "SUCCESS",
        "python_3_12": "SUCCESS",
        "python_3_13": "SUCCESS",
        "tshark_5_0_0": "SUCCESS",
        "project_integrity": "SUCCESS",
        "tcp_mode_benchmark": "QUEUED_OR_IN_PROGRESS",
        "local_tests": "NOT_RUN",
        "note": "All exact-head parser matrix jobs, inline JS syntax and Node UI regressions passed after fixing two test-harness issues found by CI (regex escaping and newline escaping). TShark 5.0.0 and Project Integrity passed. Benchmark remains pending; do not merge until it succeeds."
      },
      "base_main_head": "11cbcf00456cfd89439f50be6f8c0283b00c4456"
    },
    "superseded_prs": [
      {
        "number": 272,
        "status": "CLOSED_SUPERSEDED_BY_277",
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/272",
        "note": "Its 12-of-14 bilingual preview count was consolidated into PR #277; its exact-head checks had passed."
      },
      {
        "number": 276,
        "status": "CLOSED_SUPERSEDED_BY_274_AND_277",
        "url": "https://github.com/yqh-core/netparse-ops-lab/pull/276",
        "note": "Stacked combined PR replaced with clean main-targeted backend and UI PRs."
      }
    ],
    "docs_pr": {
      "number": 275,
      "url": "https://github.com/yqh-core/netparse-ops-lab/pull/275",
      "merge_sha": "2a4d9db980f7a3f3e99a8486a292f26746d3fe12",
      "status": "MERGED"
    },
    "research_basis": {
      "source": "Wireshark User's Guide, Telephony / VoIP Calls / RTP stream workflow",
      "url": "https://www.wireshark.org/docs/wsug_html/",
      "takeaway": "Mature operator workflow separates call list, signaling flow and RTP stream analysis, while allowing navigation from a selected call to related RTP streams. NetParse should similarly keep lifecycle summary first and evidence/media drill-down linked, not flatten all fields into one dense panel."
    },
    "remaining_02b7": [
      "Privacy parity for logs, tracebacks, provider records, report and JSON export",
      "Integrated Finding/Evidence/report/UI cardinality and resource caps, including global Dialog-limit visibility",
      "Unknown/not_assessed/ambiguous/scope parity across Service, API, export and UI",
      "Final exact-head Parser CI, Project Integrity, TCP scale benchmarks and post-merge main checks"
    ],
    "next_actions": [
      "Finish PR #277 TCP scale benchmark; merge only after all exact-head checks are green.",
      "Verify PR #274 post-merge main Parser CI and Project Integrity.",
      "After PR #277 merges, verify post-merge main checks and end-to-end backend metadata to UI behavior.",
      "Continue privacy/log/traceback/provider-record/report-export parity and unknown/ambiguity/scope parity."
    ],
    "non_changes": [
      "No trust policy or candidate eligibility semantics changed.",
      "No API route or Finding schema changed; projection metadata is additive.",
      "No WSL.",
      "No field-confirmed or production-verified claim; v0.3.1 remains older TCP local Preview/non-production.",
      "The UI now has a once-per-capture warning for Dialog inspection truncation; it does not infer the number of omitted Dialogs or omitted Finding identities."
    ]
  }
}


## 2026-12-18 · 02B.7 Finding 展示与隐私修复

- [02B.7 资源提示合并与上传错误隐私修复接续](conversations/2026-12-18_02B7-资源提示合并与上传错误隐私修复接续.md)：PR #277、#269 合并状态，PR #280 文件名隐私修复及精确 HEAD 验收边界。
