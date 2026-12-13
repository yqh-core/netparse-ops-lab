# 2026-12-13 · PR #162 RTCP reporter direction exact-endpoint handoff

## Current baseline
- Main/handoff base: `a3af3d5b819e411f8edd24a42253765484685362`.
- Active code PR [#162](https://github.com/yqh-core/netparse-ops-lab/pull/162), branch `feat/rtcp-reporter-direction-exact-endpoints-2026-12-13`, exact head `d2daa6bba43607f7837f3cd330ed6dc391c9fd0e`. Open, not merged.

## Implemented
- `ede7c4a232098f999cd80b8c464c5dfb0d2a24e5`: derive RTCP reporter side from exact negotiated SDP RTCP endpoint and confirm inbound RTP evidence only via exact offerer/answerer RTP endpoint pairs. Ambiguous reporter side or unknown multiport mapping remains unresolved.
- `68d30bb0b7f3c3d4c97fcbcd4edbf13ae9b62ded`: regression with same media IP, distinct negotiated ports and same SSRC in both RTP directions. RR from answerer's RTCP endpoint may only cite offerer→answerer RTP evidence.
- Reuses existing `netparse/protocols/rtcp.py` and SIP/SDP media contracts. No decoder rewrite, rule maturity promotion or product version bump.

## Exact-head checks at handoff
- Project Integrity run `49097943573`: SUCCESS.
- Parser CI run `49097943883`: IN_PROGRESS.
- Python 3.10–3.13 full parser suites: SUCCESS.
- Fixed TShark 5.0.0 IMS/dispatch/LinkType/PCAPNG/IPv4/IPv6 oracle: SUCCESS.
- 10 MiB full-vs-diagnostics and inline-vs-on-demand benchmarks: SUCCESS.
- 100 MiB analysis: IN_PROGRESS; 100 MiB paging/export, same-run base-vs-PR A/B, adversarial interval and high-cardinality reverse/shuffled checks: PENDING.
- Recheck exact head and Actions before merge; above are point-in-time results.

## Existing RTCP coverage and remaining audit
Existing `netparse/protocols/rtcp.py` parses compound packets and SR/RR/SDES/BYE/APP/RTPFB/PSFB/XR with bounded checks, preserves report target SSRC and subpacket packet_offset. Existing tests cover compound SR/RR/SDES, report blocks, reporter/target distinction, unobserved target and media-section isolation. Next test-first candidates: final-subpacket-only padding, unknown PT classification, 31/multiple report-block boundaries, per-block offsets, PCAPNG scope/time completeness.

## Project boundary and next work
- Product v0.3.1 local Preview, not production. KB v1.8.0: 21 rules, 13 active/8 planned; all active synthetic-only; field-confirmed 0, production-verified 0.
- D1-A authorized field PCAP parity BLOCKED; D1-C production decoder NOT_SELECTED.
- After B3-3: B3-4 ClockEvidence → B4 REGISTER-to-release → D2.5-A UDP/TCP/SCTP → D2.5-B cross-protocol KB.
- New session: read `PROJECT_STATE.json`, this memo, docs/58, docs/63, docs/64, docs/65 and live PR #162 / Actions. GitHub main/PR/Actions remain authoritative.
- Trigger: 按 GitHub 的项目计划和工作方法进行推进。