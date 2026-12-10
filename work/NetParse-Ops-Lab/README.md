# NetParse Ops Lab — Network & Communications Operations Analysis

Current product baseline: v0.3.1 Preview. Historical release snapshots under src/ remain immutable.

## Product direction

Build an integrated network-protocol and PCAP troubleshooting platform from real operator problems and mature open-source capabilities. Research comes first; integration comes before rewriting parsers.

## Current work package: DISPATCH-IMS-02 / D1 (IMS decoder POC and oracle parity)

PR #22's field-PCAP evidence and PR #20's Windows local quickstart are merged. PR #23 adds the first SIP/UDP, SDP, RTP/RTCP candidate, SCTP/Diameter complete-DATA decoder and bilingual communication workflow panel. PR #23 is still awaiting exact-head CI and TShark parity; it is not yet a production parser or a merged main capability. Latest state: [PROJECT_STATE.json](../../../PROJECT_STATE.json).

For Windows local preview startup, follow [QUICKSTART_LOCAL_PREVIEW_2026-12-09.md](docs/QUICKSTART_LOCAL_PREVIEW_2026-12-09.md).



### Wired dispatch IMS communication POC (PR #23, validation pending)

The feature branch adds a communication_analysis summary for REGISTER challenges/retries, SIP transactions and Dialogs, SDP revisions and media sections, SDP-confirmed RTP/RTCP flows, and Diameter request/answer metadata. The UI keeps the existing TCP workflow and adds a compact communication panel with evidence-frame navigation.

Limitations: SIP/TCP has bounded extraction over TCP-reassembled contiguous runs using Content-Length framing; gaps, conflicts and resource limits remain explicitly incomplete, and the full SIP lifecycle/transaction model is not complete. Classic SCTP DATA TSN fragmentation is reassembled within bounds before Diameter framing; I-DATA interleaving and complete Association lifecycle are not implemented. RTCP-XR block boundaries are checked but full XR quality metrics are not decoded; no TLS/SRTP/IPsec decryption or MOS inference is performed. Raw field PCAPs are excluded from GitHub and CI artifacts. See root docs/26 and docs/27 for the full acceptance boundary.

### Shared TCP foundation and historical research: TCP-SCALE-POC-01

The current evidence-backed slice is a deterministic scale/reassembly POC. The market-research gate remains active: user cases and mature-tool evidence control the scope; do not expand the TCP feature list independently.

- Executed deterministic scale runs at 10 / 100 / 500 MiB. Packet/session count parity is verified only at 10 / 100 MiB; Python failed with MemoryError under a 6 GB address-space cap at 500 MiB while TShark completed.
- Executed finding-level comparison on 1,667 connections: 0 hard mismatches, 197 soft deltas, 30 blind spots. This is not full semantic parity.
- Current branch corrects the duplicate-ACK base predicate per RFC 5681 `2, adds frame/ACK/window/SACK evidence and bounds TShark output via temporary disk spool + timeout. SACK alternative and post-change field-capture rerun remain pending.
- Next: run PR CI; re-run the four authorized field captures in their local corpus; attribute duplicate-ACK deltas frame-by-frame; add FIN/RST lifecycle oracle and soak/cancellation tests.

## Existing technical assets

The current TCP parser, stream reassembly phase 1, field schema v1.0.0, IANA registry snapshot and test suite remain available. They are reusable foundations, not a mandate to keep expanding TCP protocol completeness.

## Working rule

Every new feature must point to a user problem, source evidence, an existing tool/workaround and the gap our integration will fill. No fixed protocol order or scenario list is approved before that research is complete.

See docs/20_市场调研驱动的数通工具整合原则.md and docs/research/market_signal_evidence_2026-11-30.md.

TCP-focused audit: [competitor source review and problem/tool/gap matrix](../../../docs/research/tcp_tool_competitor_audit_2026-11-30.md). Scale POC: [TCP_SCALE_POC_01.md](docs/TCP_SCALE_POC_01.md). Finding parity: [TCP_FINDING_PARITY.md](docs/TCP_FINDING_PARITY.md). Reusable method: [market-driven protocol integration](../../../docs/21_数通协议工具市场驱动整合方法论.md). PR #2 merged as 737b012. Its Parser CI passed on Python 3.10–3.13 (119 passed, 2 skipped per matrix); TShark golden value/position/frame diffs were all 0; Project integrity and plaintext guard passed. The original field-capture post-change rerun is still pending. No production parser engine has been selected.


### TCP SACK/RST increment (2026-12-01)

The rebased branch `feat/tcp-sack-scoreboard-and-rst-oracle-rebased-2026-12-01` starts from current main after PR #3, keeps FIN-overtakes-gap and 4-tuple reuse regressions, and adds bilateral SACK negotiation, an ACK-relative bounded scoreboard, exact last-incoming-window semantics, and an RST-before-late-payload offline oracle. Merged in PR #4 (`69bf86e0`). CI passed Python 3.10–3.13 with 138 passed / 2 skipped each, TShark golden value/position/frame diff 0 and project integrity/plaintext guard pass.


### TCP follow-up: frame attribution and stream-mode compatibility (2026-12-01)

Branch `feat/tcp-duplicate-ack-frame-attribution-2026-12-01` adds opt-in per-frame ACK decision evidence and same-frame TShark/NetParse attribution. Full ACK state is retained only for TShark-selected frame IDs; NetParse-positive events reuse the existing lightweight event list. Static test inventory: duplicate-ACK rules 31, parity 18, stream reassembly 19. Merged in PR #5 (`9f2755fc`). CI passed Python 3.10–3.13 with 151 passed / 2 skipped each; TShark Golden value/position/frame diff 0; project integrity/plaintext guard passed.

Consumer inventory: service returns full session reports; REST and CLI serialize them; browser `renderStreamPanel()` renders `session.stream_analysis`. Therefore current full-reassembly default remains unchanged until an explicit backwards-compatible mode, UI contract and performance tests are designed.


### TCP diagnostics-only / lazy capture follow-up (2026-12-01)

Feature branch `feat/tcp-diagnostics-only-opt-in-2026-12-01` preserves `full` as the default and adds explicit `diagnostics_only` REST/batch/sample/CLI/Web selection. It skips TCP byte-stream reconstruction, drops per-packet payload byte copies, caps raw frame preview to 256 bytes, returns `stream_analysis.status=not_requested`, and uses a lazy PCAP/PCAPNG iterator while retaining the legacy list API. CI is pending. It does not solve the full 500 MiB memory issue because the uploaded bytes and parsed packet/report objects are still retained; the 100 MiB file cap is unchanged.


### TCP follow-up: payload-free sequence diagnostics (2026-12-01)

PR #6 (<https://github.com/yqh-core/netparse-ops-lab/pull/6>) adds an explicit `diagnostics_only` mode while keeping full byte-stream reconstruction as the default. The mode retains TCP session/ACK/SACK/window findings and computes sequence geometry (gaps, out-of-order and overlap ranges) from SEQ + payload length + frame/time metadata, without retaining/comparing payload bytes. Overlaps are explicitly unverified; no retransmission/conflict content verdict, stream hash or reconstructed chunks are emitted. It also adds lazy PCAP/PCAPNG record iteration and 256-byte frame previews.

The first CI pass caught a stale batch-REST test expectation (`not_requested` vs the corrected `sequence_diagnostics_only` status). The test was fixed in commit `4667b7b`; the new matrix is running. Do not claim CI green or 500 MiB memory fixed until evidence lands. API input and ParsedPacket/report retention remain materialized.


PR #6 was closed unmerged due to branch divergence/CLI-history conflict. The same content tree is rebased onto current main in PR #7: <https://github.com/yqh-core/netparse-ops-lab/pull/7>. Identical-tree validation passed Python 3.10–3.13 (158 passed / 2 skipped each), TShark Golden diff 0 and project integrity guard; PR #7's own checks remain the merge gate.


PR #7 merged as `a73e2991`. Head CI passed Python 3.10–3.13 (158 passed / 2 skipped each), TShark Golden value/position/frame diff 0 and project integrity/plaintext guard. Merge-commit Actions are queued. PR #6 was closed unmerged as a superseded diverged branch.


PR #8 merged as `16116ffd`: evidence-bounded FIN capture-order vs sequence-space diagnostics, with RFC/connection-generation/capture-order caveats. Head CI passed 162 passed / 2 skipped per Python 3.10–3.13; TShark Golden diff 0; project integrity passed. Merge-commit Parser CI run 46561433478 pending. Original PcapPlusPlus #1979 field PCAP remains unavailable; no field reproduction claim.
