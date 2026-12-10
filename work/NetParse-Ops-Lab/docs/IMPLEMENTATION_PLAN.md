# Market Research & Open-Source Integration — Current Plan

Product baseline: v0.3.1 Preview. Current work package: **TCP-SCALE-POC-01**. Status: **IN_PROGRESS**. The market-research gate remains mandatory; the current slice is now a bounded TCP scale/reassembly POC backed by the evidence and source audits.

## Goal

Create a practical network-protocol and PCAP troubleshooting platform by combining mature open-source capabilities around real operator problems. Research must determine what to integrate; the project must not invent an arbitrary feature list or rewrite mature parsers without a proven gap.

## Work order

1. Reconcile the 2026-11-27 research register (389 mixed research/design records) and classify its rows. It is not a count of user requests or independent competitors.
2. Gather recent, independent user problems from Reddit, Wireshark communities, Server Fault, network-operation forums and GitHub.
3. Deep-audit a small shortlist of mature projects: source, tests, maintenance, license, privacy, deployment, supported workflows and known limits.
4. Map each user problem to current tools, manual workarounds and our smallest remaining integration gap.
5. Select one evidence-backed integration slice, then implement and test it with an appropriate public or authorized PCAP and an operator task.

## Evidence record

Every item records source URL, date, user symptom, environment, actual troubleshooting steps, existing tool/workaround, evidence strength, candidate open-source component and unresolved limits.

Evidence classes:
- USER-PAIN: direct report from an operator or support user.
- OSS-CAPABILITY: verified source code, tests, docs, issues or release activity.
- PRODUCT-PATTERN: feature/workflow demonstrated by a competitor.
- STANDARD: RFC/IANA/vendor reference used to validate technical correctness.
- INFERENCE: our interpretation, clearly labelled.

Do not promote a feature based on stars, marketing copy or standards coverage alone.

## Initial shortlist

Wireshark/TShark, Zeek, Suricata, Arkime, Malcolm, PcapPlusPlus, GoPacket and PcapAnalyzer. This is a research shortlist, not a set of approved dependencies.

## Acceptance

- A traceable evidence register distinguishes real user problems from product claims and technical references.
- Candidate repositories are verified beyond README level.
- A problem/tool/gap matrix demonstrates why the first integration is needed and what existing projects already solve.
- License, maintenance, privacy and deployment risks are recorded.
- The first development slice is small, reusable and tied to a reproducible operator task.

## Latest competitor audit (2026-11-30)

See `docs/research/competitor_source_audit_2026-11-30.md` and `docs/research/tcp_tool_competitor_audit_2026-11-30.md`. PcapAnalyzer demonstrates one-pass TShark `-T ek` streaming; large-pcap-analyzer demonstrates filter-first large-file extraction but is GPL-3.0; Wireshark documents ambiguity in TCP classification. These are benchmarks, not approved dependencies.

A newly found PCAP anonymization issue is recorded separately as a research lead; it is not a TCP fault-diagnosis requirement.

## Current evidence slice

See docs/research/market_signal_evidence_2026-11-30.md. It contains recent and historical community/GitHub cases and a direct product reference. The sample is not statistically representative and does not yet establish a final priority order.

## Retained technical foundation

Existing PCAP/TCP parsing, stream reassembly phase 1, field schema, IANA snapshot and tests remain available as internal capabilities. Continue using them when they close a research-backed integration gap; do not expand them for completeness alone.

## Next action

Reconcile the existing 389-record register with the fresh evidence slice, audit the strongest open-source candidates, and produce the problem/tool/gap matrix before starting the next feature implementation.

## TCP-focused audit update (2026-11-30)

See [TCP tool market/problem and source audit](../../../docs/research/tcp_tool_competitor_audit_2026-11-30.md). The current implementation has a 100 MiB / 100,000 packet limit and materializes both capture packets and parsed packets in memory. The existing TShark adapter collects full PDML output and is a differential oracle, not a production streaming engine. PcapAnalyzer demonstrates a single-pass TShark `-T ek` pipeline; Arkime demonstrates indexed session search and PCAP drill-down. PcapPlusPlus and GoPacket issue reports provide concrete FIN-order and memory-pressure regression cases.

Current POC: **TCP-SCALE-POC-01**. Build and run a deterministic corpus covering short/long flows, both directions, retransmission, gap, reordering, FIN-before-later-payload, RST, tuple reuse and sequence wraparound. Compare current Python path with TShark 4.6.6 `-T ek` streaming; use PcapPlusPlus/GoPacket only for targeted reassembly cross-checks. Record wall time, packets/s, peak RSS, semantic parity, frame evidence, cancellation and cleanup. Do not select a production engine until the POC and license/deployment review pass.


## TCP-SCALE-POC-01 execution update (2026-11-30)

The first reproducible harness is now committed:
- `tools/tcp_scale_poc.py`: deterministic classic-PCAP generator plus isolated current-Python in-memory vs TShark `-T ek` ingestion benchmark; reports bytes, packet count, SHA-256, wall time, packets/s and peak RSS.
- `tests/test_tcp_scale_poc.py`: validates checksums, FIN-before-later-sequence-payload sample ordering, deterministic output and current NetParse decode/session path.
- `docs/TCP_SCALE_POC_01.md`: exact run commands, acceptance gates and explicit limitations.

Status: **SCALE POC EXECUTED / FINDING PARITY PARTIAL / ENGINE UNDECIDED**.

Measured scale results (WSL2 Ubuntu 24.04, 16 vCPU, 8 GB RAM, Python 3.12.3, TShark 4.2.2):
- 10 MiB: 8,270 packets / 66 sessions; Python 4.85 s, 300.0 MiB RSS; TShark 1.19 s, 18.7 MiB RSS; packet/session counts agree.
- 100 MiB: 82,579 packets / 66 sessions; Python 55.93 s, 2.74 GiB RSS; TShark 18.59 s, 18.5 MiB RSS; packet/session counts agree.
- 500 MiB: 412,839 packets / 66 sessions; Python MemoryError under a 6 GB address-space cap; TShark 472.0 s, 18.7 MiB RSS. No Python-side parity result exists for this size.

Finding-level comparison baseline: 1,667 connections, 0 hard mismatches, 197 soft deltas and 30 blind spots. The 78 duplicate-ACK deltas were previously attributed to window updates, but that attribution was withdrawn after RFC 5681 Section 2 and Wireshark documentation review. A narrow rule correction removes the unrequired SEG.SEQ equality condition while retaining unchanged advertised-window requirements; The negotiated SACK alternative is implemented on the current rebased feature branch and is awaiting its own CI/field-capture parity. The parity tool now records frame/time/SEQ/ACK/window/SACK/Window Update evidence and spools TShark output to temporary disk with a 900-second default timeout.

The correction was merged in PR #2 as `737b01202077f6e6e8f1b4731ca8bf3f225e3929`. CI passed on Python 3.10–3.13 (119 passed, 2 skipped per matrix); TShark golden value/position/frame diffs were 0; Project integrity and plaintext guard passed. The authorized field PCAPs remain local and must be re-run post-change. Do not describe 197 soft deltas as already causally attributed, 500 MiB as parity-passed, or choose a production engine.

Next actions:
1. CI validation is complete (Parser CI run 46456512446; Project integrity run 46456512371).
2. Re-run the same four authorized field captures with the enhanced parity tool. Attribute each duplicate-ACK delta by frame evidence; unknown cases remain UNATTRIBUTED.
3. Verify the implemented RFC 5681 negotiated-SACK alternative in the rebased branch CI and then on the same four authorized local field captures.
4. The first offline FIN-overtakes-gap oracle and same-4-tuple generation/RST regression assertions were merged in PR #3 (`19ad1425`). CI passed on Python 3.10–3.13 (120 passed, 2 skipped per matrix), golden diffs all 0, and project integrity/plaintext guard passed. Extend lifecycle coverage to late payload after reset, delayed live close-state cleanup, out-of-order buffer/global flow cap and long-running soak based on PcapPlusPlus/GoPacket evidence.
5. Test timeout, cancellation, child process termination and temp-file cleanup.
6. Only then decide whether a streaming adapter is warranted and compare deployment/license implications. No production engine selection or PRODUCTION_PASS at this stage.


## TCP SACK scoreboard + RST late-payload follow-up (2026-12-01; rebased after PR #3)

Branch: `feat/tcp-sack-scoreboard-and-rst-oracle-rebased-2026-12-01`, based on current main head `4c22a365`. It preserves PR #3's FIN-overtakes-gap oracle and 4-tuple reuse/generation assertion.

The new increment implements:
- Bilateral SYN negotiation gate for SACK Permitted before SACK blocks can be used as duplicate-ACK evidence.
- RFC state semantics: current ACK must equal the greatest cumulative ACK; compare the advertised-window value only with the previous incoming ACK's window, not the previous ACK number. All ACK-bearing segments update last incoming window/greatest-ACK state, but only pure ACKs with no payload/SYN/FIN/RST count as duplicate ACK.
- ACK-relative SACK scoreboard: ranges are offsets from cumulative ACK; on ACK advancement preserve and shift still-unacknowledged ranges and prune only cumulatively acknowledged ranges. Repeat blocks do not count as new, partial extensions do, wraparound is serial-number-safe, and blocks below ACK (DSACK/history) are excluded from out-of-order new-data inference.
- Per-direction 4,096 disjoint-range cap with explicit `TCP_SACK_SCOREBOARD_LIMIT` warning and conservative degradation until cumulative ACK advances.
- RST-before-late-payload offline evidence oracle. PR #3's FIN-overtakes-gap oracle remains in the current base; the earlier same-sequence post-FIN overlap fixture remains explicitly classified as abnormal overlap, not a valid reordering case.

Final test inventory: duplicate-ACK rules 23; stream reassembly 19 (PR #3 FIN-gap test + PR #4 RST-late-payload test); parity tests 12. PR #4 CI result: 138 passed, 2 skipped on each Python 3.10–3.13 matrix; golden value/position/frame diff 0; project integrity and plaintext guard passed.

Still open: same four authorized local PCAPs and 78-delta frame attribution; live FIN/RST close-state retention; idle expiry; tuple reuse over long-lived operation; per-flow/global flow and byte limits; cancellation/timeout/child process/temp file cleanup; soak; license/deployment and production engine decision.


## ACK frame attribution and reassembly-mode review (2026-12-01)

Current branch: `feat/tcp-duplicate-ack-frame-attribution-2026-12-01`, based on main after PR #4.

### Per-frame duplicate ACK evidence

- `analyze_sessions(..., include_ack_decisions=False)` keeps the normal path lightweight. A set of frame IDs can be supplied to collect full state-machine evidence only for those ACK frames; NetParse's own duplicate-ACK frames are also retained.
- The parity tool now runs TShark first, collects its duplicate-ACK frame IDs, then runs NetParse with that target set.
- The report joins the same capture frame on both sides and returns BOTH / TSHARK_ONLY_NETPARSE_REJECTED / NETPARSE_ONLY / UNATTRIBUTED with the exact NetParse rejection reason and the raw ACK/window/SACK state.
- The reason field describes NetParse's own decision only. It does not claim a root network cause or assert Wireshark's implementation internals.
- Original authorized field PCAPs remain local. The historical 78 deltas are not closed until all four are rerun and each frame is reviewed.

### Test inventory merged in PR #5

- `tests/test_tcp_duplicate_ack_rules.py`: 28 test functions.
- `tests/test_tcp_finding_parity.py`: 15 test functions.
- `tests/test_stream_reassembly.py`: 19 test functions.

### Competitor-derived architecture question — separate diagnosis from stream reconstruction

Wireshark's user guide provides independent controls for TCP subdissector reassembly and out-of-order reassembly; the latter is disabled by default, and the guide says users interested only in TCP sequence analysis can disable payload reassembly to reduce memory/processing overhead. GoPacket requires periodic Flush* calls because default page caps are unlimited; PcapPlusPlus preserves closed connection state for a grace interval and has independent cleanup-batch and out-of-order-fragment controls.

Do not change the current API/UI default in this PR. The next architecture review must first enumerate all consumers of `stream_analysis`, then test a backward-compatible diagnostic-only path against the same regression corpus. Candidate explicit modes:
1. TCP diagnosis only (SEQ/ACK/window/SACK/RTT/retransmit/gap/FIN/RST/timeline, no retained payload bytes);
2. optional stream reconstruction (bounded per-flow/global bytes and OOO fragment counts, visible incomplete evidence on cap hit).

Before freezing defaults, measure many-flow skew, one-flow extreme reordering, idle-flow accumulation, FIN/RST late data, tuple reuse, and long soak. Separate offline-PCAP EOF final flush from live-capture periodic expiry/grace retention. No new protocol or production engine selection in this phase.


## TCP per-frame ACK attribution and mode-boundary review (2026-12-01)

Branch `feat/tcp-duplicate-ack-frame-attribution-2026-12-01`, based on the mainline after PR #4.

### Per-frame duplicate-ACK state evidence

- `analyze_sessions(..., include_ack_decisions=False)` retains no verbose per-ACK decision dictionary by default. A selected frame set requests the detailed state only for those frames.
- Existing lightweight `duplicate_ack_events` / `duplicate_ack_observations` remain the source for NetParse-positive frames; the parity path does not create a second large decision object for every positive event.
- Parity runs TShark first, obtains its duplicate-ACK frame IDs, requests NetParse state for those IDs, and joins by the original 1-based capture frame number.
- Output categories: BOTH, TSHARK_ONLY_NETPARSE_REJECTED, NETPARSE_ONLY, UNATTRIBUTED. An explicit negative decision takes precedence over any fallback positive event so contradictory data is visible rather than masked.
- NetParse reason codes describe only NetParse's own decision; they are not network root cause or a claim about Wireshark internals.

### Test inventory on this branch (static count; CI pending)

- `tests/test_tcp_duplicate_ack_rules.py`: 31 test functions.
- `tests/test_tcp_finding_parity.py`: 18 test functions.
- `tests/test_stream_reassembly.py`: 19 test functions.

### Stream-analysis compatibility inventory

Source review found that `service.analyze_capture()` calls `analyze_sessions(parsed)` and returns full `sessions`; both REST analysis routes and CLI serialize this report; the active browser UI `renderStreamPanel()` directly reads `session.stream_analysis.directions` and renders gaps, reassembled chunks, coverage, byte counters, overlaps and payload preview.

Therefore, **do not change the current default** to diagnosis-only in this increment. A possible future explicit mode must keep today's full mode as the default for backward compatibility, introduce an opt-in diagnosis-only request path, and return a machine-readable disabled/not-requested stream state. Audit of packet/field/payload previews is also required: disabling stream reconstruction alone may not solve the current large-PCAP memory limit.

Before a mode split, tests must prove unchanged default REST/CLI/UI schema, full finding parity in diagnosis-only mode, no retained byte buffers/chunks/previews in that mode, visible incomplete/disabled explanation, unchanged multi-point correlation, and measured RSS improvements.


PR #5 status (2026-12-01): merged as `9f2755fc41ce5218d9342ee6eac3219198beddbd`. Parser CI run `46473773819`: Python 3.10–3.13 each 151 passed / 2 skipped; TShark Golden value/position/frame diff 0. Project integrity run `46473773919`: machine state, JSON and plaintext guard all passed. One first-attempt SACK-reason fixture was corrected to actually change the window so the SACK alternative was the only sufficient condition. Original authorized field-PCAP rerun remains pending/local.


## TCP diagnostics-only + lazy capture iterator (2026-12-01; opt-in only)

Branch: `feat/tcp-diagnostics-only-opt-in-2026-12-01`.

Implementation:
- `analyze_sessions(..., stream_mode="full")` defaults to the existing full stream reconstruction. Explicit `diagnostics_only` skips `analyze_streams()`, but retains TCP session diagnostics/counters/handshake/ACK/SACK and returns `stream_analysis.status=not_requested`.
- `decode_packet(..., frame_preview_bytes=4096)` keeps the previous default. Diagnostics-only service sets it to 256 bytes and drops per-packet payload_bytes before session analysis.
- `iter_capture(data)` lazily yields PCAP/PCAPNG records. Existing `read_capture(data)` remains a list wrapper; service uses the iterator, enforces packet cap as it consumes and releases each CapturePacket.data after decode.
- REST single/batch/sample, CLI `--tcp-mode` and bilingual Web mode selection are wired. Full remains default.

Compatibility tests added:
- default full response still has the original stream summary/directions and no mode status;
- diagnostics-only has same packet/session counts, handshake and duplicate ACK events, explicit not_requested state, no directions, 256-byte preview bound;
- multi-point batch correlation remains active in diagnostics-only;
- monkeypatched `analyze_streams` raises if called in diagnostics-only;
- PCAP/PCAPNG `iter_capture()` output equals the backward-compatible list API;
- CLI explicit mode is passed through.

**Memory/evidence boundary**: service still receives the entire upload bytes; parsed packet and field objects, TCP metadata, packet report, and JSON output remain in memory. The lazy iterator removes the extra all-frame CapturePacket list; diagnostics-only removes payload byte copies and most frame hex preview and skips the reassembly buffers/chunks. It is a first-stage memory reduction, NOT a true streaming pipeline and NOT a fix for the former 500 MiB/6 GB MemoryError. Current 100 MiB file limit stays unchanged.

Pending gates: PR full CI matrix, TShark golden, project-state/JSON and plaintext guard; review error/truncation compatibility; record mode-specific RSS on same 10/100 MiB PCAPs; true file-backed upload and bounded decoded-report pipeline remain a separate POC. Live FIN/RST retention/idle expiry/per-flow/global caps/soak and subprocess cleanup remain open.


### PR #6 correction — sequence diagnostics without payload reconstruction

The first draft of diagnostics-only skipped all stream analysis. That would remove useful sequence-gap and out-of-order evidence from a troubleshooting tool, so the design was corrected before merge.

Current PR #6 implementation now runs a separate interval-based sequence geometry path:
- retains only sequence number, payload length, frame index, timestamp and flags;
- reports observed sequence intervals, internal gaps, out-of-order arrivals and overlap ranges;
- never retains/compares payload bytes, never classifies identical vs conflicting overlap, and never emits reassembled chunks/hash/preview;
- reports `TCP_STREAM_OVERLAP_UNVERIFIED` with content status `not_checked`;
- full byte-comparing reassembly remains default and unchanged.

The first PR #6 CI attempt failed because a batch-REST assertion still expected the old `not_requested` status. It was updated to expect `sequence_diagnostics_only` in commit `4667b7b`; the new matrix is running. Earlier run 46559534109: 157 passed / 1 failed / 2 skipped per Python version; golden replay skipped due to pytest failure. No test-green claim until the new run finishes.


### PR #7 rebase and validation status (2026-12-01)

PR #6 was closed unmerged because its branch diverged from current main and GitHub reported a CLI-history conflict. The exact implementation/documentation tree was rebased as a single commit on current main in PR #7:
- PR: https://github.com/yqh-core/netparse-ops-lab/pull/7
- branch: `feat/tcp-diagnostics-only-sequence-rebased-2026-12-01`
- head: `107fa4efd9a5f46ff73a4f891999590520d8a260`

Identical content tree validation on PR #6 commit `82faa723`: Python 3.10–3.13 each 158 passed / 2 skipped; TShark Golden value/position/frame diff 0; project-state/JSON/plaintext guard passed. PR #7's own checks must pass before merge.


### PR #7 merged (2026-12-01)

PR #7 merged as `a73e2991e4c64b6347a08ba35cbd4543a10ea80f`. PR-head CI evidence: Python 3.10–3.13 each 158 passed / 2 skipped; TShark Golden value/position/frame diff 0; project integrity state/JSON/plaintext guard passed (Parser run 46560467972; integrity run 46560467934). Merge-commit CI runs 46560659262 / 46560659231 were queued at merge and must be checked.

Next acceptance gates: (1) same-corpus 10/100 MiB full-vs-diagnostics benchmark with RSS/time/output and non-stream finding parity; (2) original four authorized field PCAPs local same-frame review of all 78 duplicate-ACK deltas; (3) rebase/validate open FIN capture-order PR #1; (4) file-backed input and bounded packet/field/report retention; (5) per-flow/global interval/buffer caps, live/offline lifecycle, incomplete evidence, soak and subprocess cleanup. No 500 MiB fix claim.


## TCP FIN capture-order PR #8

PR #8: https://github.com/yqh-core/netparse-ops-lab/pull/8  
Branch: `feat/tcp-fin-capture-order-rebased-2026-12-01`  
Latest code commit: `3978d28bc7f334c071fbedbbcd371efd020807a9`.

Exact-head validation is pending after a correction that serializes FIN frame pairs as JSON arrays. Required: Python 3.10–3.13 full test matrix, TShark Golden and project-state/JSON/plaintext guard. The first CI run on earlier commit 0f5feff must not be reported as the final result.


### PR #8 merged and merge CI green (2026-12-01)

PR #8 merge commit `16116ffd6e7686c7984b85de9bba8675a30933b3`. Merge Parser CI run `46561433478`: Python 3.10–3.13 each 162 passed / 2 skipped; TShark Golden value/position/frame diff 0. Project integrity run `46561433439` passed. PR #7 merge commit `a73e2991` also passed: 158 passed / 2 skipped per Python version, Golden diff 0, integrity passed.

The next implementation task is not another CI-only change: benchmark full vs diagnostics_only on identical deterministic 10/100 MiB PCAPs, then design the file-backed bounded pipeline. Keep original authorized field PCAPs local for 78 duplicate-ACK attribution. Do not claim 500 MiB support until measured.


### Next P0 — full vs diagnostics-only benchmark

The scale harness now has `--mode-comparison` and uses the actual `analyze_capture` service path for both modes, including JSON report serialization in the measured process. It records elapsed time, peak RSS, report bytes, packet/session/TCP packet counts, non-stream finding counts and stream finding counts. Mainline CI runs one 10 MiB comparison after the Python matrix; 100 MiB remains a deliberate follow-up after reviewing 10 MiB. No 500 MiB benchmark until the input/packet/report pipeline is bounded.


## Wired dispatch communications workstream (2026-12-10)

The user has explicitly expanded the product target to end-to-end wired dispatch communications operations: terminal access/registration, call setup, SDP negotiation, RTP/RTCP media, in-call controls and release. This is a protocol-composition and business-correlation problem; do not treat it as a TCP-only feature.

Planning references:
- Repository-level requirements/protocol inventory: `docs/23_有线调度IMS通信运维需求与协议清单.md`
- Target architecture and correlation model: `docs/24_有线调度通信运维工具目标架构.md`
- Market/source audit: `docs/research/ims_dispatch_open_source_market_audit_2026-12-10.md`
- User capture handoff template: `docs/25_有线调度完整通话抓包交接模板.md`

**Gate before implementation:** obtain an authorized complete PCAP/PCAPNG covering the actual registration-to-call-to-release path, including negotiated dynamic media traffic. Confirm protocol inventory, UDP/TCP/TLS transports, SIP transaction/dialog relationships, every SDP offer/answer and m-line, RTP/RTCP mapping, capture points, time offsets and any core-network/private extensions. The candidate protocol list is not a statement that every candidate exists in the field.

Existing TCP parsing, session correlation, resource budgeting, file-backed input and server-side paging remain shared foundation. TCP-LIFECYCLE-01 cleanup/late-data/tuple-reuse/slow-consumer/soak items remain unfinished and are paused by the scope expansion; they are not marked accepted. No SIP/SDP/RTP/RTCP implementation or production decoder selection is claimed in this planning change.
