# Changelog

## 2026-12-12 · D2.4.3-B1.1 merged (PR #89)

- Merged at `7456c7f7cc57e6292f94d969dd87572eb2709afc`; exact head `c3abd0b1772b335855db2764e492505ca097f86d`.
- Parser CI `48930827883` and Project Integrity `48930827904` passed; main post-merge Parser CI `48931585818` and Project Integrity `48931585834` passed.
- Python 3.10–3.13 each 435 passed / 2 skipped; TShark 5.0.0 oracle passed.
- TCP 10 MiB modes and inline/on-demand, 100 MiB full analysis, paging/export, same-run A/B, adversarial interval and high-cardinality reverse/shuffled gates all passed.
- Added bounded request/response evidence previews and explicit counts/truncation; caps: 16 refs per message type per observation, 64 frame previews, 2,000 candidate edges, 40,000 total evidence refs.
- Added PCAPNG multi-Section/interface and SIP-over-TCP contributing-frame tests, weak/missing identity and same-observation ambiguity negatives, and a default-off bilingual candidate UI.
- No version bump or release tag created; synthetic evidence only, no field confirmation.

## 2026-12-12 · D2.4.3-B2 plan

- Audited the existing local Dialog model and formalized a candidate identity: Call-ID + initiating tag + responding tag, with high-confidence initial-INVITE tag-role provenance.
- Forks with different responding To-tags stay separate; B2BUA-rewritten legs are not heuristically merged.
- Candidate-only links preserve both-side frame/Section/interface evidence; unknown clocks remain NOT_COMPARABLE.
- No B2 Dialog code is claimed implemented yet.


## 2026-12-12 · D2.4.3-A SIP transaction identity confidence

- Audited existing SIP/SDP/RTP/RTCP parsing and call lifecycle logic before further development; no wholesale communications.py rewrite.
- Tightened SIP transaction `strong` confidence: Call-ID, top Via branch, top Via sent-by, CSeq number and CSeq method must all be present.
- Missing/unparsed Via sent-by remains a partial local correlation rather than being overstated as strong.
- Added synthetic positive/negative regression fixture. Awaiting PR Parser CI and Project Integrity before merge.
- Cross-observation SIP/SDP/RTP correlation edges are still planned, not implemented.


## 2026-12-12 · D2.4.2 independent observation timelines merged

- PR #81 merged as `d9bc130384c0e287127b596f280af1fba5e8ccfb`; exact PR head `76db7c2fe4d31039b192c537686977fa6039b148`.
- Added opt-in `observation-timeline-1` with independent per-capture / PCAPNG Section / interface tracks, raw timestamp range, frame references and missing/non-monotonic timestamp counts.
- Single and batch API remain backward-compatible by default; timeline metadata is emitted only when explicitly requested.
- Exact-head Parser CI `48844095716` and Project Integrity `48844095709` passed, including Python 3.10–3.13, TShark 5.0.0 oracle, TCP 10/100 MiB, paging/export, same-run A/B and adversarial/high-cardinality gates.
- Main post-merge Project Integrity `48904870725` passed; Parser CI `48904870811` was still running at the documentation sync cutoff and is not claimed green until rechecked.
- Added D2.4.3 plan separating REGISTER binding, SIP transaction, Dialog/fork, SDP revision/m-line, RTP media leg and RTCP reporter/target; no unverified cross-clock alignment or loss attribution.
- No product version bump or release tag created.


## Unreleased — 2026-11-30

### Product direction
- Reset the active work package to MARKET-01: research real operator problems in communities, forums and GitHub, then integrate mature open-source capabilities before defining new feature work.
- The previous eight-scenario TCP list is unvalidated and no longer a fixed backlog. Existing TCP parser/schema work remains available as internal technical foundation.

### Research
- Added an initial, evidence-graded market signal extract covering community reports, GitHub field cases and a direct open-source product reference.
- Distinguished user demand evidence from repository capability, competitor product claims, standards and analyst inference.

### Previously added engineering assets
- Versioned IANA TCP Option Kind registry snapshot and exhaustive 65,024 Kind × Length boundary cases remain archived.
- Local active workspace baseline: 99 passed / 1 skipped; compileall passed. This is not GitHub Actions evidence.
- No product version bump or tag created. GitHub Actions bootstrap remains blocked before readable job steps/logs.


## Unreleased — 2026-11-30 (research only)

- Added TCP-focused market/problem and competitor source audit.
- Recorded PcapPlusPlus FIN-order and memory-copy reports, plus GoPacket high-rate memory and stream-framing reports.
- Audited NetParse's current 100 MiB / 100,000 packet in-memory pipeline and TShark differential adapter.
- Defined TCP-SCALE-POC-01 as the next gated benchmark; no production engine, dependency, product code, or release tag selected.

## 2026-11-30 · Repository integrity (no change to product behaviour)

- Restored 52 tracked files that enterprise transparent encryption had turned into
  ciphertext before they were committed; the repository content on GitHub is readable again.
- Added `docs/22_仓库明文与WSL工作纪律.md` with the hard discipline (D1-D6) and the
  detection/recovery references.
- Added `scripts/check_encrypted_artifacts.py` as a pre-commit and CI gate, and wired it into
  `.github/workflows/project-integrity.yml`.
- Development now happens in the WSL working tree (`~/work/netparse-ops-lab`); the
  Windows-side copy is read-only.

## 2026-11-30 · TCP finding-level parity (TCP-FINDING-PARITY-01)

- Added `work/NetParse-Ops-Lab/tools/tcp_finding_parity.py`: compares NetParse and TShark
  TCP findings on the same capture. Hard facts (connection set, packet count, payload bytes,
  RST/FIN, zero window) must agree; engine-rule differences are reported as attributed soft
  deltas; claims the capture cannot support are listed as blind spots.
- Added `work/NetParse-Ops-Lab/tests/test_tcp_finding_parity.py` (10 tests).
- Measured on 1667 connections (133 synthetic + 1534 from authorized field captures):
  **0 hard mismatches**, 197 attributed soft deltas, 30 blind spots.
- Recorded K3 in `docs/08_已知问题与修复建议.md`: the duplicate-ACK rule requires an identical
  (seq, ack, window) triple, so a window update ends the duplicate run and field captures show
  duplicate ACKs that NetParse does not report. Rule change awaits an ADR.


## 2026-12-01 · TCP selected-packet detail mode (PR #11 merged)

- Added source frame byte offsets for classic PCAP, PCAPNG EPB and SPB records.
- Added on-demand packet summaries and a stateless selected-frame detail endpoint; the browser sends only the selected raw frame from the original local File.
- Kept REST/CLI inline defaults compatible and preserved full vs diagnostics_only TCP evidence.
- Added Window Scale-derived detail parity, PCAPNG offset, exact-size benchmark generator and full-file SHA256 tests.
- 10 MiB full JSON reduced 95.6095% and peak RSS 89.9148%; diagnostics_only JSON reduced 95.4719% and peak RSS 89.6747%. Findings parity passed; FieldNode 380,370→0.
- 100 MiB full/on-demand completed at 82,578 packets / 66 sessions; JSON 113,981,297 B; peak RSS 1,082,085,376 B. TShark was unavailable on this runner.
- Added competitor architecture research and a protocol-tool methodology reusable for the next protocol. See docs/research/tcp_packet_analysis_architecture_patterns_2026-12-01.md and the session handoff.
- PR #11 merged as 3c93fd703a41773f286b5ec00f0db587f08f09be. No version bump/tag created.


## 2026-12-01 · TCP batch response compaction and packet pagination (PR #12 merged)

- On-demand batch API responses now drop correlation-only packet_signatures from session and observation records after correlation/segment_visibility is complete; inline response remains compatible.
- Packet list pagination limits rendered DOM rows to 200 per page while search/protocol filtering still scans all packet summaries.
- Added multi-point correlation/segment-visibility parity coverage and Node syntax checking for inline browser JavaScript.
- Benchmarks now measure the actual single-capture analyze_capture_batch API contract. At 10 MiB, full response JSON fell 273,180,133→10,634,143 B (-96.11%) and peak RSS 1,324,126,208→128,856,064 B (-90.27%); diagnostics_only response fell 247,674,713→9,852,448 B (-96.02%) and RSS 1,210,216,448→120,324,096 B (-90.06%).
- 100 MiB batch API/on-demand completed: 82,578 packets / 66 sessions; response JSON 97,977,988 B; peak RSS 1,033,506,816 B. TShark unavailable on that runner.
- PR #12 merged as d516a61c8c2172a77b1aa5335c52e84e8e836ac7. No version bump/tag created.


## Unreleased — 2026-12-10 (planning only)

- Added wired dispatch IMS end-to-end protocol inventory and candidate registration/call/media/release workflow.
- Added target cross-protocol architecture, protocol fact/correlation data model and operator call-detail UX.
- Added market/source audit covering sngrep, HOMER, Asterisk, Kamailio, VoIPmonitor and Wireshark/TShark user workflows, open issues and license boundaries.
- Added complete authorized call-capture handoff template.
- Expanded product scope via ADR D21; created DISPATCH-IMS-01 waiting for field PCAP/PCAPNG. Existing unfinished TCP lifecycle work is preserved and paused, not marked complete.
- No SIP/SDP/RTP/RTCP parser code, runtime dependency, product version or release tag was added.


## 2026-12-10 · Wired dispatch architecture and knowledge-base baseline

- Added architecture v1 (L0–L7), complete registration-to-call-to-release workflow, cross-protocol fact/correlation model and operator UI scope.
- Added versioned fault knowledge-base schema, independent severity/confidence/capture-completeness dimensions and first candidate troubleshooting catalogue.
- Added field-calibrated protocol matrix with observed / not-observed / conditional protocol distinctions and staged D1–D5 acceptance gates.
- Recorded D22 architecture decisions; updated project state, roadmap, engineering console and session continuity index.
- Documentation only. Does not claim the PR #23 POC is production-ready, does not declare field-PCAP parity, and does not upload the sensitive original capture.


## 2026-12-10 · IMS decoder POC Gate 0 validation

- PR #30 exact head 9432c764 passed Parser CI and Project Integrity; Python 3.10–3.13 each 309 passed / 2 skipped / 2 warnings.
- Fixed TShark 5.0.0 synthetic IMS selected-field oracle strict match passed; does not claim full decoder/field-PCAP parity.
- 100 MiB TCP paging/export and same-run A/B passed; RSS reduced 2.0286%, elapsed increased 1.8961%, all semantic parity true and report-size delta fully accounted.
- SLL2 provenance tests cover interface index, ARPHRD, packet type, address length, Loopback/outgoing, PCAPNG namespace distinction and truncated headers.
- PR #30 remains a POC integration PR; exact-head checks must be refreshed after this final state sync, and real field/mature-tool/production acceptance remains open.


## 2026-12-12 · D2.4.3-A1 SIP identity hardening merged / A2 negative fixtures

- PR #83 merged at `0c1a0a4d3377110701f4479d5490e6e5159ce6f6`; exact-head Parser CI and Project Integrity passed.
- Strong SIP transaction identity now requires Call-ID, top Via branch, top Via sent-by, CSeq number and CSeq method.
- Added A2 synthetic negative fixtures to ensure conflicting CSeq method or Via sent-by cannot join a response to a different request transaction; awaiting exact-head CI.


## 2026-12-12 · Orphan SIP response state correction

- PR #84's first CI run exposed a pre-existing state precedence bug: a response without a captured request was labeled `final_response_observed`.
- Fixed transaction-state classification so absence of a request takes priority and is reported as `response_without_request_observed`.
- The CSeq-method and Via-sent-by mismatch tests now assert both independent identity groups and the correct evidence-limited state.
- Awaiting a fresh exact-head Parser CI and Project Integrity run.


## 2026-12-12 · D2.4.3-A2 merged; D2.4.3-B1 queued

- PR #85 merged at `a351cec9a7aceb688e15baacb40ca9e7d3f82c7b` after exact-head Parser CI `48908519658` and Project Integrity `48908519894` passed.
- Added negative SIP transaction tests for CSeq-method and Via-sent-by conflicts; fixed orphan-final-response state to stay `response_without_request_observed` without request evidence.
- D2.4.3-B1 is next: additive opt-in batch SIP transaction candidates with capture/Section/interface/frame provenance; no clock normalization, time-order, delay or loss inference. Existing TCP multi-point correlator remains unchanged.


## 2026-12-12 · D2.4.3-B1 initial code slice (CI pending)

- Added opt-in batch `include_sip_correlations` flag; default is false.
- Added per-SIP-message frame/contributing-frame, PCAPNG Section/interface and observed endpoint evidence locations only on opt-in.
- Added pure candidate-only exact five-field SIP transaction correlator; conflicts/incomplete identities do not auto-merge; identical file uploads require explicit distinct sensor/observation IDs.
- Added synthetic and API tests for positive, negative, duplicate-source, opt-in and inline/on-demand behavior.
- No cross-point time calculations; existing TCP correlator unchanged. Exact-head CI/Project Integrity pending.

## 2026-12-12 · D2.4.3-B1 merged; B1.1 queued

- PR #87 merged at `4dc53806b2e96400199c0e1f43d715961da9bb46`.
- Exact-head Parser CI `48911735897` and Project Integrity `48911735891` passed: Python 3.10–3.13, TShark 5.0.0, TCP 10/100 MiB, inline/on-demand, paging/export, A/B and interval stress.
- B1 adds opt-in batch SIP transaction candidate edges with two-sided frame/Section/interface provenance; no cross-point time calculations and no TCP correlator changes.
- B1.1 will extend PCAPNG Section/interface, SIP-over-TCP frame provenance, weak/ambiguous identity, edge/resource caps and compact operator display.
