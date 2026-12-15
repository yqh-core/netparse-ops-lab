# 2026-12-15 · UX-01 capture-first progressive disclosure 与 02B.7 接续

## Main baseline at branch creation
- Live main: `e31a8ca31d7678122362776d99af31f05973a538`.
- PR #248 merged at `8e23660ed6931df04aa5f93cbc2eab1370a07689`: synthetic PCAPNG → host trusted runtime → `analyze_capture()` → exactly one RTP-stop assessment + one normalized `transport-finding.v1` candidate, with exact Dialog/MediaSection scope and last-RTP frame. Default no-runtime path remains `not_assessed` and emits 0 RTP-stop Findings. Missing PCAPNG filter/drop metadata may be filled only by verified same-scope continuity manifest; explicit observed filter/drop/truncation cannot be overridden.
- PR #248 exact-head: Parser CI 49551749426 SUCCESS; Project Integrity 49551749508 SUCCESS. Main post-merge Parser CI 49553384640 SUCCESS; Project Integrity 49553384518 SUCCESS.
- PR #247 merged at `c5b27686e33a9e78a33f35366e983abd9ccfc295`: per-Dialog normalized Finding UI, strict scope/identity, bilingual LOW/UNKNOWN candidate labels, caveat and evidence frame navigation. Exact-head Parser CI 49548339200 and Project Integrity 49548339367 SUCCESS; main post-merge Parser CI 49549658430 and Project Integrity 49549658326 SUCCESS.
- PR #250 merged at `e31a8ca31d7678122362776d99af31f05973a538`: canonical UX plan `docs/90_通信数通运维工具用户体验与结果展示优化计划_2026-12-15.md`, including UX-01–04 and competitor interaction patterns. Exact-head Project Integrity 49553768598 SUCCESS; main post-merge Project Integrity 49553848341 SUCCESS.

## Current P0
`DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7` remains the only engineering P0.
Positive Service path and per-Dialog UI card have been implemented in separate merged PRs. Stage 02B must not be marked complete until the fail-closed trust/clock/collector/scope/identity/media-state matrix, unknown/ambiguity, batch isolation, privacy/resource caps, API/export/UI parity, and full CI gates are satisfied.

## UX-01 implementation in this branch
Branch: `feat/operator-first-ux-01-2026-12-15`.

Implemented strictly against canonical docs/90:
1. Keep TCP analysis mode visible; move only the three cross-observation SIP transaction / SIP Dialog / RTCP experiment checkboxes into a native default-collapsed “高级关联（实验） / Advanced correlations (experimental)” disclosure. Preserve existing IDs and unchecked defaults.
2. Clarify upload help: ordinary single-point captures can use defaults; multi-point captures can be labeled. Link file input to help text and announce selected file count through aria-live.
3. Move Capture Quality & Evidence Coverage before the global packet/session/Finding/multi-point metrics.
4. Communication summary now shows exactly four core metrics by default: registration transactions, call groups, SDP-confirmed RTP packets and Diameter messages. Existing SIP, TCP SIP, incomplete TCP SIP, SDP contracts, unlinked RTP, RTCP and SCTP counts are still present inside a default-collapsed “更多协议统计 / More protocol statistics” disclosure.
5. Clarify scenario selection as optional.
6. Add visible keyboard focus styling and responsive disclosure layout.
7. Add `tests/test_operator_first_ui.mjs` and register it in Parser CI.
8. Update docs/90 implementation status and docs/88 P0 state after PR #247/#248.

Non-goals: no parser changes, no analysis semantics change, no checkbox default change, no TCP mode default change, no Finding schema/threshold/severity/confidence change, no JSON/report changes, no version bump, no new runtime dependencies.

## Validation and merge gate
- Read back HTML, test, workflow and docs from this branch.
- Parser CI exact-head must pass Python 3.10–3.13, JavaScript syntax/UI tests, TShark 5.0.0 oracle, Golden replay, 10/100 MiB, paging/export, same-run A/B, adversarial and high-cardinality gates.
- Project Integrity must pass.
- Then merge into the latest main with expected head and verify post-merge Parser CI + Project Integrity.
- Do not claim UX-01 done before exact-head gates succeed.
- PR #251 is closed because it was based on stale main and duplicated the now-canonical UX plan; no changes from #251 were merged.

## Product maturity
- v0.3.1 local Preview; not production.
- Current KB remains 21 rules (13 active / 8 planned); active rules synthetic-only.
- field-confirmed=0; production-verified=0.
- Authorized field-PCAP parity and production decoder selection remain open.


## Latest-main reconciliation and UX refinement
- PR #254 added issue-level community research after the branch's original base; the final merge must retain current main `96d1140a6e50505cdda0f8f04028b98edbc784e8` and its research index/file.
- TCP analysis mode remains visible according to the canonical UX-01 contract. The single Analyze button is placed beside the optional scenario selector; actual DOM order is capture import → scenario selection → Analyze → export.
- The Node UI regression asserts scenario selection precedes Analyze and the Analyze ID remains unique. Responsive layout keeps the same order on narrow screens.
- No parser, Finding, active KB rule, runtime, report/export schema or version change.
