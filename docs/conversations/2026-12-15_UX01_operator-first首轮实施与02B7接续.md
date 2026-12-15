# 2026-12-15 · UX-01 operator-first 首轮实施与 02B.7 接续

## Main baseline
- Main at implementation branch creation: `96d1140a6e50505cdda0f8f04028b98edbc784e8`.
- Current sole engineering P0: `DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7`.
- PR #247 merged `c5b27686e33a9e78a33f35366e983abd9ccfc295`: normalized per-Dialog RTP-stop Finding UI, exact dialog/scope matching, bilingual LOW/UNKNOWN labels, capture caveat and last-RTP frame navigation.
- PR #248 merged `8e23660ed6931df04aa5f93cbc2eab1370a07689`: synthetic PCAPNG end-to-end positive through host trust runtime and `analyze_capture()`; exactly one candidate assessment + one normalized Finding; default no-runtime remains not_assessed and emits 0 Findings; signed same-scope continuity can fill only absent filter/drop metadata. Main post-merge Parser CI run 49553384640 SUCCESS.
- PR #249 merged: de-identified IMS Cx ↔ SIP REGISTER requirements and future candidate KB/test plan (`docs/89`).
- PR #250 merged: canonical UX plan `docs/90`, UX-01–04 and operator-first progressive disclosure.
- PR #254 merged: dated sngrep/HOMER/Arkime UI issue research; qualitative case studies only, not demand-frequency claims.

## UX-01 implementation in this branch
Branch: `feat/operator-ux-01-final-2026-12-15`.

1. First-use guidance shows: load capture → choose an optional troubleshooting focus → analyze.
2. Upload help is linked with `aria-describedby`; selected-file count is announced with `aria-live`.
3. TCP analysis mode stays visible and keeps default `full`. Only the three experimental cross-observation SIP transaction / Dialog / RTCP controls are placed in a native disclosure that is closed by default.
4. Analyze action moves beside the optional scenario selector, not before it.
5. Capture Quality & Evidence Coverage appears before aggregate metrics.
6. Communication summary shows four core counts by default (REGISTER transactions, call groups, SDP-confirmed RTP packets, Diameter messages); all other SIP/TCP/SDP/RTP-unlinked/RTCP/SCTP counts remain available in a default-collapsed More protocol statistics section.
7. Keyboard focus styling, narrow-screen disclosure layout, bilingual labels and a dedicated Node regression are added.
8. No parser/service/Finding/KB/export/release-version semantics are changed; packet list, field detail and byte view remain available for expert drill-down.

## Validation/merge gate
- Read back UI, new Node test, CI workflow and docs from this branch.
- Exact-head Parser CI must pass JavaScript syntax/UI tests, SIP/Dialog and media lifecycle UI tests, Python 3.10–3.13, TShark 5.0.0, and existing performance/export/resource gates.
- Project Integrity must pass.
- Merge with expected head only after both workflows succeed.
- Verify main post-merge Parser CI and Project Integrity before claiming completion.

## Remaining 02B.7 work
Positive Service + Finding + per-Dialog UI path exists. Remaining gate is the fail-closed trust/clock/collector/scope/identity/media-state matrix; unknown and ambiguity; batch isolation; privacy/resource caps; API/export/UI parity; full exact-head and post-merge CI. Do not mark Stage 02B done until all are satisfied.

## Product maturity
- v0.3.1 local Preview; non-production.
- KB 1.8.0: 21 rules (13 active / 8 planned); active rules synthetic-regression-only.
- field-confirmed=0; production-verified=0.
- Production host trust providers and authorized field-PCAP validation remain unavailable.
