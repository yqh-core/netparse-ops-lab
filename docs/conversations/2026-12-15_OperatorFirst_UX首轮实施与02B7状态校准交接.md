# 2026-12-15 · Operator-first UX 首轮实施与 02B.7 状态校准

## Live main before this UX PR
- Main HEAD: `7c532f288593425dae5bf73eba95a0d2bcef880e`.
- PR #247 merged: normalized RTP-stop candidate Finding is rendered in per-Dialog media lifecycle UI. Exact-head Parser CI 49548339200 SUCCESS; Project Integrity 49548339367 SUCCESS. Main post-merge Parser CI 49549658430 SUCCESS; Project Integrity 49549658326 SUCCESS.
- PR #249 merged: de-identified practice requirements for IMS Cx ↔ SIP registration and group-call Dialog correlation. Merge SHA `7c532f288593425dae5bf73eba95a0d2bcef880e`.
- Product remains v0.3.1 local Preview, not production. Current KB 21 rules (13 active / 8 planned); active rules synthetic-only; field-confirmed=0; production-verified=0.

## Current work package
`DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7` remains the unique P0.

Corrected status: PR #247 closed the specific UI rendering gap but did not change trusted runtime or assessment thresholds. 02B.7 is NOT complete. Still required: a trusted host-bootstrap Service positive round-trip producing exactly one normalized Finding bound to the exact Dialog/Fork/SDP/MediaLeg, with bilingual UI and evidence-frame navigation; then full fail-closed negative, unknown, batch, privacy/resource acceptance.

## This UX slice in branch
Branch: `feat/operator-first-ux-progressive-disclosure-2026-12-15`.

Changes made:
1. `work/NetParse-Ops-Lab/web/index.html`: TCP mode and three cross-observation experimental controls grouped inside native `details/summary`, collapsed by default; no control IDs/default values or analysis logic changed.
2. Scenario label updated to “排查重点（可选）” / “Troubleshooting focus (optional)” and select associated with its descriptive text.
3. File chooser help linked with `aria-describedby`; selected-file count marked `aria-live=polite`.
4. Visible keyboard focus style for buttons, inputs, selects and disclosure summaries.
5. Larger operator-facing communication and capture-quality typography, plus narrow-screen adjustments.
6. New `tests/test_operator_first_ui.mjs`, added to Parser CI.
7. New UX baseline: `docs/90_普通运维优先的用户体验与界面优化计划_2026-12-15.md`.
8. Updated docs/88 to mark PR #247 UI work as complete and retain the remaining Service round-trip and fail-closed acceptance.
9. README / docs index / PROJECT_STATE synchronized in this branch after final checks.

No parser semantics, Finding schema, default TCP mode, experimental checkbox behavior, report JSON, severity/confidence, or PCAP limits changed.

## Research basis
- Wireshark: packet list → details → bytes, filters, Follow SIP Call, Expert Info.
- sngrep: SIP call list and message-flow ladder; Media Inspector / RTP workflow.
- VoIPmonitor: SIP/RTP ladder, evidence export and CDR contextual drill-down.
- HOMER: dashboard/query workflows and Call-ID linking.
- Arkime: session search, time-range timeline, contextual filter actions and PCAP export.
- Sources and exact takeaways are recorded in docs/90. These are interaction-pattern references, not market-share evidence.

## Validation to complete
- Re-read changed HTML, test and workflow from this branch.
- Inspect exact-head Parser CI (Python 3.10–3.13, TShark 5.0.0, tests, golden, 10/100 MiB, paging/export and A/B) and Project Integrity.
- If any failure, fix within the UX slice without removing tests or lowering gates.
- After merge, verify main post-merge Parser CI and Project Integrity.
- Do not claim the UX slice has passed until exact-head checks report success; do not claim 02B.7 complete based on UI-only work.

## Next actions
1. Complete this UX PR and publish a single summary with tested status.
2. Resume 02B.7 Service trusted-runtime positive round-trip.
3. After Stage 02B closes, assess the IMS Cx—SIP case requirements (PR #249 / docs/89) within D2.5-B1 KB review; candidate rules remain planned, not active.
4. Continue UX-1 Operator Summary / UX-2 Call and Dialog ladder only after checking the live code for equivalent behavior.
