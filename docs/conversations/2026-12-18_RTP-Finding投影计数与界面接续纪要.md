# 2026-12-18 · RTP Finding 投影计数与界面接续纪要

## 当前主线与基线

- Repository: `yqh-core/netparse-ops-lab`
- Main baseline: `2a4d9db980f7a3f3e99a8486a292f26746d3fe12` (PR #275 docs/state sync merged)
- Sole engineering P0 remains 02B.7 trust/privacy/resource/unknown parity.

## Backend PR #274

- https://github.com/yqh-core/netparse-ops-lab/pull/274
- Branch: `fix/rtp-stop-finding-cap-accounting-2026-12-18`
- Exact head: `33c69b6a3ff35d81ca3b62f8e7c826918c295427`
- Existing limits preserved: 4,000 RTP-stop Findings, 2,000 Dialogs, 64 assessments per Dialog.
- Add per-Dialog eligible/returned counts and complete/truncated status.
- Add lifecycle-level total/returned counts and lower-bound semantics if >2,000 Dialogs are supplied.
- Regression cases: 6,000 eligible candidates with 4,000 emitted; 2,001 Dialogs with explicit lower-bound.
- Python 3.10–3.13: SUCCESS.
- TShark 5.0.0 oracle: SUCCESS.
- Project Integrity: SUCCESS.
- TCP benchmark still running. At last observation, the 10 MiB mode comparison, selected-frame on-demand, and 100 MiB full on-demand analysis had passed; 100 MiB paging/page-latency/full-export was running. Same-run base-vs-PR A/B and adversarial/high-cardinality interval tests remained.
- Do not merge until all exact-head checks, including benchmark, pass.

## UI PR #277

- https://github.com/yqh-core/netparse-ops-lab/pull/277
- Branch: `fix/ui-rtp-finding-cap-disclosure-2026-12-18`
- Exact head at initial PR creation: `624721a1dc6a70ce480b8b26dc655f2986b5c455`
- Bilingual UI shows three different quantities: visible in UI, emitted in report, eligible for projection.
- Per-Dialog truncated metadata triggers an explicit warning; warning also appears if zero Findings were emitted.
- Existing 12-card UI cap remains.
- If metadata is absent, the UI remains backward-compatible.
- Regression fixtures: 12 visible / 15 emitted / 20 eligible; 0 / 0 / 3; complete 12 / 14 / 14.
- GitHub check suite was queued at sync; no test pass is claimed. Refresh the live PR head before reporting checks.

## PR cleanup

- PR #272 closed as superseded by #277; its 12-of-14 bilingual preview count and tests are consolidated in #277. Its earlier exact-head checks had passed.
- PR #276 closed as superseded to avoid a stacked combined PR; backend and UI are now cleanly split as #274 and #277.
- PR #275 documentation/state sync merged at `2a4d9db980f7a3f3e99a8486a292f26746d3fe12`.

## Mature-tool UX reference

Wireshark User's Guide: https://www.wireshark.org/docs/wsug_html/

Wireshark separates VoIP call list, signaling flow, and RTP stream analysis, while allowing navigation from a selected call to related RTP streams. NetParse should retain this progressive workflow: lifecycle summary first, then signaling/evidence/media details. Avoid flattening all protocol fields into one dense view. This is a workflow reference, not evidence that NetParse already matches every Wireshark capability.

## Remaining 02B.7 gates

1. Privacy parity for logs, tracebacks, provider records, reports and JSON export.
2. Integrated Finding/Evidence/report/UI cardinality and resource limits, including a once-per-capture lifecycle warning when the >2,000 Dialog inspection limit makes counts a lower bound.
3. Unknown/not_assessed/ambiguous/scope parity across Service, API, JSON export and UI.
4. Final exact-head Parser CI, Project Integrity, TCP scale benchmarks and post-merge main checks.

## Next session entry

1. Refresh PR #274 benchmark jobs and merge only after all exact-head checks pass.
2. Refresh PR #277 checks; its check suite must run on the main-targeted PR.
3. After #274 merges, refresh #277 against current main and verify the full metadata-to-UI behavior.
4. Add lifecycle-level lower-bound visibility once per capture view (not repeated on every Dialog card).
5. Continue the remaining privacy and unknown/ambiguity gates.

No WSL. No production or field-validation claim. The v0.3.1 package remains the older TCP local Preview, not a SIP field-validated release.
