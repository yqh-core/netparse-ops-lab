# 2026-12-18 · RTP Finding 投影计数与界面接续纪要（更新）

## 当前基线

- Repository: `yqh-core/netparse-ops-lab`
- Main: `0f2418e7b22de42641972f95074aeff69ef6bbb5` (PR #278 state/handoff sync merged)
- Sole P0 remains 02B.7.

## Backend PR #274

- https://github.com/yqh-core/netparse-ops-lab/pull/274
- Head: `33c69b6a3ff35d81ca3b62f8e7c826918c295427`
- Preserves 4,000 Finding / 2,000 Dialog / 64 assessment caps.
- Adds per-Dialog eligible/returned/status and lifecycle-level counts; >2,000 Dialog input marks eligible count as a lower bound.
- Python 3.10–3.13: SUCCESS; TShark 5.0.0: SUCCESS; Project Integrity: SUCCESS.
- TCP benchmark still running; latest observed step: same-run base-vs-PR on-demand TCP session-facts A/B. Adversarial and high-cardinality interval benchmarks remain after A/B.
- Do not merge until all exact-head checks pass.

## UI PR #277

- https://github.com/yqh-core/netparse-ops-lab/pull/277
- Branch: `fix/ui-rtp-finding-cap-disclosure-2026-12-18`
- Current exact head: `47610195b7737b9a145e7387f5a9ed8df07d1f14`
- Shows three distinct counts in each Dialog: visible in UI (12-card cap), emitted in report, eligible for projection.
- Explicit bilingual warning appears for per-Dialog truncation, including zero emitted Findings.
- Adds a once-per-capture warning when >2,000 Dialogs were supplied and lifecycle eligible count is only a lower bound; it states inspected / input Dialog counts and does not invent the number of omitted Dialogs or Findings.
- Backward-compatible when projection metadata is absent.
- Regression cases: 12 visible / 15 emitted / 20 eligible; 0 / 0 / 3; complete 12 / 14 / 14; 2,000 inspected / 2,001 input Dialogs.
- Current head Project Integrity: SUCCESS.
- Current head Parser CI, TShark oracle and TCP benchmark: IN PROGRESS. Earlier head `624721a1...` had Python 3.10–3.13 and TShark SUCCESS, but those results are not carried forward to the changed head.
- No local test execution claimed.

## PR cleanup and docs

- PR #272 closed as superseded by #277; its bilingual 12-of-14 preview count is included in #277.
- PR #276 closed as superseded by the clean split #274 backend + #277 UI.
- PR #275 docs sync merged at `2a4d9db`.
- PR #278 updated state and handoff, merged at `0f2418e`.

## UX research reference

Wireshark User's Guide: https://www.wireshark.org/docs/wsug_html/

Wireshark's mature telephony workflow separates VoIP call list, signaling flow and RTP stream analysis, while enabling navigation from a selected call to its related RTP streams. NetParse should use the same progressive-disclosure principle: concise lifecycle overview, then linked signaling and media evidence. This is a workflow reference, not a claim of full feature parity.

## Remaining 02B.7 gates

1. Privacy parity for logs, tracebacks, provider records, reports and JSON export.
2. Integrated Finding/Evidence/report/UI cardinality and resource caps.
3. Unknown/not_assessed/ambiguous/scope parity across Service, API, export and UI.
4. Final exact-head Parser CI, Project Integrity, TCP scale benchmarks and post-merge main checks.

## Next execution

1. Finish PR #274's A/B, adversarial and high-cardinality benchmark gates; merge only when green.
2. Finish PR #277 current-head parser/TShark/benchmark checks; do not reuse prior-head CI.
3. After backend merge, refresh #277 against main and verify metadata-to-UI end-to-end.
4. Continue the remaining privacy and unknown/ambiguity parity work.

No WSL. No field-confirmed or production-verified claim. v0.3.1 remains the older TCP local Preview, not a SIP field-validated release.
