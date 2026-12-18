# 2026-12-18 · RTP Finding 投影计数与界面接续纪要（PR #274 合并后）

## 当前基线

- Repository: `yqh-core/netparse-ops-lab`
- Main: `11cbcf00456cfd89439f50be6f8c0283b00c4456`
- PR #274 backend cap accounting merged to main.
- Sole P0 remains 02B.7.

## Backend PR #274 · MERGED

- PR: https://github.com/yqh-core/netparse-ops-lab/pull/274
- Exact head: `33c69b6a3ff35d81ca3b62f8e7c826918c295427`
- Merge commit: `11cbcf00456cfd89439f50be6f8c0283b00c4456`
- Preserves 4,000 RTP-stop Finding / 2,000 Dialog / 64 assessments per Dialog caps.
- Adds per-Dialog eligible/returned/status and lifecycle-level counts; >2,000 Dialogs makes eligible count an explicit lower bound.
- Exact-head Python 3.10–3.13: SUCCESS.
- TShark 5.0.0 oracle: SUCCESS.
- Project Integrity: SUCCESS.
- TCP benchmark: SUCCESS, including 10 MiB full/diagnostics modes, selected-frame on-demand, 100 MiB full/on-demand, 100 MiB paging/export, same-run base-vs-PR A/B, adversarial interval complexity and high-cardinality reverse/shuffled intervals.
- Post-merge main Parser CI and Project Integrity were running at last check; verify their final status separately.

## UI PR #277 · OPEN

- PR: https://github.com/yqh-core/netparse-ops-lab/pull/277
- Branch: `fix/ui-rtp-finding-cap-disclosure-2026-12-18`
- Exact head: `02c6d11650bd214db6c6cbdc9b7b32b8e4c1af5a`
- Base refreshed to main at `11cbcf00456cfd89439f50be6f8c0283b00c4456`.
- Per Dialog, shows three counts: visible in UI (12-card cap), emitted in report, eligible for projection.
- Per-Dialog truncation warning appears even when zero Findings were emitted.
- Once-per-capture lifecycle warning appears when >2,000 Dialogs were supplied and eligible count is a lower bound. It reports inspected/input counts, without inventing omitted Finding identities/counts.
- Existing 12-card preview remains; absence of projection metadata is backward-compatible.
- Regression coverage: 12 visible / 15 emitted / 20 eligible; 0 / 0 / 3; complete 12 / 14 / 14; 2,000 inspected / 2,001 input Dialogs.
- Exact-head Python 3.10–3.13: SUCCESS.
- Inline browser JS syntax and Node UI regression suite: SUCCESS.
- TShark 5.0.0 oracle: SUCCESS.
- Project Integrity: SUCCESS.
- TCP benchmark: queued/in progress at last check; do not merge until success.

### CI fixes discovered

The first exact-head UI run caught two test-harness issues, not product runtime defects:
1. Over-escaped regular-expression delimiters in the test's helper extractor.
2. A double-escaped newline that passed a literal backslash-n into `vm.runInNewContext`.

Both were corrected. The latest exact-head Parser CI completed all Python matrix jobs and UI tests successfully. Keep this history so a later session does not repeat the same mistakes.

## PR cleanup and docs

- PR #272 closed as superseded by #277; its bilingual 12-of-14 preview count is included in #277.
- PR #276 closed as superseded by clean backend/UI split.
- PR #275 docs sync merged at `2a4d9db`.
- PR #278 state/handoff sync merged at `0f2418e`.
- PR #279 is the current documentation/state refresh PR; merge only after its Project Integrity check passes.

## UX research reference

Wireshark User's Guide: https://www.wireshark.org/docs/wsug_html/

Wireshark separates VoIP call list, signaling flow and RTP stream analysis, and lets operators navigate from a selected call to related RTP streams. NetParse should retain progressive disclosure: concise lifecycle summary, then linked signaling and media evidence. This is a workflow reference, not a claim of full feature parity.

## Remaining 02B.7 gates

1. Privacy parity for logs, tracebacks, provider records, reports and JSON export.
2. Integrated Finding/Evidence/report/UI cardinality and resource caps.
3. Unknown/not_assessed/ambiguous/scope parity across Service, API, export and UI.
4. Final exact-head Parser CI, Project Integrity, TCP scale benchmarks and post-merge main checks.

## Next execution

1. Finish PR #277 TCP benchmark; merge only when all exact-head checks pass.
2. Verify PR #274 post-merge main checks.
3. After PR #277 merges, verify post-merge main and end-to-end metadata-to-UI behavior.
4. Continue remaining privacy and unknown/ambiguity/scope parity work.

No WSL. No field-confirmed or production-verified claim. v0.3.1 remains the older TCP local Preview, not a SIP field-validated release.
