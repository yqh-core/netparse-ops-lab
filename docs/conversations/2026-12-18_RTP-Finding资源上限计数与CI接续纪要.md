# 2026-12-18 · RTP Finding 资源上限计数与 CI 接续纪要

## 本轮主线

- Repository: `yqh-core/netparse-ops-lab`
- Main baseline after docs PR #273: `44f0b83a33f60f03e0dc04fbddc4bcb5e5aa6cae`
- Sole P0: `DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7`

## PR #272 status

- https://github.com/yqh-core/netparse-ops-lab/pull/272
- Head: `ff451c24882a75539c33328bf128253f10622815`
- Python 3.10 / 3.11 / 3.12 / 3.13: SUCCESS.
- Wireshark/TShark 5.0.0 oracle: SUCCESS.
- Long TCP mode benchmark: still running at this sync. It has already completed:
  - 10 MiB full vs diagnostics-only
  - inline vs selected-frame on-demand
  - near-limit 100 MiB full TCP on-demand analysis
  - 100 MiB server-side paging and full export
- Remaining benchmark steps:
  - same-run base-vs-PR on-demand session-facts A/B
  - adversarial TCP interval insertion complexity
  - reverse/shuffled high-cardinality interval benchmarks
- Do not merge until the entire exact-head required workflow completes successfully.

## PR #274 · RTP Finding cap accounting

- https://github.com/yqh-core/netparse-ops-lab/pull/274
- Branch: `fix/rtp-stop-finding-cap-accounting-2026-12-18`
- Exact head: `33c69b6a3ff35d81ca3b62f8e7c826918c295427`
- Changed:
  - `work/NetParse-Ops-Lab/netparse/transport_findings.py`
  - `work/NetParse-Ops-Lab/tests/test_transport_findings.py`

### Problem

The existing projection enforced `MAX_RTP_STOP_FINDINGS = 4000` and inspected at most 2,000 Dialogs, but returned early at the Finding cap without recording how many eligible Findings were omitted. Consumers could mistake a bounded list for a complete result.

### Change

- Preserve the 4,000 normalized RTP-stop Finding cap.
- Preserve the 2,000 Dialog inspection cap and 64 assessments per Dialog.
- Add per-Dialog `transport_finding_projection` metadata: complete/truncated, eligible count, returned count and global cap.
- Add lifecycle-level projection accounting: eligible count, returned count, dialog count, caps and truncation status.
- If more than 2,000 Dialogs are supplied, mark eligible count as a lower bound instead of claiming an exact total.
- Continue inspecting bounded inputs after the Finding cap so the exact eligible count is known when all Dialogs are within the inspection limit.

### Regression coverage

- 2,000 Dialogs × 3 eligible assessments = 6,000 eligible candidates; assert exactly 4,000 returned, exact eligible count 6,000, and per-Dialog returned/omitted counts.
- 2,001 Dialog input; assert explicit truncation and lower-bound semantics.

### CI

At sync time PR #274 exact-head Parser CI, TShark oracle and Project Integrity were running/queued. No local test execution is claimed. Do not merge until all required exact-head checks pass.

## UI follow-up

PR #274 currently adds report metadata and regression tests. A follow-up UI slice must consume per-Dialog metadata and explain:
- how many eligible Findings exist for the Dialog;
- how many were actually projected;
- whether the cap caused omissions;
- that a truncated preview is not evidence that no other candidate exists.

Keep the operator view concise and bilingual. Do not present a global lifecycle count as a per-Dialog count.

## Remaining 02B.7 gates

1. Logs, tracebacks, provider-record diagnostics, report and JSON export privacy parity.
2. Integrated Finding/Evidence/report/UI resource and cardinality limits.
3. Unknown/ambiguity/scope parity across Service, API, export and UI.
4. Final 02B.7 DoD and main post-merge gates.

No WSL. No production or field-validation claim. `v0.3.1` remains local Preview/non-production.

## Next session entry

1. Refresh PR #272 long benchmark and PR #274 exact-head checks.
2. Merge only fully green exact-head changes; verify post-merge main.
3. Connect per-Dialog cap accounting to the bilingual UI.
4. Continue the privacy and unknown/ambiguity gates.
5. Update `PROJECT_STATE.json`, docs index and dated handoff at the end of the batch.
