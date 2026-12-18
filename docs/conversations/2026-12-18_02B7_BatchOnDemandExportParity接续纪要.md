# 2026-12-18 · 02B.7 batch/export parity and wired-dispatch Preview handoff

## Live baseline

- Main code baseline after PR #293 and #295: `1a9dcd49fed192f2799b5db66fe47745a4b29d33`.
- PR #290 merged as `4e7ca83d5a433af59aa8cdcedeeb41697c49a6eb`: browser validates streamed JSON syntax and analysis identity before download. Exact-head Parser CI #50224969891 and Project Integrity #50224969807 SUCCESS.
- PR #293 merged as `9c40f352cc90e55b1b908c731dbb0cb4233998e9`: batch + on-demand + JSON export RTP-stop trust-scope parity; single-capture trust provider is not invoked by batch; per-capture `not_assessed` remains intact; API and export lifecycle projections match; sensitive sentinel values are absent from report/logs. Exact-head Parser CI #50226116893 and Project Integrity #50226116940 SUCCESS.
- PR #295 merged as `1a9dcd49fed192f2799b5db66fe47745a4b29d33`: executable Node VM test exercises the actual browser `exportReport()`; malformed/truncated/null/array/mismatched report payloads cannot download, while a valid matching report downloads once. Exact-head Parser CI #50226214845 and Project Integrity #50226214896 SUCCESS.
- All three Parser CI runs passed Python 3.10–3.13, TShark 5.0.0 oracle and TCP 10 MiB benchmark.
- Documentation is being re-established on a branch created directly from current `main`; the earlier PR #294 branch was based on the pre-merge mainline and is superseded.

## Product / operator workflow

The Windows localhost quickstart is `work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md`. It covers REGISTER → SIP call lifecycle → SDP → RTP/RTCP → SCTP/Diameter evidence review, capture-role labeling, evidence-frame drill-down, privacy and confidence boundaries. No WSL; keep the unauthenticated Preview bound to 127.0.0.1.

The intended default operator flow remains: business outcome → primary finding/risk → evidence frames → capture limitations/uncertainty → concise next checks. Do not overwhelm non-expert users with every protocol field by default.

## 02B.7 remaining DoD

1. Audit sentinel-based privacy across provider records, application logs, reports and JSON exports.
2. Ensure UNKNOWN/CANDIDATE/not_assessed, ambiguity, capture scope and time-window semantics remain consistent across Service/API/JSON/UI.
3. Complete integrated Finding/Evidence/report/UI cardinality and resource caps, including explicit truncation accounting and bounded work.
4. Run exact-head Project Integrity + Parser CI, then main post-merge gates. Do not declare 02B.7 closed until every item passes.

## Next execution

1. Merge the mainline-based quickstart/status/handoff PR only after exact-head checks pass.
2. Implement integrated Finding/Evidence/report/UI cardinality and truncation accounting with tests for boundary, overflow, and stable ordering.
3. Audit remaining provider-record/log/report/export privacy surfaces with synthetic sentinel values.
4. Close 02B.7.
5. Only then start KB-A0–A4, followed by UX-02 and UX-03/04.

## Maturity guardrails

- v0.3.1 local Preview, not production deployment.
- Knowledge base has 21 rules (13 active / 8 planned); active rules remain synthetic-regression-only.
- Field-confirmed rules: 0; production-verified rules: 0.
- Do not upload unauthorized PCAPs or secrets to GitHub. No WSL. Do not expose unauthenticated Preview beyond localhost.


## Documentation PR tracking update

- The old PR #294 has been closed as superseded; no unique content was dropped.
- Replacement PR #296: https://github.com/yqh-core/netparse-ops-lab/pull/296. Branch was created directly from main baseline `1a9dcd49fed192f2799b5db66fe47745a4b29d33`.
- On the first PR #296 head `9b93284ed0d6549dba0dbce4e5cc167a03d092cc`, Project Integrity #50230964760 succeeded; Parser CI #50230964777 was in progress. The subsequent status-sync commits changed the exact head; re-fetch current PR head and Actions before merge.
