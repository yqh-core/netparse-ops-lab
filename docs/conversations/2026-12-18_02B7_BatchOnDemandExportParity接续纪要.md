# 2026-12-18 · 02B.7 batch/on-demand/export parity continuation

## Live baseline

- Main remains at `fc08b4f6b916fb340ace24359511711ea9a27e38` for this work batch.
- PR #290: [browser streamed JSON export integrity](https://github.com/yqh-core/netparse-ops-lab/pull/290), exact head `e7b37d208b66f9c3ae8f8fa354ea9c25a744cc89`. Project Integrity #50224969807 SUCCESS. Parser CI #50224969891 still running at sync: Python 3.10–3.13 and TShark 5.0.0 succeeded; TCP scale benchmark still running.
- PR #291: [wired-dispatch Preview quickstart and status handoff](https://github.com/yqh-core/netparse-ops-lab/pull/291), exact head `8760072a89ff37933e02c46e1279dc1d66135134`. Project Integrity #50225193831 SUCCESS. Parser CI #50225193640 still running at sync: Python 3.10–3.13 and TShark 5.0.0 succeeded; TCP scale benchmark still running.
- PR #292: [batch on-demand RTP trust parity](https://github.com/yqh-core/netparse-ops-lab/pull/292), exact head `d900eb6e49b216494d4c38f754760cc87ea14b5d`. Test-only change. GitHub Actions runs were not yet returned when checked; no pass claim.

## New work completed

Added `test_batch_on_demand_api_and_json_export_preserve_not_assessed_scope` to `work/NetParse-Ops-Lab/tests/test_rtp_stop_service_integration.py`.

The test configures the single-capture RTP-stop trust runtime, submits two similar PCAPNG files through `/api/analyze-batch` with `packet_detail_mode=on_demand`, exports the temporary report, and verifies:

1. The configured provider is never invoked by batch analysis.
2. Both capture scopes remain independent.
3. Each capture retains `not_assessed` RTP-stop assessments and emits no trusted RTP-stop Finding.
4. The communication media lifecycle projection is identical between the API response and streamed JSON export for each capture.
5. Synthetic clock, policy and continuity secret material is absent from the exported report.

This closes a concrete test gap: inline batch trust isolation and single-capture on-demand export were already covered, but their combined batch + on-demand + export path was not.

## Research refresh

Mature-tool comparison remains grounded in public official materials:
- Wireshark/TShark provides mature protocol decoding, TCP analysis, stream following/reassembly and display filters; keep it as parser/oracle and expert drill-down reference, not a duplicate implementation. See [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html/) and [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html).
- sngrep groups SIP messages by Call-ID and presents call-flow diagrams from PCAP/live capture; keep it as a compact SIP ladder comparator. See [sngrep README](https://github.com/irontec/sngrep/blob/master/README).
- HOMER 11 provides HEP ingest, search, REST API, call-flow and packet export workflows; treat it as telecom observability/search infrastructure rather than a drop-in offline decoder. See [HOMER 11 docs](https://sipcapture.github.io/homer/) and [Search CLI](https://sipcapture.github.io/homer/SEARCH/).

These sources establish product capabilities and workflow patterns, not market demand frequency. Do not turn them into unsupported incident statistics.

## Next execution

1. Wait for PR #290 and #291 benchmark jobs and all required checks; merge only after exact-head success.
2. Ensure PR #292 Actions are registered; run the new test and fix failures before merge.
3. Audit all provider-record/log/report/export privacy surfaces with sentinel negative tests.
4. Finish Finding/Evidence/report/UI cardinality and resource-limit/truncation parity.
5. Close 02B.7 with exact-head and main post-merge gates.
6. Only after 02B.7 closes, start KB-A0–A4; then continue UX-02 and UX-03/04.

## Product maturity guardrails

- v0.3.1 local Preview, non-production.
- KB 21 rules (13 active / 8 planned), active synthetic-regression-only.
- Field-confirmed: 0; production-verified: 0.
- No WSL. Keep unauthenticated Preview bound to localhost.


## 2026-12-18 later-session addendum

- PR #290 merged to main as `4e7ca83d5a433af59aa8cdcedeeb41697c49a6eb`; exact-head Parser CI #50224969891 and Project Integrity #50224969807 both SUCCESS.
- PR #293 now carries the rebased batch + on-demand + JSON export trust-scope regression at exact head `67ca901a8ea2a4d9e6f92a1f91861b5fe2f7b662`. It additionally asserts that provider exception sentinels never enter application logs. Project Integrity #50226116940 SUCCESS; Parser CI #50226116893 in progress (Python matrix SUCCESS; TShark and TCP benchmark still running).
- PR #294 is the rebased Windows wired-dispatch Preview quickstart and state handoff. Project Integrity #50226039598 SUCCESS; Parser CI #50226039610 in progress (Python matrix and TShark oracle SUCCESS; TCP benchmark running).
- PR #295 adds an executable Node VM test for the actual browser `exportReport()` behavior. It rejects truncated/malformed/null/array-root/mismatched reports without download and permits one download only for a valid matching report. Project Integrity #50226214896 SUCCESS; Parser CI #50226214845 in progress.
- PR #292 and PR #291 were closed as superseded by rebased PR #293 and PR #294 respectively; no code or documentation content was dropped.

Do not report PR #293/#294/#295 as merged or all-green until their exact-head Parser CI finishes. Keep the main baseline at `4e7ca83d5a433af59aa8cdcedeeb41697c49a6eb` until subsequent merge commits are verified.


## Status-document self-validation note

The latest CURRENT_STATUS / PROJECT_STATE_CURRENT edits are part of PR #294 itself. Their final commit necessarily creates a new exact-head CI run. Resolve the live PR head and Actions runs from GitHub; do not treat earlier PR #294 runs as validation of this final status-sync commit.


## 2026-12-18 final merge update

- PR #293 merged as `9c40f352cc90e55b1b908c731dbb0cb4233998e9`. Exact-head Project Integrity #50226116940 and Parser CI #50226116893 SUCCESS; Python 3.10–3.13, TShark 5.0.0 oracle and TCP 10 MiB benchmark all passed.
- PR #295 merged as `1a9dcd49fed192f2799b5db66fe47745a4b29d33`. Exact-head Project Integrity #50226214896 and Parser CI #50226214845 SUCCESS; executable Node VM browser export behavior test is now in CI.
- PR #294 remains the Windows wired-dispatch Preview quickstart/status handoff. Its status snapshot was refreshed in this branch; exact-head Actions must validate these latest documentation commits before merge.
- Main baseline after the two merges: `1a9dcd49fed192f2799b5db66fe47745a4b29d33`.
