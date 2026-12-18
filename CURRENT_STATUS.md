# NetParse Ops Lab — Current Status (2026-12-18)

> This is the current-session status overlay. The long historical ledger remains in `PROJECT_STATE.json`; this file and `PROJECT_STATE_CURRENT.json` supersede its older top-level snapshot when determining the live 2026-12-18 state.

## Live code baseline

- Main after PR #287 merge: `68e44f92309bdf095959cf625d0e1b656fcea8c9`.
- PR [#287](https://github.com/yqh-core/netparse-ops-lab/pull/287) merged: report-store packet-page and JSON export exception privacy.
- PR #287 exact head: `8467e6034dfddfa8263148d4f4bb39259b678fdb6`.
- Exact-head Parser CI [50220864455](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50220864455) SUCCESS; Project Integrity [50220864497](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50220864497) SUCCESS.
- Main post-merge Project Integrity [50224375955](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50224375955) SUCCESS.
- Main post-merge Parser CI [50224376010](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50224376010) was IN_PROGRESS at this sync; do not claim main is fully green until it completes.

## Latest UI improvement in progress

- PR [#290](https://github.com/yqh-core/netparse-ops-lab/pull/290): reject incomplete/malformed streamed JSON exports and verify report identity before download; bilingual error message and regression guard.
- Exact-head Project Integrity #50224969807: SUCCESS.
- Parser CI #50224969891: IN_PROGRESS at this status sync; Python 3.10–3.13 matrix is passing, TShark 5.0.0 and TCP scale benchmark are still running.

## 02B.7 cross-layer regression added

- PR [#292](https://github.com/yqh-core/netparse-ops-lab/pull/292): end-to-end test for batch + on-demand + JSON export. It verifies that a configured single-capture RTP-stop trust provider is never reused by batch processing, each capture remains `not_assessed`, API and export lifecycle projections match, and synthetic secret material is absent.
- PR #292 exact head: `d900eb6e49b216494d4c38f754760cc87ea14b5d`; PR is OPEN. CI registration was not yet visible at this sync; do not claim the test passed.
- PR [#291](https://github.com/yqh-core/netparse-ops-lab/pull/291): Windows wired-dispatch Preview quickstart and current-state handoff. Project Integrity #50225193831 SUCCESS; Parser CI #50225193640 IN_PROGRESS (Python matrix and TShark oracle passed; TCP scale benchmark still running).
- PR #290: Project Integrity #50224969807 SUCCESS; Parser CI #50224969891 IN_PROGRESS (Python matrix and TShark oracle passed; TCP scale benchmark still running).

## Current P0

`DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7`

PR #287 closes report-store SQLite/API exception redaction and suppresses stream exception details/tracebacks. Remaining DoD:

1. Complete sentinel-based privacy negative tests for provider records, logs, reports and exports; existing coverage is substantial but must be audited for every trust-record surface.
2. Complete cross-layer `UNKNOWN`, `CANDIDATE`, `not_assessed`, ambiguity and scope parity, including batch + on-demand + export (new regression PR #292).
3. Close integrated Finding/Evidence/report/UI cardinality and resource-cap accounting, including explicit truncation counters.
4. Merge client-side incomplete JSON rejection only after exact-head CI and benchmark gates pass (PR #290).
5. Final exact-head gates and main post-merge gates.

Do not start KB-A0 before 02B.7 closes.

## Product and maturity boundary

- v0.3.1 is a local Preview, not a production release or hosted service.
- Knowledge base: 21 rules (13 active / 8 planned); active rules are synthetic-regression-only.
- Field-confirmed rules: 0. Production-verified rules: 0.
- No authorized field/production validation is claimed.
- No WSL. Do not expose the unauthenticated preview server beyond localhost.

## Market/tool evidence update

- Wireshark/TShark: TCP state analysis, stream following/reassembly and field filtering are mature capabilities; retain as parser/oracle reference rather than duplicating.
- sngrep: compact SIP call-flow inspection from PCAP; retain as SIP ladder and Dialog workflow comparator.
- HOMER: HEP capture, search, call-flow and packet drill-down; its role is ingest/search/observability, not a replacement offline PCAP decoder.
- Product differentiation: a simple operator workflow linking call lifecycle, capture quality, evidence frames, uncertainty and 1–3 next checks.

See [2026-12-18 research addendum](docs/research/dispatch_operator_workflow_refresh_2026-12-18.md), [session handoff](docs/conversations/2026-12-18_02B7_ReportStore隐私收尾与UX接续纪要.md), and [wired-dispatch Preview quickstart](work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md).

## Fastest current use

Windows 10/11 + Python 3.10+:

```powershell
git clone https://github.com/yqh-core/netparse-ops-lab.git
Set-Location .\netparse-ops-lab\work\NetParse-Ops-Lab
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\run_demo.ps1
```

Open http://127.0.0.1:8000. The current Windows quickstart is [QUICKSTART_LOCAL_PREVIEW_2026-12-09.md](work/NetParse-Ops-Lab/docs/QUICKSTART_LOCAL_PREVIEW_2026-12-09.md); wired-dispatch workflow steps are in [QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md](work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md).

Important: this is the v0.3.1 TCP-focused local Preview quickstart. It is not a production-ready wired-dispatch IMS release. Use synthetic demo data first; only use authorized, appropriately protected PCAP/PCAPNG captures. Keep the server bound to 127.0.0.1.

## Next execution order

1. Wait for PR #290 and #291 TCP scale benchmark jobs to finish; merge only after all required exact-head checks pass.
2. Get PR #292 Actions registered, run the new batch/on-demand/export parity regression, and fix any failures before merge.
3. Audit provider record/log/report/export sentinel privacy coverage and integrated Finding/Evidence cardinality limits.
4. Close 02B.7 with exact-head and main post-merge gates.
5. Only then proceed KB-A0–A4, followed by call-centric UX-02 and UX-03/04.
