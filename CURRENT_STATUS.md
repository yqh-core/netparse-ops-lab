# NetParse Ops Lab — Current Status (2026-12-18)

> This is the current-session status overlay. The long historical ledger remains in `PROJECT_STATE.json`; this file and `PROJECT_STATE_CURRENT.json` supersede its older top-level snapshot when determining the live 2026-12-18 state.

## Live code baseline

- Main after PR #293 and #295 merges: `1a9dcd49fed192f2799b5db66fe47745a4b29d33`.
- PR [#287](https://github.com/yqh-core/netparse-ops-lab/pull/287) merged: report-store packet-page and JSON export exception privacy.
- PR #287 exact head: `8467e6034dfddfa8263148d4f4bb39259b678fdb6`.
- Exact-head Parser CI [50220864455](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50220864455) SUCCESS; Project Integrity [50220864497](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50220864497) SUCCESS.
- Main post-merge Project Integrity [50224375955](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50224375955) SUCCESS.
- Main post-merge Parser CI [50224376010](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50224376010) was IN_PROGRESS at this sync; do not claim main is fully green until it completes.

## Latest merged regression and UX work

- PR #290 merged as `4e7ca83d5a433af59aa8cdcedeeb41697c49a6eb`: streamed JSON syntax and analysis identity validation before download. Exact-head Parser CI #50224969891 and Project Integrity #50224969807 SUCCESS.
- PR #293 merged as `9c40f352cc90e55b1b908c731dbb0cb4233998e9`: batch + on-demand + JSON export RTP-stop trust-scope parity; provider not invoked by batch; `not_assessed` preserved; API/export lifecycle parity; sensitive sentinels excluded from report/logs. Exact-head Parser CI #50226116893 and Project Integrity #50226116940 SUCCESS.
- PR #295 merged as `1a9dcd49fed192f2799b5db66fe47745a4b29d33`: executable Node VM browser behavior tests for malformed/truncated/non-object/mismatched JSON rejection and valid download. Exact-head Parser CI #50226214845 and Project Integrity #50226214896 SUCCESS.
- PR #294's original docs branch is superseded by a new mainline-based documentation PR; do not use the old branch as the source of truth.

## Current P0

`DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7`

PR #287 closes report-store SQLite/API exception redaction and suppresses stream exception details/tracebacks. Remaining DoD:

1. Provider records, logs, reports and JSON exports: sentinel-based sensitive-field negative tests.
2. Cross-layer `UNKNOWN`, `CANDIDATE`, `not_assessed`, ambiguous association and scope semantics consistent across Service/API/JSON/UI.
3. Integrated Finding/Evidence/report/UI cardinality and resource-cap accounting.
4. Streaming export client must reject incomplete JSON after a mid-stream failure; the server cannot change HTTP status after response headers have been sent.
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

See [2026-12-18 research addendum](docs/research/dispatch_operator_workflow_refresh_2026-12-18.md) and [session handoff](docs/conversations/2026-12-18_02B7_ReportStore隐私收尾与UX接续纪要.md).

## Fastest current use

Windows 10/11 + Python 3.10+:

```powershell
git clone https://github.com/yqh-core/netparse-ops-lab.git
Set-Location .\netparse-ops-lab\work\NetParse-Ops-Lab
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\run_demo.ps1
```

Open http://127.0.0.1:8000. The current documented quickstart is [QUICKSTART_LOCAL_PREVIEW_2026-12-09.md](work/NetParse-Ops-Lab/docs/QUICKSTART_LOCAL_PREVIEW_2026-12-09.md).

Important: this is the v0.3.1 TCP-focused local Preview quickstart. It is not a production-ready wired-dispatch IMS release. Use synthetic demo data first; only use authorized, appropriately protected PCAP/PCAPNG captures. Keep the server bound to 127.0.0.1.

## Next execution order

1. Refresh and merge the mainline-based Windows wired-dispatch Preview quickstart/status handoff after exact-head checks.
2. Complete integrated Finding/Evidence/report/UI cardinality and resource-cap accounting, including explicit truncation counters.
3. Audit all provider-record/log/report/export sentinel privacy surfaces and cross-layer uncertainty/scope parity.
4. Run exact-head CI and main post-merge CI; close 02B.7 only when all DoD items pass.
5. After 02B.7 closes, proceed KB-A0–A4, then UX-02 and UX-03/04.

- Current documentation PR: [#296](https://github.com/yqh-core/netparse-ops-lab/pull/296), created directly from main baseline `1a9dcd49fed192f2799b5db66fe47745a4b29d33`. Exact-head Project Integrity #50230964760 SUCCESS; Parser CI #50230964777 was IN_PROGRESS at last check. A later status-sync commit requires its own exact-head checks.
