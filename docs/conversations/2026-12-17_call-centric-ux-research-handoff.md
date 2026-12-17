# 2026-12-17 · Call-centric UX 研究与开发接续

## 仓库与项目基线

- Repository: `yqh-core/netparse-ops-lab`
- main at this sync: `bf711d12955503d7b6a69286ffb22802b1b83109`
- Current sole engineering P0: 02B.7.
- Product maturity: v0.3.1 local Preview / non-production; field-confirmed=0; production-verified=0.
- No WSL.

## PR #267 · TCP session card pagination

- URL: https://github.com/yqh-core/netparse-ops-lab/pull/267
- Branch: `feat/operator-session-list-pagination-2026-12-17`
- Exact head: `48e4e1441bbeda566eac107d69e1a042ac1d1017`
- Project Integrity run 49977599720: SUCCESS.
- Parser CI run 49977599701: IN_PROGRESS at this sync.
- Python 3.10 / 3.11 / 3.12 / 3.13 test jobs: SUCCESS.
- TShark 5.0.0 IMS oracle job: SUCCESS.
- 10 MiB full-vs-diagnostics, inline-vs-on-demand, 100 MiB full/on-demand, 100 MiB paging/export benchmark steps: SUCCESS.
- Same-run base-vs-PR A/B: IN_PROGRESS.
- Adversarial interval and high-cardinality reverse/shuffled tests: PENDING.
- Do not merge until the entire exact-head Parser CI is SUCCESS; then verify post-merge main Parser CI and Project Integrity.

## PR #268 · Call-centric operator workflow research

- URL: https://github.com/yqh-core/netparse-ops-lab/pull/268
- Branch: `docs/call-centric-operator-ux-2026-12-17`
- Head: `131ab92cfd0ce59b2d4db318058956ce849d10ee`
- Documentation-only research. No parser, trust, Finding, API, report schema or UI code changes.
- Research artifact: `docs/research/dispatch_call_centric_operator_ux_2026-12-17.md`
- PR records Wireshark VoIP Calls/SIP Flows/Flow Graph patterns and local-first privacy implications; it audits visible UI caps (50 call groups, 120 timeline events, 50 registration groups, 100 media contracts, 100 correlation rows).
- Follow-up implementation: explicit shown/total/truncated notices without removing caps or truncating JSON exports. This remains behind PR #267 and 02B.7.

## 02B.7 status

- API catch-all and ValueError response redaction already merged (PR #264 history); do not confuse that with full privacy closure.
- Still open: logs/tracebacks/provider-record/report-export privacy parity; integrated Finding/Evidence/report/UI cardinality and resource caps; full Service/API/export/UI unknown/ambiguity/scope parity; final DoD.
- The canonical acceptance contract is `docs/88_02B7_端到端集成验收与可见Finding呈现计划_2026-12-15.md`.
- KB audit docs/91 remains blocked until 02B.7 full DoD.
- Browser-level 360px / resize / DevTools / keyboard / focus-retention validation has not been performed.

## Verified upstream UX research

- Wireshark official guide: VoIP Calls list, Flow Sequence, Prepare Filter, Play Streams, CSV/YAML copy, SIP Flows includes complete and in-progress transactions.
  - https://www.wireshark.org/docs/wsug_html_chunked/ChTelVoipCalls
  - https://www.wireshark.org/docs/wsug_html/
- SIP Flow tool guidance: distinguish network capture from browser-side reading and consider privacy/data residency for PCAPs.
  - https://www.sipflow.dev/docs/troubleshooting/tools
- These are qualitative workflow signals, not market share, failure frequency or user interview data.

## Next actions

1. Poll PR #267 exact-head Parser CI 49977599701. If A/B or adversarial/high-cardinality fails, inspect the failing job logs and fix the root cause without weakening gates.
2. Merge #267 only after both exact-head gates pass; then check main post-merge gates.
3. Continue 02B.7 to full DoD. Do not start KB-A0–A4 or broad UX scope ahead of it.
4. After 02B.7 closure, implement Visible Cardinality & Drill-down from the PR #268 research contract; keep UI preview caps and full JSON export distinct.
5. Update PROJECT_STATE, README, docs index, roadmap and session handoff after final outcomes are known.

## This sync did not claim

- PR #267 merged.
- Parser CI complete.
- Real-browser UX validation.
- Field or production validation.
- Full 02B.7 closure.
