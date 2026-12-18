## 2026-12-18 状态一致性校正（KB-A2 接续）

- PR #310 已合并至 main `d0f1eaa8cb1e86a71f5e881937a18ea5dd680eec`；exact-head / main post-merge Project Integrity 均 SUCCESS。
- 当前唯一执行包：KB-A2 16 个逐规则覆盖缺口，分布在 13 条 Active 规则；不是 02B.7（02B.7 已关闭）。
- KB v1.10.0：22 条（14 active / 8 planned），59 个 synthetic source-case；field-confirmed=0、production-verified=0。
- 本分支同步 PROJECT_STATE.json、PROJECT_STATE_CURRENT.json、docs/11 和 dated handoff，修正顶层执行状态与最近接续记录不一致的问题。
- 下一步按 SIP → RTP/RTCP → SCTP/Diameter → TCP 补齐规则专属合成场景；之后 KB-A3，再 UX-02B/UX-03。

---

## 2026-12-18 最新状态 · PR #310 已合并

- **当前 main HEAD：** `09ccb81f696b8ccea8038a430912e69b2af107c8`（PR #312 已合并）。
- **PR #308 代码基线：** `2aae33c9ac9e1bd8ca3304d20d60b75a21d078c4`；Parser CI #50261009670、Project Integrity #50261009642 SUCCESS。
- **PR #309 状态同步：** 合并提交 `08278fa593259a377600f69794f2e3d93fa3b4f6`；Project Integrity #50262265394 SUCCESS。
- **PR #310 开源对标与续接：** 合并提交 `d0f1eaa8cb1e86a71f5e881937a18ea5dd680eec`；exact-head Project Integrity #50305617894 与 main post-merge Project Integrity #50305685123 均 SUCCESS。文档专用 PR 未改运行时代码。
- **KB-A2：** 14 active / 8 planned，59 个合成 source-case；16 个逐规则覆盖缺口尚未完成。所有 active 规则仍 synthetic-only，现场确认 0、生产验证 0。
- **本轮对标：** Wireshark/TShark、HOMER 11、VoIPmonitor、Arkime；保持 Windows 本地优先，不引入重型外部服务强制依赖，RTP/RTCP 数据按来源区分。
- **PR #312：** 修正 current_work_package 注册后，exact-head Project Integrity 重跑 #50322356574 SUCCESS；合并提交 `09ccb81f696b8ccea8038a430912e69b2af107c8`。合并后 main Project Integrity #50323874483 在本次交接时仍 queued，尚不能记为通过。
- **下一步：** SIP → RTP/RTCP → SCTP/Diameter → TCP，逐项补齐 16 个规则专属合成场景；然后 KB-A3 和 UX-02B/UX-03。
- **GitHub Issues：** 仓库已禁用 Issues（API HTTP 410），持续通过路线图、PR 和状态 JSON 管理任务。
- **用户入口：** [Windows Preview 指南](work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md)；[下载 main ZIP](https://github.com/yqh-core/netparse-ops-lab/archive/refs/heads/main.zip)。

## Live main baseline

- PR #308 code merge: `2aae33c9ac9e1bd8ca3304d20d60b75a21d078c4`; Parser CI #50261009670 and Project Integrity #50261009642 SUCCESS.
- PR #309 docs/state merge: `08278fa593259a377600f69794f2e3d93fa3b4f6`; Project Integrity #50262265394 SUCCESS.
- Active work package: KB-A2 rule-specific synthetic coverage gap closure (16 pairs across 13 rules).

## Live main baseline

- **main after PR #308:** `2aae33c9ac9e1bd8ca3304d20d60b75a21d078c4`. PR #308 merged; main push Parser CI #50261009670 and Project Integrity #50261009642 are SUCCESS.
- **PR #296** merged as `94762f0405da8b5221f1d7ba15eb468828463360`: Windows wired-dispatch Preview quickstart and mainline documentation handoff.
- **PR #297** merged as `44888ee4fbcf907f50b7449e970c84096610d312`: unified per-capture output budget for materialized normalized transport Findings and Evidence references; stable ordering; discovered/emitted/omitted counts; batch allowances remain independent.
- **PR #298** merged as `f202f83f4ef263c8f2bfbc641475c6ae8c406a3e`: lifecycle projection truncation is explicit for call groups, Dialogs and timeline events; bilingual UI tells operators when a call lifecycle preview is incomplete.
- **PR #299** merged as `b71528c00c596de4a4050d54951d9a7f52f4e31a`: real synthetic signed RTP trust envelopes/signatures/key material are verified absent from API reports and streamed JSON exports; provider failure remains `not_assessed`, with private exception sentinel absent from response/export/logs.
- **PR #300** merged as `b52049cf913482a8da7cc4e8a40ce9531019886b`: 02B.7 closeout, current status, roadmap, open-source workflow research and session handoff were synchronized; Project Integrity #50241569155 SUCCESS.
- **PR #301** merged as `601ca3aa912609ad9a11779a5457c650b9b434d5`: KB-A0 runtime/test traceability audit and current package/handoff sync; exact-head Project Integrity #50242422883 SUCCESS, merge-main Project Integrity #50242511142 SUCCESS.
- **PR #302** merged as `ed86f0de2e91094ae052e718fd66f975458cdb1d`: privacy-safe call-group finder; exact-head Parser CI #50243434217 and Project Integrity #50243434105 SUCCESS; merge-main Parser CI #50244307602 and Project Integrity #50244307574 SUCCESS.
- **PR #303** merged as `9bf3c663e5f2ebe1e44b3b8417c748edc00aba0c`: final status/roadmap/new-session/Windows quickstart sync; exact-head Parser CI #50244626108 and Project Integrity #50244626144 SUCCESS; merge-main Project Integrity #50245712575 and Parser CI #50245712597 both SUCCESS.
- **PR #304** merged as `31c739d936736e0d39b5e16095740ed44f1ec551`: final project state and KB-A1 handoff; exact-head Project Integrity #50246269901 SUCCESS and merge-main Project Integrity #50246362786 SUCCESS.

## PR #302 · UX-02A call-group search

- Merged as `ed86f0de2e91094ae052e718fd66f975458cdb1d`; privacy-safe call-group search supports frame/range, SIP method and lifecycle state; filtering occurs before the per-capture 50-group UI cap; matched/total/rendered counters, no-match state, clear and 120 ms debounce are present; a new report resets the query.
- Search does not index Call-ID, SIP URI, phone numbers, From/To tags or Dialog identity; no API, export, parser or server-side index change.
- Exact-head Parser CI [50243434217](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50243434217) SUCCESS; Project Integrity [50243434105](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50243434105) SUCCESS. Python 3.10–3.13: 736 passed / 2 skipped each; TShark 5.0.0 oracle and 10/100 MiB, paging/export, A/B, adversarial and high-cardinality benchmarks SUCCESS.
- Merge-main Project Integrity [50244307574](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50244307574) SUCCESS. Merge-main Parser CI [50244307602](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50244307602) is running at this documentation sync; do not mark post-merge CI all-green until it completes.

## Exact-head validation

- **PR #297** head `db2852612f2b868b03b3b5abe14188a4bc18bdb7`: Parser CI [50235226663](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50235226663) SUCCESS; Project Integrity [50235226767](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50235226767) SUCCESS.
- **PR #298** head `b0f185cdd10fb6a5970926aba2bd892cc45ad572`: Parser CI [50237754131](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50237754131) SUCCESS; Project Integrity [50237754192](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50237754192) SUCCESS.
- **PR #299** head `82801e71a0ec12f8c8dec2e3571d1308d629b5d3`: Parser CI [50239013094](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50239013094) SUCCESS; Project Integrity [50239013160](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50239013160) SUCCESS.
- Exact-head Parser CI for #297–#299 passed Python 3.10–3.13 and the Wireshark/TShark 5.0.0 oracle. The long TCP benchmark passed 10 MiB full/diagnostics and inline/on-demand, near-limit 100 MiB full analysis, 100 MiB paging/full export, same-run base-vs-PR session-facts A/B, adversarial interval complexity and high-cardinality reverse/shuffled intervals.
- **PR #298 post-merge main checks:** Parser CI [50238881955](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50238881955) SUCCESS; Project Integrity [50238882011](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50238882011) SUCCESS.
- **PR #299 post-merge main checks:** Project Integrity [50240346387](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346387) SUCCESS; Parser CI [50240346375](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346375) SUCCESS. Python 3.10–3.13, TShark 5.0.0 oracle and all TCP 10/100 MiB, paging/export, A/B, adversarial and high-cardinality benchmark steps completed successfully.

## 02B.7 acceptance status

`DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.7`

Implementation, exact-head PR gates and main post-merge gates are all complete. **02B.7 is CLOSED as of 2026-12-18.**

- Provider/trust privacy: tests cover host-owned key bytes, signed envelope values and raw envelope serialization absent from report/API/export; provider exception sentinel absent from response/export/logs.
- Semantic parity: earlier regression work preserves `UNKNOWN`, `CANDIDATE`, `not_assessed`, ambiguous association and capture scope across service/API/batch/on-demand/export/UI.
- Finding/Evidence/report/UI caps: PR #297 adds 20,000 normalized transport Findings and 100,000 Evidence references per capture, with stable order, omission reasons and independent per-capture batch budgets. Existing per-TCP-Finding evidence preview remains 16 frame refs.
- Lifecycle projection caps: PR #298 counts call-group/Dialog/event source, emitted and omitted values and displays an incomplete-preview warning instead of implying a full call history.
- Export integrity: previous PR #290/#295 checks reject malformed, truncated or mismatched streamed JSON before download.
- **Important limit scope:** the unified transport budget applies to normalized transport Findings already materialized by protocol projection and is enforced before report serialization. It does not by itself cap peak parser working-set memory or every legacy communication diagnostic. Existing admission, reassembly, report-store and per-projection limits remain separate and must be interpreted on their own scope.

Closure recorded after [main post-merge Parser CI #50240346375](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346375) and [Project Integrity #50240346387](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346387) both succeeded. Re-open 02B.7 only if a regression is found.

## Product status and operator start

- **Product:** v0.3.1 local Preview; not a hosted or production-ready system.
- **Knowledge base:** 21 rules (13 active / 8 planned); active rules are synthetic-regression-only.
- **Field-confirmed:** 0. **Production-verified:** 0. No field/production validation is claimed.
- **Windows quickstart:** [QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md](work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md). Use Windows PowerShell, no WSL, localhost only at `127.0.0.1:8000`; load synthetic sample first.
- Use only authorized PCAP/PCAPNG. Never commit raw captures, SIP identifiers, private IP inventories, credentials, signatures or keys to GitHub.

## Research and product direction

See [2026-12-18 open-source workflow evidence refresh](docs/research/dispatch_operator_workflow_refresh_2026-12-18.md) and [KB-A0 rule/runtime/test audit](docs/94_KB-A0_21条知识规则运行时与测试证据审计_2026-12-18.md). The current direction remains a simple operator workflow, not a feature-count race:
1. Capture scope/quality.
2. Find the target registration/call.
3. Follow REGISTER and SIP Dialog/fork lifecycle.
4. Resolve SDP revisions and media contract by Dialog/media section.
5. Inspect directional RTP/RTCP evidence.
6. Review release and missing/incomplete phases.
7. Show a small number of evidence-linked findings, limitations and 1–3 next checks.

Wireshark/TShark remain the decode/field oracle; sngrep remains the SIP ladder comparator; HOMER is HEP ingest/search/observability architecture; VoIPmonitor is the RTP/RTCP quality-metric semantic comparator. Do not misrepresent endpoint-reported RTCP values as sniffer-measured packet loss, or modeled MOS as a directly observed user experience.

## Completed batch · KB-A1 (PR #306 merged; all exact-head and merge-main gates green)

- PR #306 merged as `751f482d6a1c1b1b9f82feeee6581b2d1dd4f22f`: `SCTP-REASS-001` v1 owns only `IMS_SCTP_DATA_*`; `SCTP-DIA-001` v2 owns Diameter message/transaction exact codes, including `IMS_DIAMETER_MESSAGE_*`.
- Catalog v1.9.0: 22 rules / 14 active / 8 planned. All 14 active rules remain synthetic-only; field-confirmed=0, production-verified=0.
- UI adds “承载与重组 / Transport & reassembly”; Diameter scenario remains application-layer only; Finding metadata exposes protocol layer with concise Chinese/English explanations.
- Exact-head Parser CI #50249637942 / Project Integrity #50249637938 SUCCESS.
- Merge-main Project Integrity #50251046945 / Parser CI #50251048237 SUCCESS. Parser CI includes Python 3.10–3.13, TShark 5.0.0, 10/100 MiB, paging/export, A/B, adversarial and high-cardinality tests.

Decision record: `docs/97_KB-A1_SCTP重组与Diameter事务故障域分离_2026-12-18.md`; implementation handoff: `docs/conversations/2026-12-18_KB-A1_SCTP-Diameter边界分离实施接续纪要.md`.
## Next execution

1. **KB-A2 READY:** add `test_case_ids` and synthetic source-case references for all 14 active rules; cover positive, negative, unknown, partial-capture and wrong-direction cases.
2. Test exact-code and longest-prefix ownership so each diagnostic maps to exactly one rule, including near-neighbor non-matching codes.
3. Keep all active rules synthetic-only until authorized field evidence exists; current field-confirmed=0 and production-verified=0.
4. **KB-A3:** curate 1–3 prioritized operator checks per active rule and move deeper protocol steps into expert details.
5. **UX-02B/UX-03:** traceable evidence-frame navigation, compact lifecycle summary, scope/truncation clarity and filter-state recovery.
6. Keep Windows local Preview usable; no WSL and no production-readiness claims.