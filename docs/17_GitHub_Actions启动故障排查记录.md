# GitHub Actions bootstrap diagnosis — 2026-11-30

## Scope
Record the latest push-triggered Actions result after the active Parser CI dependency command was corrected to install only the declared web/test extras (no extra httpx2 installation). This note does not guess why jobs failed.

## Failing runs

| Workflow | Run ID | Result | Job evidence |
|---|---:|---|---|
| Parser CI | 46337903467 | failure | Four Python matrix jobs created: 3.10, 3.11, 3.12, 3.13 |
| Project integrity | 46337903498 | failure | One project-state job created |

- Commit: b01caa9c0d683c6df333ea5177aaff88810ce396
- Both runs started at 2026-11-30T01:57:21Z and completed at 2026-11-30T01:57:24Z.
- Parser job IDs: 141582399460 (Python 3.11), 141582399676 (Python 3.10), 141582399689 (Python 3.12), 141582399717 (Python 3.13).
- Project integrity job ID: 141582399794.
- The Jobs endpoint returned each job as completed/failure but with steps=null and logs_url=null.
- The step-summary endpoint returned an empty array for each queried job.
- The job-log download endpoint returned 404 BlobNotFound.

## What this proves — and does not prove

Proved:
- GitHub recognized the workflow files and instantiated the expected matrix jobs.
- The jobs did not expose a readable step list or downloadable job log through the connected GitHub integration.
- The failure occurred within roughly three seconds of run start.

Not proved:
- It does not prove that checkout, setup-python, pip, pytest or the project-state validator executed.
- It does not prove a parser/test failure, nor does it prove a dependency resolution failure.
- It does not identify whether the cause is Actions policy, runner allocation, account/billing entitlement, token permissions, platform incident or another pre-step issue.

## Safe next diagnostic actions

1. In the repository UI, open the exact Parser CI and Project integrity runs and inspect the top-level annotations / job summary / failure banner.
2. Inspect repository or organization Actions settings, allowed actions policy, runner availability, billing quota and workflow permission policy.
3. Do not repeatedly rerun without new evidence; a targeted rerun is appropriate only after the bootstrap issue is understood or a setting is corrected.
4. Keep CI marked BLOCKED until at least one job executes readable steps and the matrix produces auditable test results.

## Links
- Parser CI run: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46337903467
- Project integrity run: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46337903498


## Additional docs-only push observation
After the code push, commit 21ebe39b63a6e651b7d5bc2a8be905df224d4aba changed only project documentation/state. It triggered Project integrity run 46338038311, whose project-state job 141582837762 also failed with steps=null and logs_url=null. This confirms the same no-readable-step signature on a documentation-only push; it still does not identify the cause. Do not infer that the validator ran.


## Schema v1 commit run observation (2026-11-30)
- Commit: 2d8b87c4a2d17adac2af4fa3e1b21cad50ed1901.
- Parser CI run 46339441534: four matrix jobs created — 141587343303 (Python 3.10), 141587343501 (Python 3.13), 141587343527 (Python 3.12), 141587343560 (Python 3.11). All completed with failure.
- Project integrity run 46339441535: job 141587343453 completed with failure.
- Both runs started at 2026-11-30T02:12:33Z and completed by 2026-11-30T02:12:37Z.
- Jobs returned steps=null and logs_url=null. The step-summary endpoint for job 141587343303 returned an empty array. Its log download returned 404 BlobNotFound.
- This repeats the same no-readable-step/no-log signature after a substantive code+schema commit. It does not prove whether any runner step executed or identify a cause.
- Run links: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46339441534 and https://github.com/yqh-core/netparse-ops-lab/actions/runs/46339441535.


## IANA Kind×Length commit / current bootstrap result (2026-11-30)

- Code commit: `092c36c3c294cbf7902c5782cdae5264ff7cad45` (`feat(tcp): surface IANA option deployment caveats`).
- Parser CI run 46341298953 failed; jobs: 141593354957 (Python 3.10), 141593355301 (Python 3.12), 141593355327 (Python 3.13), 141593355557 (Python 3.11).
- Project integrity run 46341298605 failed; job 141593353767.
- All five jobs completed between 02:30:28Z and 02:30:31Z. All five step-summary endpoints returned empty arrays; `logs_url` is null; job-log download returned 404 `BlobNotFound` for one parser job and project-state job.
- Each of the five GitHub check runs reports `annotations_count=1`; check-run summary/text are null, and the connected GitHub integration does not expose the annotation body. The annotation must be inspected in GitHub Actions UI.
- No evidence shows pytest or the project-state validator actually ran. Root cause remains unknown; CI stays `BLOCKED_NO_STEPS_OR_LOGS` / `BLOCKED_UNKNOWN_STARTUP_FAILURE`.
- Run links: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46341298953 and https://github.com/yqh-core/netparse-ops-lab/actions/runs/46341298605.


## 公开仓库后恢复执行与当前专题 PR 状态（2026-11-30）

此前 82 次 private-repository workflow run 在 runner/step 可见之前失败。此后仓库按所有者决策改为 public（ADR-15），Actions 开始实例化可读步骤，并暴露出真实的 clean-checkout packaging 错误：setuptools flat-layout 同时发现 web/golden/samples/netparse/artifacts。该缺陷通过 commit `60c1dc82cac936bc31e11b20ef2b684cdf2e98b1` 修复。

### 已验证的绿色基线

commit `60c1dc8` 的绿色检查记录（后续由 commit `02884da` 写入 state）：
- Project integrity / project-state job：9 个步骤，含 plaintext guard；
- Parser CI：Python 3.10、3.11、3.12、3.13 四个矩阵；
- 每个 Python job 执行 editable install、全量 pytest 和已提交的 TShark golden baseline replay；
- WSL 本地基线另记录 113 passed，golden value/offset differences 为 0。

这证明旧的启动阻塞在上述基线阶段已缓解，不应继续把全仓 CI 一概写成 BLOCKED_UNKNOWN_STARTUP_FAILURE。

### 当前 PR #2（RFC 5681 duplicate ACK 修正）

- PR：<https://github.com/yqh-core/netparse-ops-lab/pull/2>
- Head branch：`fix/tcp-ack-semantic-evidence-2026-11-30`
- PR #2 已触发并完成两组检查。Parser CI run 46456512446：Python 3.10、3.11、3.12、3.13 四个矩阵均成功；每个矩阵均为 **119 passed, 2 skipped**，并完成完整测试套件与 TShark Golden replay。
- 四个矩阵的 golden 结果均为 **value diff 0 / position diff 0 / frame diff 0**。Project integrity run 46456512371 所有步骤成功，包括 project-state 校验、JSON 语法和透明加密明文守卫。
- PR #2 已于 2026-11-30 squash merge，main merge commit：`737b01202077f6e6e8f1b4731ca8bf3f225e3929`。CI 恢复状态为 **GREEN**。这不表示 78 条现场 duplicate-ACK soft delta 已完成逐帧归因，也不代表生产验收通过。
- 下一步是重跑本地授权现场 PCAP，并对旧差异逐帧归因；现场 PCAP 不上传 GitHub。

链接：
- Baseline packaging fix: <https://github.com/yqh-core/netparse-ops-lab/commit/60c1dc82cac936bc31e11b20ef2b684cdf2e98b1>
- Green baseline state: <https://github.com/yqh-core/netparse-ops-lab/commit/02884da91fb90abb7395944207ca7421e05721bd>
- Current TCP correction PR: <https://github.com/yqh-core/netparse-ops-lab/pull/2>


## PR #3 FIN/tuple regression tests CI（2026-11-30）

- PR #3: <https://github.com/yqh-core/netparse-ops-lab/pull/3>
- Merge: `19ad1425f11a2e593dc5f1104a669d56596f8f0e>
- Parser CI run `46458772416`：Python 3.10/3.11/3.12/3.13 全部成功；每个矩阵 `120 passed, 2 skipped`。
- Golden replay 每个矩阵均为 `value diff 0 / pos diff 0 / frame diff 0`。
- Project integrity run `46458772447` 所有步骤成功，包括 project-state/JSON 校验和 plaintext guard。
- 新增 FIN 越过缺口重组及四元组复用测试已通过；该 CI 仍不替代现场 PCAP post-rule-change 重跑或 live reassembly 生命周期/soak。


## PR #4 negotiated-SACK TCP semantic extension CI（2026-12-01）

- PR #4: <https://github.com/yqh-core/netparse-ops-lab/pull/4>
- Merge: `69bf86e0c1f1e98ff061dfd02206b8a51389e863`
- Head validated: `5d477a0bea3a49e54d73e770ce2c4be576b02b19`
- First Parser CI attempt (run 46462771615) failed on all four Python versions with one test failure: `test_advancing_ack_is_not_duplicate_ack`. The predicate helper compared the last incoming window but did not explicitly accept/check the greatest cumulative ACK, so the isolated helper returned true for an ACK that had advanced past the greatest-ACK baseline.
- Fix: make `greatest_ack` an explicit required predicate input, assert it equals the current ACK using TCP serial arithmetic, and update all rule tests/session callers. This captures both separate conditions in RFC 5681: current ACK equals greatest ACK; advertised window equals the previous incoming ACK's window value.
- Successful Parser CI: run `46463143178`; Python 3.10/3.11/3.12/3.13 each **138 passed, 2 skipped**. All four golden replays reported `value diff 0 / pos diff 0 / frame diff 0`.
- Project integrity: run `46463143095`; all steps passed, including machine-state validation, JSON syntax and transparent-encryption plaintext guard.
- PR #4 merged after checks passed; merge commit above.
- This is deterministic unit/golden/CI validation only; it does not replace post-change parity on the four authorized local field PCAPs or live flow-cache lifecycle/soak tests.


## PR #5 TCP duplicate-ACK frame attribution CI（2026-12-01）

- PR: <https://github.com/yqh-core/netparse-ops-lab/pull/5>
- Merge: `9f2755fc41ce5218d9342ee6eac3219198beddbd`
- Head validated: `d047824bafefde462b7ec40440521cd8274a84b0`
- First Parser CI run `46473421822`: all four Python versions failed one test, `test_sack_scoreboard_keeps_unacknowledged_blocks_across_ack_advancement`. Frame 9 advertised the same window as its immediately preceding ACK; with a new SACK extension, the base unchanged-window condition was already sufficient, so reason `unchanged_ack_window` was correct. The fixture incorrectly expected `new_sack_information`.
- Fix: change frame 9's advertised window again (1024 → 512), preserving the intended new SACK extension test while making the SACK alternative the only sufficient duplicate-ACK condition.
- Successful Parser CI run `46473773819`: Python 3.10 / 3.11 / 3.12 / 3.13 each **151 passed, 2 skipped**. All four TShark Golden runs: `value diff 0 / position diff 0 / frame diff 0`.
- Project integrity run `46473773919`: machine-readable project state, JSON syntax and transparent-encryption plaintext guard all passed.
- PR #5 merged as commit `9f2755fc41ce5218d9342ee6eac3219198beddbd`.
- This CI proves deterministic frame attribution and compatibility with the existing golden corpus. It does not close the historical 78 delta attribution until the original four authorized local PCAPs are rerun and inspected; live stream lifecycle/soak is also still open.
