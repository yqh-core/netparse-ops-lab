# 2026-11-30 · GitHub 项目架构与会话同步机制建设

## 用户本次明确要求（原文）

> 好的，优先把GitHub数通解析工具项目开发架构建设好，每次会话结束需要把输出和基站完全同步到github，方便长久记忆和新对话开启后能够无缝衔接，这很重要，你再检查和优化项目架构，后续开发我需要说一句：按github的项目计划和工作方法进行推进。你就可以完整项目全部信息，并进行全局思考，优化项目细节，精益求精，会使用工具进行成熟项目的研究，对标，整合，优化提升工具的功能

## 本轮实际核验
- 仓库：yqh-core/netparse-ops-lab，private，default branch main；核验时 HEAD 为 30c205ab20e39bdd20d9b108c23380d22e26b3f3。
- v0.3.1 release source snapshot 包含 53 个文件；当前源码分层入口已逐文件盘点：pcap、decoder、protocols、sessions、stream、triage、service、TShark adapter、API。
- GitHub Issues 当前 disabled；创建 issue 返回 HTTP 410。工作包由 PROJECT_STATE.json + docs/11 管理。
- GitHub rulesets API 返回 403，提示 private repo 需 Pro 或公开仓库；本轮没有公开仓库，也没有声明 branch protection 已启用。
- 当前尚无 GitHub Actions workflow；本轮新增项目状态完整性校验和解析器 CI 配置，首次运行结果待核验。
- 根 README 旧文件无法按 UTF-8 读取，本轮将其重建为 UTF-8 项目入口。

## 本轮架构建设
- 新增 PROJECT_STATE.json，作为机器可读项目状态快照。
- 建立 work/NetParse-Ops-Lab 活动工作树，从 src/NetParse-Ops-Lab-v0.3.1 复用原始 Git blob，不修改历史源码快照。
- 增加 docs/12–16：开发架构、每次会话强制同步、成熟项目研究、唯一新会话启动指令、安全与语料治理。
- 新增 scripts/validate_project_state.py；新增 GitHub Actions 项目状态工作流和多 Python 版本解析器 CI。
- 增加 PR 模板、EditorConfig、根目录敏感数据忽略规则和 UTF-8 根 README。

## 当前结论与下一步
- 架构建设工作包 ARCH-BASE-01：待本次提交和回读完成后标为 COMPLETED。
- 下一主工作包仍为 NP-M1-01：TCP 字段契约冻结与覆盖矩阵复核。
- ARC-01/02/06/07 历史二进制补档仍未关闭；原始 QwenWork 对话全文仍待取得。
- M2 流重组阶段一已交付，但完整状态机没有完成；不得虚报。
- 下一会话只需说“按 GitHub 的项目计划和工作方法进行推进”，按 docs/15 自动恢复并继续执行。


## CI 首次执行补充
- 两个 workflow 已被 GitHub 触发：Project integrity run 46336171847，Parser CI run 46336171846。
- 两轮执行及一次 rerun 仍失败；GitHub 作业步骤列表为空，日志下载端点返回 404。
- 失败原因未被可用接口提供，不能臆测为 parser tests 不通过，也不能把 CI 记为绿色。
- 当前 CI 状态登记为 BLOCKED_UNKNOWN_STARTUP_FAILURE；后续需从 GitHub Actions 页面取得 runner/权限具体提示，再完成自动化验证。


## 2026-11-30 · NP-M1-01 TCP Option 与活动工作树修复

### 本次启动
用户使用项目启动语句：“按 GitHub 的项目计划和工作方法进行推进。”按 docs/15 从 GitHub main 恢复项目状态，继续 NP-M1-01，不改变 TCP 优先顺序。

### 本次代码与验证
- TCP Option Kind 172/174 增加 AccECN 24-bit 计数器解析，覆盖两种顺序、RFC 9768 指定的 2/5/8/11 字节形式、非规范 remainder padding 和 initial-SYN 诊断；SYN/ACK 不误报。
- TCP Fast Open 增加 Length=2 empty-cookie request、偶数 6–18 byte cookie 的有效性检查；非法长度和非 SYN 选项产生告警。
- Option 长度非法/越界保留 Kind、Length 和已捕获 Value；EOL 后所有字节保留为 padding，非零 padding 给出 info 诊断。
- 活动工作树 test extra 增加 starlette>=0.40,<1.0；workflow 安装依赖去掉 httpx2。
- pytest 89 passed / 1 skipped；skip 是环境没有安装 TShark。compileall 通过。
- TShark Golden CLI：10 帧、0 value mismatch、0 byte-position mismatch、0 frame mismatch、22 coverage-only fields。
- pip check 报告无关环境冲突 moviepy 2.2.1 需 pillow<12，而环境 pillow 为12.3.0；未更改环境包。

### 活动工作树完整性核验
GitHub 原活动工作树 README、TCP_FIELD_COVERAGE、IMPLEMENTATION_PLAN、requirements 四个文件不能按 UTF-8 解码，Git Blob 与可读 v0.3.1 分发包内容不同。本次将其替换为经过审阅的可读活动副本，仅限 work/NetParse-Ops-Lab；不改 src/NetParse-Ops-Lab-v0.3.1/ 或历史发布文件。此事作为活动工作树源文件完整性修复记录，不计为产品版本发布。

### 状态边界与下一步
- NP-M1-01 与 M1 保持 IN_PROGRESS；stable field ID/schema v1、IANA Kind×Length 全覆盖、扩展 Golden/授权语料、clean dependency matrix 仍未完成。
- M2 仍是 stream reassembly phase 1；M3–M6 不启动；生产解析引擎未选择。
- GitHub Actions bootstrap 仍 BLOCKED_UNKNOWN_STARTUP_FAILURE；本次没有重跑 CI，也不宣称 CI 通过。
- 不创建产品 tag，不变更 v0.3.1 历史快照。


## GitHub Actions 最新失败证据（2026-11-30）
- Parser CI run 46337903467：Python 3.10–3.13 四个 job 均创建后失败。
- Project integrity run 46337903498：project-state job 创建后失败。
- 这 5 个 job 约 3 秒内完成，steps=null、logs_url=null；step endpoint 返回空，job logs 为 404 BlobNotFound。
- 不能确认任何 workflow step 真正执行，不能归因代码、pip 或 pytest。CI 保持 BLOCKED_NO_STEPS_OR_LOGS。已新增 docs/17 记录证据和排查边界。


## 2026-11-30 · TCP Field Schema v1.0.0 子交付

- 恢复 main HEAD 为 0b403b9551188006cc749e4a1c7ae8feab84d7c4，继续 NP-M1-01。
- 引入 54 个稳定 TCP field-type IDs；ID 与显示标签解耦，重复 Option/SACK 字段通过字段顺序和绝对 byte offset 区分。
- 明确 wire / wire_decoded / raw / raw_authenticator / registry / padding / derived / session_derived 七类，避免把窗口缩放协商值、长度派生值误当成线上 wire field。
- 新增 FieldNode.schema_version 与报告级 field_schema_version=1.0.0；运行时 schema 与 docs JSON 镜像一致性测试。
- TCP 固定头与 Flags 使用命名空间 ID；Option subfield（SACK block、AccECN counters、TFO、TCP-AO、MPTCP 等）使用稳定 IDs；Effective Window 独立使用 tcp.session.effective_window。
- 本地 Python 3.13.5：93 passed / 1 skipped；skip 是 TShark 不可用时的 live TShark test。compileall 通过。Golden CLI 10 帧、0 value / 0 byte-position / 0 frame mismatch、22 coverage-only。
- pip check 仍有共享环境 MoviePy 2.2.1 与 Pillow 12.3.0 冲突，未改无关依赖。
- IANA TCP Parameter 页面本次阅读显示 Last Updated 2026-04-24；RFC 9768 §3.2.3 / Table 5 指定 AccECN lengths 11/8/5/2，其他长度按完整 3-octet counters + padding 解释；RFC7413 verified erratum EID4239 confirms Length=2 nil-cookie request.
- M1/NP-M1-01 保持 IN_PROGRESS；下一步生成 IANA Kind×Length 穷举矩阵和注册状态分类测试。GitHub Actions 依旧 BLOCKED_NO_STEPS_OR_LOGS。


## Schema v1 commit 的 Actions 复核
- 提交 2d8b87c4a2d17adac2af4fa3e1b21cad50ed1901 触发 Parser CI run 46339441534（Python 3.10–3.13 四个 job）和 Project integrity run 46339441535（一个 job），均失败。
- 所有 jobs 无 steps、无 logs_url；步骤查询为空，日志下载 404 BlobNotFound。
- 没有证据证明 pytest 或状态校验真的执行；CI 保持 BLOCKED_NO_STEPS_OR_LOGS，未盲目重跑。


## 2026-11-30 · IANA TCP Option Kind × Length 全量矩阵

- 从 GitHub main `19059a28f07462f26ffe083d15fa2a05c267c845` 恢复项目；继续 `NP-M1-01`，没有改变 M1→M6 顺序，也没有创建产品 tag。
- 刷新注册表证据：IANA TCP Parameters 当前页面 Last Updated 为 2026-11-12。Kind 0–255 全量状态、名称和长度规则写入版本化 JSON 快照；Reserved known unauthorized (31–33/70/76–78)、Unassigned (25/255)、Kind 28 known incompatible deployment、Experimental (253/254) 分类分别保留。
- 新增集中式 `tcp_option_registry.py`，让 `parse_options` 引用统一 IANA mapping 和固定 Length metadata。
- 测试覆盖 Kind 2–255 × Length 0–255，共 65,024 组；另对每个 length-coded Kind 测试多个截断边界和 missing-Length；EOL/NOP 单字节语义、EOL 零 padding 增加明确断言。
- 本地 Python 3.13.5 pytest：98 passed / 1 skipped；skip 为 live TShark 不可用。`compileall` 通过。TShark 4.6.6 committed Golden 10 帧：0 value mismatch / 0 byte-position mismatch / 0 frame mismatch，22 engine-only fields。
- 明确边界：本地验证不是 GitHub Actions 通过证据；Actions 仍需可读 steps/logs。该测试不表示为全部已分配 Options 实现语义解码；未支持项保持 raw-only。
- 下一步：扩展版本化 Golden 与授权真实语料；在可用环境执行 live TShark；完成 Python 3.10–3.13 clean install matrix。M1/NP-M1-01 保持 IN_PROGRESS。


### IANA deployment-caveat refinement (same work package)

- Re-read the current IANA TCP Parameters entry. In addition to the status classes, the IANA footnote for experimental Kinds 253/254 says these are only for explicitly configured experiments, MUST NOT be shipped as implementation defaults, and have been improperly used in shipping products.
- `tcp_option_registry_entry` now exposes an `iana_note` for those Kinds, Kinds 31–33/70/76–78 with known unauthorized deployments, and Kind 28 with incompatible deployments. `parse_options` carries the note into its per-option output record.
- Added tests for note content and propagation. Local active-workspace verification is now 99 passed / 1 skipped; compileall passed; TShark Golden remains 0/0/0 for 10 frames.
- A caveat is registry metadata only; it is not a verdict about the captured traffic.


### GitHub Actions annotation 线索（2026-11-30）

- 最新代码提交 `092c36c3c294cbf7902c5782cdae5264ff7cad45` 的 Parser CI run 46341298953、Project integrity run 46341298605 均失败。
- 四个 Python matrix jobs 与 project-state job 全部在约 3 秒内完成 failure；五个步骤列表为空、`logs_url` null；parser Python 3.10 与 project-state 日志下载均 404 BlobNotFound。
- 每个 GitHub Check Run 新增 `annotations_count=1` 线索，但当前 connector 不返回 annotation 内容（summary/text 均 null），无法判断具体原因。需在 GitHub Actions UI 打开对应 job 检查顶部注释。
- 因此 CI 继续 BLOCKED_UNKNOWN_STARTUP_FAILURE；本地 99 passed 不代表 CI 已执行或通过。


## 2026-11-30 · 用户再次校准：市场调研驱动的工具整合

### 用户原话

> 所以我说过我们主要是要基于我们在开源社区，论坛，GitHub调研市场，基于我们的调研数据，做数通解析的工具整合，这样才有意义，因为这些调研数据才是市场检验过的，真正需要的，满足实际网络故障排查需要的，而不是自己埋头苦干，偏离实际。

### 决策与执行

- 当前产品主线改为 MARKET-01：市场问题核验与开源工具整合。
- 之前提出的八个 TCP 场景未经过独立市场验证，只保留为研究假设，不作为固定开发清单。
- 2026-11-27 的 389 条登记保留为研究资料池；它混合产品、GitHub 候选、RFC、字段、测试和样例，不能当作 389 条用户需求。
- 新增 2026-11-30 市场证据摘录，记录 Reddit、GitHub Issues、Server Fault 和成熟竞品的现有能力。
- 产品开发需先完成用户问题、现有工具、整合缺口的映射；不再围绕协议完整度或自拟功能列表推进。
- 既有 TCP 代码和 Schema 保留为可复用基础，不删除、不再为完整性本身继续扩张。
