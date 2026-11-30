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
