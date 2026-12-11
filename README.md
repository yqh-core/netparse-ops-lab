# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前可试用版本为 **v0.3.1 本地 Preview**，仅供本机/受控环境验证，不是公开托管服务或生产发布包。最新工作状态以 [PROJECT_STATE.json](PROJECT_STATE.json) 为准。

## 仓库文本完整性与 GitHub 远程工作流

本仓库曾发生企业透明加密导致文档提交后不可读的问题，历史事件与字节级守卫口径见 [docs/22](docs/22_仓库明文与WSL工作纪律.md)。当前会话采用 **GitHub 原生远程工作流**：直接在 GitHub 上创建工作分支、写入 Git 对象、提交并创建 PR，不要求 WSL，也不在 Windows NTFS 本地工作区写仓库文件。

- 所有代码变更先进入独立分支和 PR，不直接写入 main。
- 每个 PR 必须通过 Project Integrity 的 JSON 校验和明文/加密文件守卫，以及 Parser CI 的完整测试、Golden 和基准门禁。
- 合并前后都回读 GitHub 文件、commit 和 Actions 结果；CI 未完成或未通过时不得宣称交付。
- 本地 Windows NTFS 文档写入风险仍然存在；若将来需要本地工作树开发，应先选择安全的明文工作面，不能把本次远程流程解释成关闭或绕过企业加密。

## 当前阶段（2026-12-12）

**产品基线：v0.3.1 本地 Preview；D2.3.1、D2.3.2 已合并并完成 main post-merge 验收。** main 基线：3bfe910ca0e88ff19a42cbbc1f8daafc528f0f79。D2.3.2 PR #74（merge 88abe566）Python 3.10–3.13、TShark 5.0.0、TCP 10/100 MiB、paging/export、A/B、adversarial/high-cardinality 与 Project Integrity 全通过；main post-merge Parser CI 48822807290、Project Integrity 48822807187 成功。

- **D2.4 当前唯一工作包：** Draft PR [#77](https://github.com/yqh-core/netparse-ops-lab/pull/77)，分支 feat/dispatch-d2.4-observation-clock-model-2026-12-12，文档/状态分支头 79d151c72a37ffe821e4b099dd061cb8a5bec95b，功能代码头 386c87dab010c3a88628af33869bbd7b33459bb2。
- **已完成的首个安全切片：** CaptureContext / ClockEvidence / CorrelationEdge immutable 数据合同；多点 TCP fingerprint 仍可关联流量身份，但各点 raw timestamps 只作为证据，未校准时跨点 timestamp_spread_seconds=null、time_comparability=NOT_COMPARABLE 并返回原因码。
- **时钟归一化门禁：** 必须具备已知 source、evidence refs、sync method、有限 offset 与非负 uncertainty、完整有效时间窗口、受支持且相同的 time_scale/reference_time_scale（UTC/PTP/TAI）。不做 LOCAL/UNKNOWN 或跨尺度静默转换；当前不做 drift fitting。
- **最新 exact-head：** 386c87dab010c3a88628af33869bbd7b33459bb2 的 Python 3.10–3.13 全量测试（每版 406 passed、2 skipped）、TShark 5.0.0 oracle、Project Integrity 均通过。TCP benchmark run 48826340298 的 10 MiB 两项通过，100 MiB full analysis 正在运行，分页/export、same-run A/B、adversarial/high-cardinality 尚未完成。
- **下一步：** 收口 PR #77 全部 required gates；通过后再接入 optional CaptureContext/ClockEvidence API/report metadata，先用兼容性 fixture 证明旧单抓包 JSON/API 不变，再做独立时间线和 candidate-only 关联。
- **仍未关闭：** D1-A 授权现场 PCAP field/value/offset parity BLOCKED；D1-C production decoder NOT_SELECTED；12 条 active KB 规则仍 synthetic-only。

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-11 社区/工具与运维证据研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本会话架构复核与接续纪要](docs/conversations/2026-12-11_通信运维工具架构与D2接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)

