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

**产品基线：v0.3.1 本地 Preview；D2.4.3-B2-A 已由 PR #96 合并。** 当前 main HEAD：`08046bf458075b5a8d1247ccadc7317e32608554`。PR #96 exact-head `4ca933608b8e9397d6554b829f5e090801f2548f` 的 Parser CI `48944904412`、Project Integrity `48944904315` 均 SUCCESS；Python 3.10–3.13、TShark 5.0.0、TCP 10/100 MiB、分页/导出、same-run A/B、adversarial/high-cardinality 全部通过。Main post-merge Project Integrity `48945425958` SUCCESS；main Parser CI `48945425998` 在最新回读时仍 IN_PROGRESS，必须以最终 Actions 结果为准。

- **D2.4.3-A/B1/B1.1：** SIP transaction strong identity 使用 Call-ID、top Via branch、top Via sent-by、CSeq number 和 method；B1/B1.1 的批量事务候选与证据预览保留双侧 capture/Section/interface/frame evidence，默认关闭、candidate-only，时间为 `NOT_COMPARABLE`。
- **D2.4.3-B2-A：** PR #96 已合并 Dialog/fork candidate builder、独立默认关闭 API flag、唯一 INVITE root/五字段 retransmission 去重、fork 分离、完整 SIP/TCP contributing frames、duplicate owner/upload 与 PCAPNG scope 防护。候选关系仍不是确认的端到端呼叫路径。
- **当前下一工作包：** 先完成 main post-merge Parser CI run `48945425998` 的最终核验；全绿后进入 **B2-B Dialog/fork 轻量操作视图**，接着 B3 SDP revision/m-line 与 RTP/RTCP media-leg 证据关联，再 B4 呼叫生命周期视图。D2.5-A UDP/TCP/SCTP transport Findings 只有在 D2.4.3 业务对象稳定后才执行。
- **仍未关闭：** D1-A 授权现场 PCAP field/value/offset parity BLOCKED；D1-C production decoder NOT_SELECTED；知识库 20 条（12 active/8 planned），field-confirmed 0、production-verified 0，active 仍 synthetic-only；HOMER 11.0.391 安全升级仍是现场/公开部署前置门槛。

- [2026-12-12 项目全局复核与架构执行接续纪要](docs/conversations/2026-12-12_通信运维项目全局复核与架构执行接续.md)

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)

