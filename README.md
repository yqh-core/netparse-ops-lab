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

**产品基线：v0.3.1 本地 Preview；D2.4.3-B1.1 已合并。** 最新 main：`7456c7f7cc57e6292f94d969dd87572eb2709afc`（PR #89 squash merge）。PR #89 exact-head `c3abd0b1772b335855db2764e492505ca097f86d` 的 Parser CI `48930827883`、Project Integrity `48930827904` 均成功。Python 3.10–3.13 每版 435 passed、2 skipped；TShark 5.0.0、10/100 MiB、分页/导出、同轮 A/B、adversarial、高基数 reverse/shuffled 全部门禁成功。Main post-merge Parser CI `48931585818`、Project Integrity `48931585834` 也均 SUCCESS。

- **D2.4.3-A：** SIP transaction strong identity 要求 Call-ID、top Via branch、top Via sent-by、CSeq number 和 method；冲突不会误关联；无请求帧的孤立最终响应保持 `response_without_request_observed`。
- **D2.4.3-B1/B1.1：** 默认关闭的批量 SIP 事务候选关联保留双侧 capture/Section/interface/frame 证据。B1.1 增加有界请求/响应证据预览、数量/截断标记、PCAPNG 与 SIP-over-TCP 原始帧回归、弱身份/歧义防护和默认未勾选的双语候选 UI。时间仍为 `NOT_COMPARABLE`。
- **当前下一工作包：D2.4.3-B2 Dialog/fork 候选关联。** 复用已有 `calls.groups[].dialogs[]` 单抓包模型，以 Call-ID + initiating tag + responding tag 建立候选身份；不同 To-tag 的 fork 必须分开，B2BUA 改写的 legs 不做启发式合并。双方保留 capture/Section/interface/frame 证据，默认 candidate-only。
- **仍未关闭：** D1-A 授权现场 PCAP field/value/offset parity BLOCKED；D1-C production decoder NOT_SELECTED；知识库 20 条（12 active/8 planned），field-confirmed 0、production-verified 0；内部呼叫案例根因仍未现场确认。

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)

