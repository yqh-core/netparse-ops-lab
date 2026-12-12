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

**产品基线：v0.3.1 本地 Preview；当前业务主线为有线调度 IMS 端到端分析。** PR #108 与 PR #110 已合并到 main；最新代码合并提交 `a6d89166b7cb212c48c6c6a7262402e284f91c76`。PR #110 exact head `347391312ec41c42ef769fe7ffc5ee8ea76f5ab0` 的 Python 3.10–3.13、TShark 5.0.0 oracle、Project Integrity、TCP 10/100 MiB、分页/导出、same-run A/B、对抗性区间和高基数测试均已通过。

- **B3-1 当前结果：** PR #108 校验 SDP answer m-line count 与 offer 一致；PR #110 修复同一 BUNDLE negotiation 下多个 MediaSection 共享 endpoint/PT 时，RTP/RTCP 匹配只按 negotiation_id 导致的错误唯一化。已改为 section-aware identity；缺少可用 MID 等唯一证据时仍保留 ambiguous，不猜测归属。
- **主线合并后复验：** PR #110 main post-merge Parser CI run `48979341724` 正在运行；Project Integrity run `48979341726` 已 SUCCESS。Parser CI 全部结束后再把 B3-1 的 main 验收标记为完全关闭。
- **架构控制基线：** [通信运维统一架构控制面与协议全生命周期执行基线](docs/57_通信运维统一架构控制面与协议全生命周期执行基线_2026-12-12.md) 定义单协议精细分析与跨协议业务全过程两条入口、L0–L6 分层、协议对象边界、常见故障/风险治理和后续依赖顺序。
- **后续顺序：** 完成 B3-1 剩余 MID/BUNDLE 边界 → B3-2 RTP MediaLeg → B3-3 RTCP reporter/target → B3-4 跨观察点媒体候选 → B4 注册至释放完整生命周期视图 → D2.5-A UDP/TCP/SCTP Findings → D2.5-B 跨协议故障知识库。
- **未关闭边界：** D1-A 授权现场 PCAP field/value/offset parity BLOCKED；D1-C production decoder NOT_SELECTED；知识库 20 条（12 active/8 planned）中 active 规则仍 synthetic-only，field-confirmed=0、production-verified=0；HOMER 11.0.391 安全兼容验证仍是部署前门禁。

- [55 · 有线调度通信架构复核与市场对标](docs/55_有线调度通信运维架构复核与市场对标_2026-12-12.md)
- [57 · 通信运维统一架构控制面与协议全生命周期执行基线](docs/57_通信运维统一架构控制面与协议全生命周期执行基线_2026-12-12.md)
- [本轮统一架构控制面复核与 GitHub 同步纪要](docs/conversations/2026-12-12_通信运维统一架构控制面复核与GitHub同步纪要.md)

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)
