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

**产品基线：v0.3.1 本地 Preview；当前研发主线为有线调度 IMS 端到端分析。** TCP/PCAP 资源管理、流重组、分页/导出与性能基准继续作为共享底座；单协议精细分析与跨协议业务阶段分析共用同一证据事实层。

- **B3-1 首个实现切片已合并：** PR #108 进行 SDP answer m-line count/order 校验；PR #110 修复同一 BUNDLE negotiation 下多个 MediaSection 共享 endpoint/PT 时的 RTP/RTCP 错误唯一化。PR #110 exact head 347391312ec41c42ef769fe7ffc5ee8ea76f5ab0 已合并，代码 commit a6d89166b7cb212c48c6c6a7262402e284f91c76。
- **PR #110 exact-head 验收：** Python 3.10–3.13、TShark 5.0.0 oracle、Project Integrity、TCP 10/100 MiB、分页/导出、same-run A/B、对抗性区间和高基数 reverse/shuffled 测试全部 SUCCESS。
- **main 合并后复验：** Parser CI run 48979341724 SUCCESS，Project Integrity run 48979341726 SUCCESS。架构文档 PR #114 已合并（merge SHA 8bdb5db126f3cd1319eca8441c23b8c2d608a55a），其 main post-merge Project Integrity run 48979807519 SUCCESS。
- **架构控制基线：** [全局架构基线与协议诊断路线](docs/57_全局架构基线与协议诊断路线_2026-12-12.md) 已明确两种互补入口：单协议精细分析、跨协议业务全过程分析；二者共用 Frame/Protocol Fact、Protocol State、Correlation Edge 和 Finding。采用 L0–L6 分层，并分离 Severity、Confidence、Capture Completeness 与观察可见性。
- **关联边界：** RTP/RTCP 使用 call/negotiation/media_index/MID 的 section-aware identity；共享 endpoint/PT 且缺少唯一证据时必须保持 ambiguous。当前 RTP parser 尚未解码 RFC 8285 MID extension element，不宣称已完成 BUNDLE MID 解复用。
- **下一顺序：** B3-1 duplicate/empty/missing/truncated MID、BUNDLE membership、inactive/port=0/non-RTP 和 evidence-cap 边界 → B3-2 RTP MediaLeg → B3-3 RTCP reporter/target → B3-4 跨观察点媒体候选 → B4 REGISTER 至释放完整生命周期视图 → D2.5-A UDP/TCP/SCTP Findings → D2.5-B 跨协议故障知识库。
- **未关闭边界：** D1-A 授权脱敏现场 PCAP 字段/值/offset parity BLOCKED；D1-C production decoder NOT_SELECTED；知识库 20 条（12 active/8 planned）中 active 规则仍 synthetic-only，field-confirmed=0、production-verified=0；HOMER 11.0.391 安全/兼容性隔离验证仍需单独完成。

- [全局架构、协议矩阵、故障诊断与分阶段执行路线](docs/57_全局架构基线与协议诊断路线_2026-12-12.md)
- [B3-1 BUNDLE 媒体 section 与 PR #110 验证交接](docs/conversations/2026-12-12_通信运维B3-1_BUNDLE媒体section歧义修复与PR110验证交接.md)
- [本轮统一架构基线增强与 PR #110 合并验收交接](docs/conversations/2026-12-12_统一架构基线增强与PR110合并验收交接.md)

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)
