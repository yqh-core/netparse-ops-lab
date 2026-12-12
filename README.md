# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前可试用版本为 **v0.3.1 本地 Preview**，仅供本机/受控环境验证，不是公开托管服务或生产发布包。最新工作状态以 [PROJECT_STATE.json](PROJECT_STATE.json) 为准。

## 仓库文本完整性与 GitHub 远程工作流

本仓库曾发生企业透明加密导致文档提交后不可读的问题，历史事件与字节级守卫口径见 [docs/22](docs/22_仓库明文与WSL工作纪律.md)。当前会话采用 **GitHub 原生远程工作流**：直接在 GitHub 上创建工作分支、写入 Git 对象、提交并创建 PR，不要求 WSL，也不在 Windows NTFS 本地工作区写仓库文件。

- 所有代码变更先进入独立分支和 PR，不直接写入 main。
- 每个 PR 必须通过 Project Integrity 的 JSON 校验和明文/加密文件守卫，以及 Parser CI 的完整测试、Golden 和基准门禁。
- 合并前后都回读 GitHub 文件、commit 和 Actions 结果；CI 未完成或未通过时不得宣称交付。
- 本地 Windows NTFS 文档写入风险仍然存在；若将来需要本地工作树开发，应先选择安全的明文工作面，不能把本次远程流程解释成关闭或绕过企业加密。

## 当前阶段（2026-12-12，最新状态以 GitHub PR/Actions 和 PROJECT_STATE.json 为准）

**产品基线：v0.3.1 本地 Preview；main HEAD：`b3c37ea965ae756232c34daef81bf1dfda045179`；最近产品代码基线：`dafa6c075a133955b22bd3d4df411be9760b73f6`。**

- **B3-1 已完成并合并：** PR #108/#110/#115/#118/#119，完成 SDP m-line、MediaSection、MID/BUNDLE、方向协商及 RTP/RTCP eligibility。
- **当前代码工作包：** B3-2 RTP MediaLeg，PR #122 OPEN，最新读取 head `d3b2fb26e26ff44f78e637a17e6b81dfefdcd621`。
- **最新 PR #122 检查：** Project Integrity run `48993484573` SUCCESS；Parser CI run `48993484552` IN_PROGRESS。早期 head 曾有 Parser CI failure，必须以最新 exact head 的最终结果验收，当前不得宣称 PR 已通过或合并。
- **后续顺序：** B3-2 → B3-3 RTCP reporter/target → B3-4 跨观察点媒体 candidate → B4 REGISTER 到释放完整生命周期 → D2.5-A UDP/TCP/SCTP Findings → D2.5-B 跨协议故障知识库。
- **质量边界：** D1-A 授权脱敏现场 PCAP 字段/值/offset parity 仍 BLOCKED；D1-C production decoder NOT_SELECTED；知识库 20 条（12 active/8 planned）field-confirmed=0、production-verified=0，active 规则仍 synthetic-only；HOMER 11.0.391 需隔离安全/兼容验证后再决定部署。

- [最新架构复核、状态纠偏与执行路线](docs/59_有线调度通信运维架构复核、状态纠偏与执行路线_2026-12-12.md)
- [B3-2 全局接续基线与执行计划](docs/58_有线调度通信运维全局接续基线与B3-2执行计划_2026-12-12.md)
- [全局架构、协议矩阵与诊断流程基线](docs/57_全局架构基线与协议诊断路线_2026-12-12.md)
- [B3-1 SDP / MediaSection / MediaLeg 实施合同](docs/56_D2.4.3-B3_SDP_Revision_MediaLeg关联实施合同.md)
- [本轮全局架构复核与 PR #119 接续纪要](docs/conversations/2026-12-12_全局架构复核_PR119验收与B3-2计划.md)

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)
