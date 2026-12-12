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

**产品基线：v0.3.1 本地 Preview；D2.4.3-B1 已合并，当前推进 B1.1。** 最新 main：`59314e505835cd4fedbef7331241cf8550b55a67`（PR #88 状态/交接同步合并）。PR #87 的 exact-head Parser CI `48911735897`、Project Integrity `48911735891` 均通过；合并后 main Parser CI `48912592983`、Project Integrity `48912593036` 也均通过。

- **D2.4.3-A：** PR #83/#85 已合并。SIP strong transaction identity 要求 Call-ID、top Via branch、top Via sent-by、CSeq number 和 CSeq method；冲突不会误关联；无请求帧的孤立最终响应保持 `response_without_request_observed`。
- **D2.4.3-B1：** PR #87 已合并。批量 API 默认关闭的 `include_sip_correlations` 可生成严格五字段身份的 SIP transaction candidate edges，双侧保留 capture/Section/interface/frame 证据；不修改 TCP correlator，不计算跨点时延，time status 为 `NOT_COMPARABLE`。
- **当前 B1.1：** PR [#89](https://github.com/yqh-core/netparse-ops-lab/pull/89) 正在验收。已增加 PCAPNG multi-Section/interface、SIP-over-TCP contributing frames、弱身份/同一观察点重复身份歧义与资源上限测试；候选输出预览及总量有界，并在 UI 增加默认未勾选的双语候选关联入口和紧凑证据视图。当前 head `837ebbe463057e7b680de8215da01422e5fcacd1`；exact-head CI 尚待核验，不能宣称已通过。
- **证据与资源边界：** 每侧 request/response 每类最多展示 16 个 evidence refs 和 64 个 frame preview；总候选 edge 上限 2,000，总 evidence refs 上限 40,000；报告带数量和截断标记。候选始终不等于确认，时钟不可比，不输出时延、抖动或丢包结论。
- **下一步：** 先完成 PR #89 全部门禁；随后推进 D2.4.3-B2 Dialog/fork candidate relations，再做 SDP revision/m-line 与 RTP/RTCP media-leg 跨观察点关联。
- **研究与部署门槛：** [2026-12-12 市场/工具研究](docs/research/dispatch_market_signal_refresh_2026-12-12.md)。HOMER 11.0.391 仍需隔离环境安全升级验证；TShark oracle 暂 pin 5.0.0。
- **仍未关闭：** D1-A 授权现场 PCAP field/value/offset parity BLOCKED；D1-C production decoder NOT_SELECTED；知识库 20 条（12 active/8 planned），active 仍 synthetic-only、field-confirmed 0、production-verified 0；内部呼叫案例根因仍未现场确认。

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)

