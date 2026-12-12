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

**产品基线：v0.3.1 本地 Preview；当前研发主线为有线调度 IMS 端到端分析。** TCP/PCAP 资源管理、流重组、分页/导出与性能基准作为共享底座保留；SIP transaction、REGISTER、Dialog/fork、SDP negotiation、RTP/RTCP 事实解析与部分关联逐步形成业务链路。v0.3.1 历史发布快照不代表所有新架构已进入发布包。

- **已合并：** B2-A/B 跨观察点 SIP Dialog/fork candidate 与双语工作台；PR #105 UI 正例回归；PR #108 RFC 3264 SDP answer m-line 数量/顺序校验。PR #108 merge SHA `f906be3fe06696fc1ae0eab27488350cad98cba1`，main post-merge Parser CI `48977630382`、Project Integrity `48977630412` SUCCESS。
- **当前唯一开放代码 PR：** [PR #110 · BUNDLE MediaSection 身份与 RTP/RTCP section-aware 匹配](https://github.com/yqh-core/netparse-ops-lab/pull/110)，最新 HEAD `347391312ec41c42ef769fe7ffc5ee8ea76f5ab0`。已修复同一 SDP negotiation 中多个 BUNDLE section 因共享 endpoint/PT 被错误折叠的问题；RTP/RTCP 以 call/negotiation/media_index/MID 约束，RTCP report-target 同样限定 section。
- **最新验收：** Parser CI `48978631410` 中 Python 3.10–3.13、TShark 5.0.0、10 MiB full/diagnostics、inline/on-demand、100 MiB analysis 与 paging/export 均 SUCCESS；same-run base-vs-PR A/B 正运行，adversarial interval 和 high-cardinality reverse/shuffled 尚待执行。Project Integrity `48978631439` SUCCESS。PR 保持 Draft，所有 exact-head 性能/资源门禁全绿前不能合并。
- **下一顺序：** 收口 PR #110 → B3-1 MID/BUNDLE/invalid-section/evidence-cap 边界 → B3-2 RTP MediaLeg → B3-3 RTCP reporter/target → B3-4 跨观察点媒体 candidate → B4 注册到释放的呼叫生命周期 → D2.5-A UDP/TCP/SCTP Findings → D2.5-B 跨协议诊断/知识库。
- **未关闭边界：** D1-A 授权脱敏现场 PCAP 字段/值/offset parity BLOCKED；D1-C production decoder NOT_SELECTED；知识库 20 条（12 active/8 planned），field-confirmed=0、production-verified=0；HOMER 11.0.391 安全/兼容性隔离验证待完成。RTP MID header-extension element 尚未解码，不能声称已完成 BUNDLE MID 解复用。

- [全局架构、协议矩阵、故障诊断与分阶段执行路线](docs/57_全局架构基线与协议诊断路线_2026-12-12.md)
- [B3-1 BUNDLE 媒体 section 与 PR #110 最新验证交接](docs/conversations/2026-12-12_通信运维B3-1_BUNDLE媒体section歧义修复与PR110验证交接.md)
- [B3-1 SDP / MediaSection / RTP-RTCP MediaLeg 实施合同](docs/56_D2.4.3-B3_SDP_Revision_MediaLeg关联实施合同.md)
- [有线调度通信架构复核与市场对标](docs/55_有线调度通信运维架构复核与市场对标_2026-12-12.md)

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)
