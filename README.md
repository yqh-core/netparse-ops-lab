# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前可试用版本为 **v0.3.1 本地 Preview**，仅供本机/受控环境验证，不是公开托管服务或生产发布包。最新工作状态以 [PROJECT_STATE.json](PROJECT_STATE.json) 为准。

## 仓库文本完整性与 GitHub 远程工作流

本仓库曾发生企业透明加密导致文档提交后不可读的问题，历史事件与字节级守卫口径见 [docs/22](docs/22_仓库明文与WSL工作纪律.md)。当前会话采用 **GitHub 原生远程工作流**：直接在 GitHub 上创建工作分支、写入 Git 对象、提交并创建 PR，不要求 WSL，也不在 Windows NTFS 本地工作区写仓库文件。

- 所有代码变更先进入独立分支和 PR，不直接写入 main。
- 每个 PR 必须通过 Project Integrity 的 JSON 校验和明文/加密文件守卫，以及 Parser CI 的完整测试、Golden 和基准门禁。
- 合并前后都回读 GitHub 文件、commit 和 Actions 结果；CI 未完成或未通过时不得宣称交付。
- 本地 Windows NTFS 文档写入风险仍然存在；若将来需要本地工作树开发，应先选择安全的明文工作面，不能把本次远程流程解释成关闭或绕过企业加密。

## 当前阶段（2026-12-13；B3-2.4 / SDP-MULTIPORT-01）

**项目状态：** v0.3.1 本地 Preview，非生产版本。当前仓库 main：`268f68d3f4e9ce34a1fc41974b1ed6216a7a8633`（本次最终文档状态同步）；最近产品代码 merge 为 `2ad94a4a7dcddaa973b848726cc2b9cbeb18cf14`。SDP 多端口 PR [#153](https://github.com/yqh-core/netparse-ops-lab/pull/153) 已合并。PR exact-head Parser CI `49071676020` / Project Integrity `49071676006` 全部 SUCCESS；Python 3.10–3.13、TShark 5.0.0、10/100 MiB、分页/导出、same-run A/B、对抗性区间和高基数乱序均通过。产品代码合并后 Parser CI `49072296716` / Project Integrity `49072296683` SUCCESS；最新文档状态 main Project Integrity `49073024658` SUCCESS。

- **架构：** L0–L6 分层与双入口已建立：一条是 REGISTER-to-release 固话/调度业务全生命周期；另一条是各协议独立深度分析。共用 CaptureObservation、PacketEvidence、TransportFlow、ProtocolFacts、Dialog/MediaLeg 和 Finding，不重复造协议状态机。
- **本轮实现：** PR #153 将 SDP `port_count` 传入有效 MediaContract；对可证明的单地址偶数 RTP/RTCP 端口对展开全部端点并匹配 RTP/RTCP；对 rtcp-mux/显式 a=rtcp 多端口、端口数不一致、奇数起始、越界、重复 c=、地址后缀等无法安全展开的情况明确标记 unknown，不猜测端点。
- **质量边界：** KB v1.8.0 为 21 条规则（13 active/8 planned），active 全部 synthetic-only；field-confirmed=0、production-verified=0；D1-A 授权现场 PCAP parity BLOCKED，D1-C production decoder NOT_SELECTED。
- **成熟工具分工：** TShark 做字段/值/offset oracle；sngrep 借鉴 SIP ladder/Media Inspector；HOMER/HEP 作为多点采集、存储和查询组件；VoIPmonitor 的采集质量/RTP 排障顺序作为参考；SIPp/Scapy/Ostinato/Tcpreplay 用于受控场景和语料。
- **当前工作包：** B3-2.4 SDP-MULTIPORT-01 已关闭；B3-2 RTP Findings 收口仍在进行。下一步在当前 main 重建 PR #151 中有价值的 RTP unlinked-candidate reason 诊断（不合并旧冲突分支），加入 `multiport_endpoint_association_unresolved` 独立原因；随后按严格采集连续性、协商方向和时间证据完成 RTP-STOP-01。再推进 B3-3 RTCP、B3-4 ClockEvidence、B4 REGISTER-to-release、D2.5-A UDP/TCP/SCTP、D2.5-B 跨协议知识库。
- **工程约束：** GitHub 原生远程工作流；不使用 WSL/TinyFish；代码先独立分支 + PR；不得提交原始现场 PCAP、号码、认证字段、密钥或语音载荷。

[PR #153 多端口实现与会话交接](docs/conversations/2026-12-13_SDP多端口端到端关联PR153执行交接.md) · [全局架构与协议精细化执行基线](docs/62_有线调度通信运维全局架构复核与协议精细化执行基线_2026-12-13.md) · [前序全局架构审计](docs/conversations/2026-12-13_全局架构复核_RTP停止与SDP多端口审计及执行计划.md)

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-12 市场/工具版本与运维问题信号复核](docs/research/dispatch_market_signal_refresh_2026-12-12.md) · [2026-12-11 社区/工具研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本次 D2.4.1 合并与 D2.4.2 接续纪要](docs/conversations/2026-12-12_D2.4.1_CaptureContext兼容性接入合并与D2.4.2接续纪要.md) · [前一轮架构复核纪要](docs/conversations/2026-12-12_通信运维总体架构复核与研发接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)


## 2026-12-13 架构复核与市场对标更新

本轮复核确认不推倒重建：保留 L0–L6、业务流程/协议精细分析双入口和当前 B3-2 主线。最新统一执行入口见 [docs/61 架构复核与市场对标基线](docs/61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md)；会话细节见 [dated handoff](docs/conversations/2026-12-13_架构复核_市场对标与B3-2.4执行接续纪要.md)。下一唯一代码切片为 B3-2.4 MediaLeg completeness 与 RTP Findings。本轮 PR 仅同步文档/状态，不改变产品代码或 v0.3.1 Preview 版本。


### PR #137 架构基线同步收尾

架构复核与市场对标基线已由 [PR #137](https://github.com/yqh-core/netparse-ops-lab/pull/137) 合并到 main，merge commit `ae2cc2b21e6c58df5a0ebbee12c842329076569d`。PR exact-head Project Integrity run `49061027509` SUCCESS，main post-merge Project Integrity run `49061061202` SUCCESS。该批次仅修改文档/状态，没有变更产品代码；v0.3.1 Preview 和 B3-2.4 下一工作包保持不变。


### B3-2.4 RTP timestamp evidence update (2026-12-13)

Code PR [#139](https://github.com/yqh-core/netparse-ops-lab/pull/139) has been merged. RTP MediaLegs now distinguish complete / partial / unavailable capture timestamps, expose valid/missing evidence-frame counts and suppress wall-clock timing metrics unless every RTP frame in that flow is timestamped. Exact-head Parser CI and Project Integrity passed; main post-merge Project Integrity and Parser CI both passed. See [docs/61 §13](docs/61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md) and the [dated handoff](docs/conversations/2026-12-13_架构复核_市场对标与B3-2.4执行接续纪要.md). B3-2.4 remains in progress; Section/interface scope, capture completeness/evidence cap and RTP Findings remain next.


## 2026-12-13 B3-2.4 当前代码接续

当前 main 产品代码包含 PR #139 的 RTP 时间戳完整度三态和 wall-clock 指标门禁。最新开放代码 PR 是 [#141 · MediaLeg Section/interface capture completeness](https://github.com/yqh-core/netparse-ops-lab/pull/141)，exact head `b8096b6a9c0493b7bcbfd78865291a6008d5371f`。Project Integrity 已 SUCCESS；完整 Parser CI 的 Python 3.10–3.13、TShark 5.0.0、10/100 MiB 分析/分页导出已完成成功，但 same-run A/B 和 interval 性能门禁在本次记录时仍运行。合并前后都必须重新核验 Actions。产品版本仍 v0.3.1 Preview，不是生产版本。

下一唯一代码工作包是 B3-2.4 余项：PR #141 合并后做 RTP common Findings（no-flow、endpoint/PT mismatch、unmatched、stream stop、sequence-gap candidate）正反例/unknown/truncated 验收；随后 B3-3 RTCP → B3-4 跨观察点 → B4 REGISTER-to-release → D2.5-A UDP/TCP/SCTP → D2.5-B 跨协议知识库。完整接续见 [dated handoff](docs/conversations/2026-12-13_B3-2.4_MediaLeg抓包质量证据与市场需求接续纪要.md)。


## 2026-12-13 当前开发基线（B3-2.4）

当前 main：`914fef07b77756d60880e51deb606039e5dbff82`。有线调度 IMS POC 仍为 v0.3.1 Preview，不代表生产就绪。

已合并：[#141](https://github.com/yqh-core/netparse-ops-lab/pull/141) Section/interface 级抓包质量证据；[#143](https://github.com/yqh-core/netparse-ops-lab/pull/143) 将采集完整度传递到每条 Finding；[#144](https://github.com/yqh-core/netparse-ops-lab/pull/144) RTP endpoint/PT mismatch candidates 与 KB `RTP-MATCH-001`；[#146](https://github.com/yqh-core/netparse-ops-lab/pull/146) 开源 issue 和成熟工具职责研究。

知识库 v1.7.0：21 rules（13 active / 8 planned），全部 active 仍是 synthetic_regression_only；现场验证 0、生产验证 0。Main Project Integrity 49065103213 与 main Parser CI 49065103196 均 SUCCESS：Python 3.10–3.13、TShark 5.0.0、10/100 MiB 分析、分页/导出、adversarial 与高基数测试均通过。主分支 push workflow 按设计跳过 PR-only A/B；PR #143/#144 exact-head 同跑 A/B 均通过。

下一工作：B3-2.4 RTP Findings 收口（特别是严格证据条件下的 stream-stop candidate），核验 SDP `port/number-of-ports`，再 B3-3 RTCP → B3-4 ClockEvidence → B4 REGISTER-to-release → D2.5-A UDP/TCP/SCTP → D2.5-B 跨协议 KB。D1-A 授权脱敏现场 PCAP parity 仍 BLOCKED；D1-C production decoder NOT_SELECTED。

完整交接：[本轮 B3-2.4 PostMerge 纪要](docs/conversations/2026-12-13_B3-2.4_PostMerge-RTP-Findings与下一工作包接续纪要.md)。

