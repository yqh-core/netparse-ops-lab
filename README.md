# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前可试用版本为 **v0.3.1 本地 Preview**，仅供本机/受控环境验证，不是公开托管服务或生产发布包。最新工作状态以 [PROJECT_STATE.json](PROJECT_STATE.json) 为准。

## 仓库文本完整性与 GitHub 远程工作流

本仓库曾发生企业透明加密导致文档提交后不可读的问题，历史事件与字节级守卫口径见 [docs/22](docs/22_仓库明文与WSL工作纪律.md)。当前会话采用 **GitHub 原生远程工作流**：直接在 GitHub 上创建工作分支、写入 Git 对象、提交并创建 PR，不要求 WSL，也不在 Windows NTFS 本地工作区写仓库文件。

- 所有代码变更先进入独立分支和 PR，不直接写入 main。
- 每个 PR 必须通过 Project Integrity 的 JSON 校验和明文/加密文件守卫，以及 Parser CI 的完整测试、Golden 和基准门禁。
- 合并前后都回读 GitHub 文件、commit 和 Actions 结果；CI 未完成或未通过时不得宣称交付。
- 本地 Windows NTFS 文档写入风险仍然存在；若将来需要本地工作树开发，应先选择安全的明文工作面，不能把本次远程流程解释成关闭或绕过企业加密。

## 2026-12-14 当前执行状态（B4-3-B/C 已合并）

- **main：** `4a65135dcd6fb0b8369279c9f3e104c179b9d086`（PR #220 最终状态同步已合并；最新解析器代码提交仍为 `5775b3373a06b795e0a9110f764ca5545638c69b`）。
- **B4-3-B：** PR [#217](https://github.com/yqh-core/netparse-ops-lab/pull/217) 已合并，交付逐 Dialog SDP / effective-media lifecycle 只读投影。
- **B4-3-C：** PR [#218](https://github.com/yqh-core/netparse-ops-lab/pull/218) 已合并，交付 NOC 双语媒体生命周期展示、帧证据跳转和 ambiguity / XSS / event-cap 回归。
- **Parser CI：** [49262851601](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49262851601) SUCCESS（最新解析器代码 head `5775b3373a06b795e0a9110f764ca5545638c69b`）；**PR #220 exact-head Project Integrity：** [49288916461](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49288916461) SUCCESS；**合并后 main Project Integrity：** [49289117458](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49289117458) SUCCESS。
- PR #218 exact-head Python 3.10–3.13 各 601 passed / 2 skipped；TShark 5.0.0 的 118 / 46 项字段比较零 mismatch；10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 门禁通过。
- **产品成熟度：** v0.3.1 local Preview，非生产；KB v1.8.0 / 21 条（13 active / 8 planned），active synthetic-only，field-confirmed=0、production-verified=0；D1-A 现场 PCAP parity BLOCKED，D1-C production decoder NOT_SELECTED。
- **Live main**: `f45b510401f0281a3c471cd455c39439f69f3350`; main Project Integrity 49289439089 SUCCESS.
- **PR #222**: [RTP-stop projection into per-Dialog NOC](https://github.com/yqh-core/netparse-ops-lab/pull/222), head `a1f53bb1948eb70f62f691cb990323e046556b77`; exact-head Project Integrity 49295272868 SUCCESS; Python 3.10–3.13 and TShark 5.0.0 passed. 100 MiB paging/export and later performance gates still require a final check; no merge until all pass.
- **Next package after #222**: `DISPATCH-IMS-RTP-STOP-02-TRUSTED-INPUTS`; see [docs/78](docs/78_RTP_Stop_Assessment_逐Dialog投影与可信输入实施计划_2026-12-14.md).
**PR #222 merged:** `aa42fa3d9ad27bfd3e5359529ceb36a5335ea380`. Exact-head Parser CI 49295272562 and Project Integrity 49295272868 SUCCESS; main post-merge Project Integrity 49296921369 SUCCESS; main Parser CI 49296921660 running.
**Next code package:** `DISPATCH-IMS-RTP-STOP-02-TRUSTED-INPUTS` — validated site policy + same-scope collector continuity + exact Dialog state. See docs/78.

- **下一唯一代码工作包：** `DISPATCH-IMS-RTP-STOP-01-INTEGRATION`：补齐已有 RTP 停止评估器的可信策略/连续采集输入、Service/报告集成和 NOC 展示；不得重写 RTP parser，也不得默认生成媒体中断结论。 当前已有 `rtp_stop.py` helper 和 15 项单元测试，但 Service 只传 MediaLeg / capture quality，缺少已验证媒体策略、连续采集证明和 Dialog 状态，因此不能形成可用诊断；前端也尚未呈现。
- **最新架构 / 竞争力 / 排障流程 / 下一阶段路线：** [docs/77](docs/77_2026-12-14_当前主线复核_产品竞争力与下一阶段执行基线.md)。旧 docs/76 是 B4-3-B 开始前的历史快照，以 docs/77 为准。

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [下一阶段 B4-3 SDP/有效媒体生命周期实施合同](docs/75_B4-3_per_Dialog_SDP有效媒体生命周期关联实施合同_2026-12-14.md)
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

