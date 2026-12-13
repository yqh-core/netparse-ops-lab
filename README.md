# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前可试用版本为 **v0.3.1 本地 Preview**，仅供本机/受控环境验证，不是公开托管服务或生产发布包。最新工作状态以 [PROJECT_STATE.json](PROJECT_STATE.json) 为准。

## 仓库文本完整性与 GitHub 远程工作流

本仓库曾发生企业透明加密导致文档提交后不可读的问题，历史事件与字节级守卫口径见 [docs/22](docs/22_仓库明文与WSL工作纪律.md)。当前会话采用 **GitHub 原生远程工作流**：直接在 GitHub 上创建工作分支、写入 Git 对象、提交并创建 PR，不要求 WSL，也不在 Windows NTFS 本地工作区写仓库文件。

- 所有代码变更先进入独立分支和 PR，不直接写入 main。
- 每个 PR 必须通过 Project Integrity 的 JSON 校验和明文/加密文件守卫，以及 Parser CI 的完整测试、Golden 和基准门禁。
- 合并前后都回读 GitHub 文件、commit 和 Actions 结果；CI 未完成或未通过时不得宣称交付。
- 本地 Windows NTFS 文档写入风险仍然存在；若将来需要本地工作树开发，应先选择安全的明文工作面，不能把本次远程流程解释成关闭或绕过企业加密。

## 当前阶段（2026-12-14；D2.5-A2 UDP Finding 实现中，PR #197 验收未完成）

- **当前 main（PR #200 A2 精确状态同步）：** `d928dad68e4bc3aa96acf008870edecceee0afad`；main Project Integrity `49132303696` SUCCESS；最新产品代码仍为 A1 PR [#194](https://github.com/yqh-core/netparse-ops-lab/pull/194) merge `8be08106904645a9f3c89bb21bf5f3eb001c3e82`。
- **A0 盘点与市场研究：** PR [#192](https://github.com/yqh-core/netparse-ops-lab/pull/192) 已合并，见 [docs/71](docs/71_D2.5-A0代码盘点_TCP首切片与市场证据_2026-12-13.md)。
- **A1 实现：** 新增 `transport-finding.v1` 紧凑投影，并将 Section/interface scoped capture completeness 附到 TCP session。旧 `findings` 保持不变；business_severity 未关联业务前为 UNKNOWN；frame evidence 最多 16 个。
- **A1 精确 head：** `f22a7b86e2ac8031cee90c8827283f20c66799bf`；Parser CI `49124615403` / Project Integrity `49124615446` 均 SUCCESS，Python 3.10–3.13、TShark 5.0.0、10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 全通过。
- **A2 当前实现：** PR [#197](https://github.com/yqh-core/netparse-ops-lab/pull/197)，head `d31fc72f08c3e84a80036ab3df9ab6112cb1ab3c`。已新增 UDP datagram `transport-finding.v1` 投影、原始 checksum 保留/NOT_VERIFIED、scope 级方向事实、经典 PCAP/PCAPNG 与 on-demand/sink 测试。Project Integrity `49131738970` SUCCESS；Parser CI `49131738940` IN_PROGRESS，**未合并/未验收**。
- **上一 A2 head 的失败记录：** `8c3d949d0f279277a0c538238e71316006f492cc` 的 Parser CI `49131289773` FAILURE；10 MiB A/B semantic/report parity=true、report delta=0、elapsed +0.9143%，但 RSS +3.9759% 超出当时 TCP 0% 门槛。新 head `d31fc72` 正在重跑，不抹除旧失败。
- **A2 性能纠偏：** A/B 在旧 head `0f5cb9f` 上 parity 全通过、report delta 0、elapsed -0.13%，但 RSS +4.6108% 被错误归类到 TCP 0% 门槛。新比较器对 `service.py` 和 `transport_findings.py` 使用完整文件双 SHA-256 精确转换白名单，仅此两份完整内容匹配本次审查版本才按既有 non-TCP 5% 预算；任何后续内容变化都失效并回到 TCP 0% 门槛。该规则有 fail-closed 单测，当前 exact head `d31fc72` 已修正 service.py UTF-8 SHA-256；PI SUCCESS，Python 3.10–3.13 和 TShark 5.0.0 SUCCESS。Parser CI 仍在 10 MiB benchmark，后续 100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 尚未完成。

- **最新精确转换哈希：** `netparse/service.py` baseline `9bcc6fc0c3a448e0ce02fd4c2de971f00bb18333e810dc7b1990d5f5f843f7a9` / head `ebf0faa7c5d394269fbcd0a23f168dac19bd97a12cb02624f4b63465cfe392ac`；`netparse/transport_findings.py` baseline `ed6a24229eeb87c3b50e1c417bd55f3c13f75ac838d06b2d58bd1d3493551e0c` / head `e7549ca5fcba808c293477587735f3d57547970b8eae5255d254879c2c34fcb8`。两份完整文件必须同时匹配；任意后续修改自动回到 TCP 0% RSS 门槛，未提高既有 non-TCP 5% 预算。
- **100 MiB A/B：** baseline RSS 850,472,960 B → PR 830,210,048 B（-2.3825%）；elapsed 32.312494 s → 32.029967 s（-0.8744%）；report +119,864 B，全为预期 additive metadata，unexplained delta 0；semantic parity 全 true。
- **main post-merge：** Project Integrity `49125627543` SUCCESS；Parser CI `49125627559` 在最后一次查询时 IN_PROGRESS，以后续 live Actions 终态为准。
- **下一唯一代码工作包：** D2.5-A2 UDP datagram Finding；复用 UDP decode 与 fragment/capture quality 事实，先做 datagram 长度、截断、checksum-not-verified、方向与 scope；不造通用 UDP ACK/重传/事务关联。
- **其后：** A3 SCTP association/chunk/TSN → A4 统一业务接口 → B4 REGISTER-to-release → D2.5-B 跨协议故障知识库。
- **架构与质量边界：** 保留 L0–L6、业务流程/单协议深度双入口；v0.3.1 local Preview 非生产，KB v1.8.0 / 21 条（13 active / 8 planned），active synthetic-only；field-confirmed=0、production-verified=0；D1-A BLOCKED、D1-C NOT_SELECTED。
- **接续纪要：** [D2.5-A1 TCP Finding 合并与 A2 UDP 接续](docs/conversations/2026-12-13_D2.5-A0代码盘点与A1_TCP首切片接续纪要.md)。
- **新会话入口：** PROJECT_STATE.json → docs/70 → docs/71 → docs/53 → docs/27 → 最新 main/open PR/Actions。
- **本轮架构/市场复核：** [docs/72](docs/72_有线调度通信运维全局架构复核与下一阶段实施基线_2026-12-14.md) · [研究记录](docs/research/dispatch_oss_operator_signal_refresh_2026-12-14.md) · [会话交接](docs/conversations/2026-12-14_架构复核_开源市场对标与A3执行计划接续纪要.md)。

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

