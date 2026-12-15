# 2026-12-15 最新执行状态：02B.5 exact Dialog/MediaLeg runtime wiring 已合并

- **main code merge：** PR [#242](https://github.com/yqh-core/netparse-ops-lab/pull/242)，merge `42d4ed1036378e3011af3fceab0048d8a0cab103`；validated head `305ae44c7c48403a385f6388458f982f4c5f3c9c`。
- **PR exact-head CI：** Parser CI [49475814355](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49475814355) + Project Integrity [49475814310](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49475814310) SUCCESS。
- **Main post-merge at last check：** Project Integrity [49477144580](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49477144580) SUCCESS；Parser CI [49477144495](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49477144495) Python 3.10–3.13 + TShark 5.0.0 SUCCESS，TCP benchmark still running at handoff; re-check terminal status before claiming full main closeout.
- **实现：** 复用现有严格 per-Dialog matcher；只对唯一 DERIVED Dialog/Fork/SDP/media contract 产出 Service 内私有 identity side-channel。Host-only immutable `RtpStopTrustRuntime` 通过 `app.state` bootstrap 注入；没有任何 HTTP/Form/JSON/CaptureContext runtime 输入字段。单 capture 可选使用；batch 暂不启用。
- **隐私修复：** 首轮测试发现公开 Dialog report 曾包含 MediaLeg/epoch id；已删除该字段，改为 runtime-enabled Service 完成评估后重建公开 projection。原始 Call-ID/tags 保持仅内存，不进入 report。
- **性能：** PR exact-head 10/100 MiB、paging/export、same-run A/B、adversarial、16k/32k/64k reverse/shuffled 全通过。100 MiB A/B RSS 836,972,544 → 830,537,728 B（减少 6,434,816 B / 0.7688%）；elapsed +0.0891%；report bytes delta 0；semantic parity true。
- **产品边界：** runtime 默认未配置；真实 host UTC/calibration、签名 policy/continuity providers、生产 KMS/Vault/workload identity/audit 及授权现场验证仍未完成。RTP-stop 仍 `not_assessed`；未开启 NOC 根因告警。v0.3.1 local Preview，非生产。
- **下一唯一代码工作包：02B.6 fail-closed Finding/NOC output**；再 02B.7 full integrated acceptance；Stage 02B 关闭后再做 D2.5-B1 failure-domain-aware KB，不平行扩协议。
- 设计合同：[docs/85](docs/85_02B.5_Dialog_Fork_SDP_MediaLeg_trusted_Runtime接线合同_2026-12-15.md)；接续纪要：[02B.5 handoff](docs/conversations/2026-12-15_02B5_DialogMediaTrustedRuntime_实施与CI接续纪要.md)。

---

## 2026-12-15 最新执行状态：02B.4 Trusted Capture Time Provenance 已合并

- **当前 main：** `2daab1734fad666765addf097897a76f5a0ec2e0`（PR #240）。PR [#240](https://github.com/yqh-core/netparse-ops-lab/pull/240) exact validated head `6ae638a99d5acbd24a72d5e825dad6fbd86e3ca0` 已合并。
- **CI：** exact-head Parser CI [49471922071](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49471922071) + Project Integrity [49471922098](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49471922098) SUCCESS；main post-merge Parser CI [49473203092](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49473203092) + Project Integrity [49473203073](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49473203073) SUCCESS。
- **测试：** Python 3.10–3.13；TShark 5.0.0 oracle 46 comparisons / 0 value-offset-width mismatch；10/100 MiB TCP、paging/export、same-run A/B、adversarial intervals、64k reverse/shuffled high-cardinality all pass。
- **100 MiB A/B：** RSS 831,432,704 → 830,457,856 B（减少 974,848 B / 0.1172%）；elapsed 32.232510 → 32.215101 s；report bytes delta 0；semantic parity true。100 MiB paging median query 8.365 ms，full export 2.748841 s。
- **产品边界：** v0.3.1 local Preview，非生产；RTP-stop remains `not_assessed`。02B.4 只建立可信时钟证据边界，不接入 production `service.py` / NOC；真实 host UTC / calibration provider adapter、生产 KMS/Vault/workload identity、授权现场时钟验证待部署环境与独立证据。
- **新开源对标：** [SIPNAB 运营信号与回归映射](docs/research/dispatch_02b4_clock_provenance_and_operator_signal_addendum_2026-12-15.md#6-new-siprtp-workflow-comparator-sipnab-2026-12-15)，只作为 SIP/RTP 可选黑盒对照，不作为 runtime dependency；pre-1.0 CLI/API unstable。
- **下一唯一代码工作包：** 02B.5 exact Dialog/Fork/SDP revision/MediaLeg runtime wiring；随后 02B.6 fail-closed Finding/NOC、02B.7 集成验收；Stage 02B 完成后再做 D2.5-B1 failure-domain-aware Finding/KB。
- 设计/验收：[docs/84](docs/84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md)；本轮接续：[02B.4 handoff](docs/conversations/2026-12-15_02B4_TrustedCaptureClock_实施与CI接续纪要.md)。

---



## 2026-12-15 最新执行状态：02B.4 Trusted Capture Time Provenance（PR #240）

- 当前 main 基线：`94b0455fcd9cf4ba8c69bf9c3fa83882818a34e5`；该提交更新了 02B.3 主线 CI 状态。02B.3 代码与主线检查已完成：PR #237 exact-head Parser CI 49344280746 / Project Integrity 49344280728 SUCCESS；main Parser CI 49346014222 / Project Integrity 49346968365 SUCCESS。
- 当前代码 PR：[ #240 · 02B.4 Trusted Capture Clock Provenance ](https://github.com/yqh-core/netparse-ops-lab/pull/240)，分支 `feat/dispatch-02b4-trusted-capture-clock-2026-12-15`，head `04d04ad84485de9ead8c0e8affb82145bc756bb5`。PR 保持 Draft；本次记录时 exact-head Actions 尚未返回终态，不得称为通过或合并。
- 首个切片新增 `netparse/capture_clock_trust.py` 与 `tests/test_capture_clock_trust.py`；扩展原 trust verifier / keyring / secret-source allowlist 支持 `capture_clock_calibration`，复用现有 `ClockEvidence`。
- 时间证据同时要求 host-injected UTC、host 时间不确定度区间内有效的签名 calibration、exact input digest + Section/interface、已注册 collector/sensor/site 和覆盖整个 capture observation window 的 UTC→UTC 校准。
- **明确边界：** 不接入生产 `service.py` / NOC；RTP-stop 仍 `not_assessed`；不从客户端 `validity=verified`、PCAP timestamp precision、PCAPNG offset、本地时区或包间到达差推断 UTC；不实现 PTP/TAI 自动转 UTC；不声称真实 KMS/Vault 或现场验证。
- 设计和验收：[docs/84](docs/84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md)；本轮开源运营信号：[02B.4 research addendum](docs/research/dispatch_02b4_clock_provenance_and_operator_signal_addendum_2026-12-15.md)。

# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前可试用版本为 **v0.3.1 本地 Preview**，仅供本机/受控环境验证，不是公开托管服务或生产发布包。最新工作状态以 [PROJECT_STATE.json](PROJECT_STATE.json) 为准。


## 2026-12-15 最终验收状态：02B.3 已合并，主分支全绿

- **最新 main HEAD：** `ac5a750ca2a9a761301b13bb1cdacb536b799799`（文档同步 PR #239）。**02B.3 代码 merge：** `f3eecc177aaaca978bc82df629de2e4f2c63c6cb`（PR #237）。
- **PR #237 exact-head：** Parser CI [49344280746](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49344280746) SUCCESS；Project Integrity [49344280728](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49344280728) SUCCESS。
- **Main post-merge：** Parser CI [49346014222](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346014222) SUCCESS；Project Integrity [49346968365](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346968365) SUCCESS。
- **文档同步 PR #239：** 已合并至 `ac5a750`；exact-head Project Integrity [49346693357](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346693357) SUCCESS；main post-merge Project Integrity [49346968365](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346968365) SUCCESS。
- **测试：** Python 3.10–3.13 各 658 passed / 2 skipped；TShark 5.0.0 selected IMS/D1-B/LinkType-PCAPNG/IPv4-IPv6 fragment oracle SUCCESS。TCP 10 MiB full/diagnostics、inline/on-demand、100 MiB full、100 MiB paging/export、adversarial interval 与 16k/32k/64k high-cardinality reverse/shuffled 全部通过。
- **100 MiB A/B：** peak RSS 831,776,768 → 830,398,464 bytes（减少 1,378,304 bytes / 0.166%）；elapsed +0.2984%；report bytes delta 0；semantic/count parity true；性能门禁通过。
- **100 MiB paging/export：** 82,578 packets / 66 sessions；analysis 22.142 s；page-query median 5.268 ms；完整导出 1.883 s；peak RSS 560,373,760 bytes。
- **TShark 对照边界：** 独立 TShark 5.0.0 oracle suites 全通过；100 MiB TCP benchmark job 内嵌 TShark binary 不可用，因此不声称 100 MiB 全字段 TShark parity。
- **运行时边界：** 02B.3 只交付 trusted-bootstrap collector/sensor/site registry 与 trust helper 的 fail-closed 授权边界；尚未接入 production `service.py` / NOC。RTP-stop 仍 `not_assessed`。02B.5 才做 exact Dialog/Fork/SDP/MediaLeg runtime wiring，02B.6 才接 NOC Finding。
- **下一唯一工作包：** 02B.4 Trusted Capture Time Provenance，按 [docs/84](docs/84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md) 实施；复用 D2.4 `ClockEvidence`，但不得信任客户端自报 `validity=verified`。Host UTC 与 capture clock calibration 分开认证。
- **产品成熟度：** v0.3.1 local Preview、非生产；KB v1.8.0 / 21 条（13 active、8 planned），active synthetic-only；field-confirmed=0、production-verified=0；D1-A BLOCKED、D1-C NOT_SELECTED。

## 仓库文本完整性与 GitHub 远程工作流

本仓库曾发生企业透明加密导致文档提交后不可读的问题，历史事件与字节级守卫口径见 [docs/22](docs/22_仓库明文与WSL工作纪律.md)。当前会话采用 **GitHub 原生远程工作流**：直接在 GitHub 上创建工作分支、写入 Git 对象、提交并创建 PR，不要求 WSL，也不在 Windows NTFS 本地工作区写仓库文件。

- 所有代码变更先进入独立分支和 PR，不直接写入 main。
- 每个 PR 必须通过 Project Integrity 的 JSON 校验和明文/加密文件守卫，以及 Parser CI 的完整测试、Golden 和基准门禁。
- 合并前后都回读 GitHub 文件、commit 和 Actions 结果；CI 未完成或未通过时不得宣称交付。
- 本地 Windows NTFS 文档写入风险仍然存在；若将来需要本地工作树开发，应先选择安全的明文工作面，不能把本次远程流程解释成关闭或绕过企业加密。

## 2026-12-15 当前执行状态（PR #232 代码与 PR #233 文档均已合并）

- **Live main at final docs sync base：** cd6f64b9b7319bae6279eae0993c7168989e2162。
- **代码 PR #232：** [RTP trust records 与 trust anchor 分离](https://github.com/yqh-core/netparse-ops-lab/pull/232) 已合并。Merge SHA 5ba20af1cd3764309d93181f4366cd6860bcef7c；最终 exact head cf1fe7c5cf9c0299e72bb46443aa44ebc66393af。
- **代码 PR #235：** [平台无关 Secret Source adapter / issuer allowlist](https://github.com/yqh-core/netparse-ops-lab/pull/235) 已合并，Merge SHA 0ac2dff04d91cd13ae1883157d2fbb2be29d1671；exact-head Parser CI 49335132445 / Project Integrity 49335132637 SUCCESS。Python 3.10–3.13 each 640 passed / 2 skipped；TShark 5.0.0、TCP 10/100 MiB、paging/export、A/B、adversarial 与 64k high-cardinality 全部通过。
- **PR #232 exact-head Parser CI：** run [49329432849](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49329432849) SUCCESS；Project Integrity [49329432916](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49329432916) SUCCESS。
- **测试范围：** Python 3.10–3.13 各 633 passed / 2 skipped；TShark 5.0.0 IMS、D1-B、LinkType/PCAPNG、IPv4/IPv6 fragments；TCP 10/100 MiB、paging/export、same-run A/B、adversarial 与 64k high-cardinality 均通过。
- **Main post-merge：** PR #232 代码 merge 的 Project Integrity [49331232088](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49331232088) 与 Parser CI [49331232123](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49331232123) 均 SUCCESS；PR #233 文档 exact-head Project Integrity [49332418635](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49332418635) 和 main post-merge Project Integrity [49332575462](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49332575462) 均 SUCCESS。PR #233 merge SHA 为 cd6f64b9b7319bae6279eae0993c7168989e2162。
- **当前唯一代码工作包：** DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION。02B.1 trust anchor 分离与 02B.2 平台无关 Secret Source / issuer allowlist contract 已合并（PR #235，merge 0ac2dff）；真实 vendor KMS/Vault host adapter 和 workload identity/audit 待部署环境确认。下一步 02B.3 collector identity/continuity attestation，随后 trusted time、exact Dialog/SDP Service wiring 与 NOC fail-closed。RTP-stop 继续 not_assessed。
- **市场/社区增补：** [2026-12-15 failure-domain/operator research](docs/research/dispatch_oss_market_signal_refresh_2026-12-15.md)；[全局故障归因实施基线 docs/81](docs/81_有线调度通信运维故障归因架构与实施基线_2026-12-15.md)。
- **产品成熟度：** v0.3.1 local Preview，非生产；KB v1.8.0 / 21 条（13 active / 8 planned），active synthetic-only；field-confirmed=0、production-verified=0；D1-A field parity BLOCKED、D1-C production decoder NOT_SELECTED。
- **GitHub Issues：** 仓库关闭了 Issues API（create issue 返回 HTTP 410）；本项目使用 docs、PROJECT_STATE、PR 讨论和 conversation handoff 管理工作，不伪造 issue 编号。

**新会话权威入口：** [docs/81 故障归因架构与执行基线](docs/81_有线调度通信运维故障归因架构与实施基线_2026-12-15.md)；[docs/82 02B.2 Secret Source 合同](docs/82_02B.2平台无关SecretSource适配器与IssuerAllowlist实施合同_2026-12-15.md)；[2026-12-15 OSS/运营问题研究](docs/research/dispatch_oss_market_signal_refresh_2026-12-15.md)；[PROJECT_STATE.json](PROJECT_STATE.json)；[02B.2 接续纪要](docs/conversations/2026-12-15_02B2_SecretSourceAllowlist实施与接续纪要.md)。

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

