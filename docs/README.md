## 2026-12-18 晚间研发续接（main `08278fa`）

- [开源工具对标补充](research/dispatch_operator_workflow_refresh_2026-12-18.md)：Wireshark/TShark、HOMER 11、VoIPmonitor、Arkime 能力边界与本地优先取舍。
- [KB-A2 基线](98_KB-A2_知识规则证据追溯与测试覆盖基线_2026-12-18.md)：14 active / 59 synthetic cases；16 per-rule coverage gaps 尚未关闭。
- [Windows Preview 使用指南](../work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md)。
- PR #309 文档/状态同步已合并；Project Integrity #50262265394 SUCCESS。

## 2026-12-18 · KB-A2 追溯基线已合并（PR #308 / main 全绿）

- [KB-A2 规则证据追溯与测试覆盖基线](98_KB-A2_知识规则证据追溯与测试覆盖基线_2026-12-18.md)：22 条规则（14 active / 8 planned），14 条 active 建立 59 个 synthetic source-case 引用；五类测试在规则集合级齐备，仍有 16 个逐规则类别缺口。
- [PR #308 合并与完整验收](https://github.com/yqh-core/netparse-ops-lab/pull/308)：合并提交 `2aae33c9ac9e1bd8ca3304d20d60b75a21d078c4`；exact-head Parser CI #50260010107 / Project Integrity #50260010120 SUCCESS；main post-merge Parser CI #50261009670 / Project Integrity #50261009642 SUCCESS。
- [KB-A2 PostMerge 接续纪要](conversations/2026-12-18_KB-A2_PostMerge与下一阶段接续纪要.md)：记录准确主线、性能对照、使用方式和下一工作包。
- [Windows 有线调度 Preview 快速上手](../work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md)：下载 main ZIP 后以 PowerShell 启动；旧 v0.3.1 release ZIP 仅为历史快照。
- 证据边界：active 规则均 synthetic_regression_only；现场确认 0，生产验证 0。


## 历史状态快照（2026-12-18 · PR #308 合并前；当前状态见最上方）

- **当前 main HEAD：** `751f482d6a1c1b1b9f82feeee6581b2d1dd4f22f`（PR #306 KB-A1 split）。
- **PR #297：** Finding/Evidence 每抓包输出预算、稳定排序、发现/输出/遗漏统计和独立批次预算已合并；精确 head Parser CI / Project Integrity 均 SUCCESS。
- **PR #298：** SIP 生命周期 call-group/Dialog/event 截断原因与中英文不完整预览提示已合并；精确 head与合并后 main 的 Parser CI / Project Integrity 均 SUCCESS。
- **PR #299：** Provider 签名信封、签名值、host key 不进入 API 报告/SQLite report-store JSON export；provider 异常保持 not_assessed，私有哨兵不进入 response/export/logs。精确 head Parser CI / Project Integrity 均 SUCCESS。
- **PR #299 main post-merge：** Project Integrity [50240346387](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346387) 与 Parser CI [50240346375](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346375) 均 SUCCESS（Python 3.10–3.13、TShark 5.0.0、10/100 MiB、分页/导出、A/B、adversarial 与高基数 interval）。
- **PR #300：** 已于 2026-12-18 合并，Project Integrity #50241569155 SUCCESS；同步了 02B.7 关闭状态和接续文档。
- **02B.7：** 已于 2026-12-18 CLOSED；隐私、语义 parity、Finding/Evidence/UI 截断和资源门禁均通过。
- **KB-A0：** 21 条规则的 runtime matcher、函数、代表性测试及追溯缺口已盘点，见 [KB-A0 审计](94_KB-A0_21条知识规则运行时与测试证据审计_2026-12-18.md)；[KB-A1 SCTP/Diameter 故障域分离](97_KB-A1_SCTP重组与Diameter事务故障域分离_2026-12-18.md)。
- **UX-02A（PR #302 merged）：** 通信面板支持按帧号/范围、SIP method、生命周期状态定位通话组；匹配/总数/显示数、空结果/清除、120ms debounce、双语窄屏；过滤先于每 capture 50 组 cap；不索引 Call-ID/URI/号码/tag，不改变 API/export/parser。精确提交 Parser CI 与 Project Integrity 均 SUCCESS，10/100 MiB 与 TShark/分页/A-B/adversarial/high-cardinality 门禁通过。PR #302 merge-main Parser CI #50244307602 和 Project Integrity #50244307574 均 SUCCESS。PR #303 exact-head Parser CI #50244626108 / Project Integrity #50244626144 均 SUCCESS；PR #303 merge-main Project Integrity #50245712575 SUCCESS。PR #303 merge-main Parser CI #50245712597 SUCCESS，包含 Python 3.10–3.13、TShark 5.0.0 与完整 TCP 基准。PR #304 exact-head Project Integrity #50246269901 和 merge-main Project Integrity #50246362786 均 SUCCESS。详见 [UX-02A](96_UX-02A_隐私安全通话组定位与筛选_2026-12-18.md)。
- **用户快速上手：** [Windows 有线调度 Preview 快速指南](../work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md)，已新增 UX-02A 通话组定位步骤。
- **竞品研究：** [2026-12-18 开源工具/运维工作流增补](research/dispatch_operator_workflow_refresh_2026-12-18.md)；[KB-A0 审计](94_KB-A0_21条知识规则运行时与测试证据审计_2026-12-18.md)；[KB-A0 接续纪要](conversations/2026-12-18_KB-A0审计与通话中心UX接续纪要.md)；[UX-02A 最新接续纪要](conversations/2026-12-18_UX02A通话组定位筛选实施与接续纪要.md)。
- **KB-A1（PR #306 merged / CLOSED）：** 将 SCTP DATA 重组与 Diameter message/transaction 故障域拆开；catalog v1.9.0，22 rules（14 active / 8 planned）。所有 active 仍 synthetic-only；field-confirmed=0、production-verified=0。新增“承载与重组”筛选，Diameter finding 不再继承 SCTP reassembly 规则。Exact-head Parser CI #50249637942 / Project Integrity #50249637938，以及 merge-main Parser CI #50251048237 / Project Integrity #50251046945 均 SUCCESS。
- **下一工作包：** KB-A2，补齐 14 条 active 规则的 test_case_ids/source-case traceability 与正例、反例、unknown/partial/wrong-direction 回归。
- **成熟度：** v0.3.1 local Preview/non-production。

---

## 历史快照（2026-12-18 较早状态：PR #285 已合并）

- **main HEAD：** `900639eadf5a859800470760dc6f8e8c23ecfc7a`（PR #285）。
- **PR #285：** [未唯一关联 SDP 媒体合同的原因展示](https://github.com/yqh-core/netparse-ops-lab/pull/285) 已合并；保留 UNKNOWN，按稳定原因码显示歧义/范围/身份/协商/生命周期/证据不足，支持 Offer/Answer 帧定位，最多展示 20 条，不使用地址/端口/时间近似回退。
- **精确 HEAD 验证：** Parser CI [50217408535](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50217408535) SUCCESS（Python 3.10–3.13、TShark 5.0.0、10/100 MiB、分页/完整导出、base 对照、恶意区间和高基数逆序/乱序基准）；Project Integrity [50217408563](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50217408563) SUCCESS。
- **PR #283：** 已关闭，由 #285 rebase 替代。PR #277 main post-merge Parser CI 与 Project Integrity 均 SUCCESS。
- **唯一工程 P0：** 02B.7 未关闭。剩余重点：report-store/分页/流式 JSON 导出的异常与 traceback 隐私边界；Provider records/logs/report/export 敏感字段负向测试；Service/API/JSON/UI 的 UNKNOWN、CANDIDATE、not_assessed、歧义和 scope 语义一致性；集成资源上限及最终 DoD。
- **阶段顺序：** 02B.7 全 DoD → docs/91 KB-A0～A4 → 通话中心 UX 后续阶段。
- **成熟度边界：** v0.3.1 仍是旧 TCP local Preview / non-production；KB 21 条（13 active / 8 planned），active synthetic-only；field-confirmed=0、production-verified=0。
- **本轮接续纪要：** [PR #285 合并与 02B.7 后续收尾](conversations/2026-12-18_02B7_PR285合并与隐私一致性收尾接续纪要.md)。

---

## 2026-12-17 最新状态：PR #266 已合并；PR #267 TCP 会话分页验收中

- **main HEAD：** `bf711d12955503d7b6a69286ffb22802b1b83109`（PR #266 合并）；#266 精确 head 的 Parser CI / Project Integrity 均 SUCCESS。
- **最新 UX 实施：** PR [#267](https://github.com/yqh-core/netparse-ops-lab/pull/267) 为 TCP 会话卡片增加每页 50 条分页，只渲染当前页描述对象，保留原始会话引用及完整分析/Finding/Evidence/JSON export。
- **PR #267 当前 head：** `04a65d945f882e01d0927c6b162aa6a146587921`；Parser CI / Project Integrity 待精确 head 终态确认。
- **已合并 UX：** 键盘可达的 PCAP 文件选择器、报文与 Finding 空筛选恢复、<=420px 窄屏布局；分页属于展示层，不修改协议/证据语义。
- **唯一工程 P0：** 02B.7 仍未关闭：logs/tracebacks/provider-record/report-export privacy parity、Finding/Evidence/report/UI cardinality resource caps、Service/API/export/UI unknown/ambiguity/scope parity 和最终 DoD。
- **阶段顺序：** PR #267 双门禁 → main post-merge → 02B.7 全 DoD → docs/91 KB-A0～A4 → full UX-02 → UX-03/04。
- **成熟度：** v0.3.1 local Preview / non-production；KB 21 条（13 active / 8 planned），active synthetic-only；field-confirmed=0、production-verified=0。
- **本轮资料：** [docs/93](docs/93_TCP会话列表分页与大抓包交互性能优化_2026-12-17.md)；[实施交接](docs/conversations/2026-12-17_TCP会话列表分页实施与接续纪要.md)；[UX #267](https://github.com/yqh-core/netparse-ops-lab/pull/267)。

---

---
---

---

# NetParse Ops Lab · 文档与项目入口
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

## 新会话恢复顺序

1. 先实时核对 main、open PR、PR exact-head Actions 与 main post-merge Actions。
2. 阅读 PROJECT_STATE.json、docs/79、docs/78、docs/77，再读 docs/70–71。
3. 阅读最新 docs/conversations handoff，确认唯一当前工作包和未完成项。
4. 从 live main 读取源文件和 tests 的最新 blob SHA 后再开始单个代码切片。

## 2026-12-13 D2.5-A2 实施与会话接续

- [D2.5-A2 UDP adapter 实施与 A3 接续纪要](conversations/2026-12-13_D2.5-A2_UDP-Datagram-Finding与A3接续纪要.md)：PR #197 head、实现边界、回归/性能门禁和下一步。
- [docs/70](70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md) 与 [docs/71](71_D2.5-A0代码盘点_TCP首切片与市场证据_2026-12-13.md) 已补充 A2 当前状态。

## 2026-12-13 B3-4 合并与 D2.5-A 接续

- [docs/70 · D2.5-A UDP/TCP/SCTP Findings](70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md)：统一 Finding 合同、三种承载协议分开的故障范围、误判禁区、测试矩阵和工具整合边界。
- [B3-4 合并与 D2.5-A 接续纪要](conversations/2026-12-13_B3-4合并与D2.5-A承载层计划接续纪要.md)：PR #188、merge SHA、精确 head 与 post-merge Actions、下一工作包和新会话入口。
- [PR #188](https://github.com/yqh-core/netparse-ops-lab/pull/188)：ClockEvidence-gated RTCP SR/RR report-block cross-observation candidates，已合并。

## D2.4 观察点/时钟证据合同入口

- [docs/50 D2.4 Multi-Observation / Clock Evidence](50_D2.4_Multi_Observation与Clock_Evidence设计与实施计划.md)
- [docs/51 D2.4.2 Independent Observation Timeline](51_D2.4.2_Independent_Observation_Timeline_实施设计.md)
- [docs/52 D2.4.3 Evidence-bound Cross-observation Correlation](52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md)

## 当前工作入口

- [PR #188 B3-4 RTCP cross-observation correlation（已合并）](https://github.com/yqh-core/netparse-ops-lab/pull/188)
- [docs/70 D2.5-A UDP/TCP/SCTP Findings 执行合同](70_D2.5-A承载层UDP_TCP_SCTP故障分析与验收计划_2026-12-13.md)
- [docs/71 D2.5-A0 live-main 代码盘点、市场证据与 A1 TCP 首切片](71_D2.5-A0代码盘点_TCP首切片与市场证据_2026-12-13.md)
- [本轮 B3-4 合并与 D2.5-A 接续纪要](conversations/2026-12-13_B3-4合并与D2.5-A承载层计划接续纪要.md)

- [docs/67 架构复核与协议工作包执行基线](67_有线调度通信运维架构复核与协议工作包执行基线_2026-12-13.md)
- [2026-12-13 架构复核与 PR #166 合并交接](conversations/2026-12-13_架构复核与PR166合并接续纪要.md)

- [docs/66 故障包统一分析闭环与协议实施计划](66_有线调度故障包统一分析闭环与协议实施计划_2026-12-13.md)
- [docs/65 有线调度协议分析包与故障知识库扩展合同](65_有线调度协议分析包与故障知识库扩展合同_2026-12-13.md)
- [B3-3 PR #166 RTCP unknown types / report-block offsets（已合并）](https://github.com/yqh-core/netparse-ops-lab/pull/166)
- [PR #170 D2.4 复用与市场研究同步（已合并）](https://github.com/yqh-core/netparse-ops-lab/pull/170)
- [PR #172 当前 main 状态与下一工作包同步（已合并）](https://github.com/yqh-core/netparse-ops-lab/pull/172)
- [PR #175 架构审查与项目结构复核（已合并）](https://github.com/yqh-core/netparse-ops-lab/pull/175)
- [B3-3 最新交接纪要](conversations/2026-12-13_PR162_PR165_PR166_B3-3交接纪要.md)
- [2026-12-13 开源社区与 VoIP 运维研究](research/dispatch_oss_operator_signal_refresh_2026-12-13.md)
- [长期研发总控台](11_长期研发总控台.md)
- [开发架构与模块边界](12_开发架构与模块边界.md)
- [研发工作流与每次会话 GitHub 同步协议](13_研发工作流与每次会话 GitHub 同步协议.md)
- [成熟项目研究、竞品对标与能力整合方法](14_成熟项目研究与竞品对标方法.md)
- [新会话启动指令](15_新会话启动指令.md)

## 新接手者建议阅读顺序

1. [项目定位与长期目标](01_项目定位与长期目标.md)：产品要解决什么问题，L1/L2/L3 分层和长期目标。
2. [全生命周期管理](02_全生命周期管理.md)：研究、设计、实现、测试、发布、运维与退役规则。
3. [工作方法与工程约定](03_工作方法与工程约定.md)：字段契约、oracle、差异分类、证据和质量门槛。
4. [决策记录 ADR](04_决策记录.md)：为什么采用当前架构，哪些决定不能随意推翻。
5. [版本演进与验收记录](05_版本演进与验收记录.md)：每个版本做了什么、测试与差异结果、保留了什么限制。
6. [对话纪要](06_对话纪要.md)：主线讨论的浓缩纪要；不是原始逐字聊天记录。
7. [路线图](07_路线图.md)：TCP 深度路线与协议扩展顺序。
8. [已知问题与修复建议](08_已知问题与修复建议.md)：未关闭缺陷和下一版本修复约束。
9. [历史资料与制品追溯索引](09_历史资料与制品追溯索引.md)：已有/缺失版本包、研究文件、对话导出和历史截图。
10. [需求讨论与决策追溯](10_需求讨论与决策追溯.md)：用户原始目标如何演进为当前需求和决策。
11. [长期研发总控台](11_长期研发总控台.md)：当前基线、工作包、退出标准和下一项可执行任务。
12. [有线调度通信运维全局架构与协议执行计划](48_有线调度通信运维全局架构与协议执行计划.md)：端到端协议流程、协议分析对象、故障知识规则、工具对标和阶段顺序。
13. [本轮主线校正与协议精细化执行计划（63）](63_有线调度通信运维主线校正与RTP停止证据执行计划_2026-12-13.md)：真实代码状态、端到端协议矩阵、故障排查顺序、风险成熟度和后续工作包。


## 历史执行顺序（2026-12-11；已由 2026-12-12 B2 主线更新）

**当时工作包（历史）：DISPATCH-IMS-D2.4 Multi-observation / clock model。** 当前已推进至 D2.4.3-B2。

- D2.3 CaptureObservation 和 D2.3.1 timestamp validity / scope isolation 已合并 main。
- PR #72 exact-head Parser CI 48766432094、Project Integrity 48766432111 成功；main post-merge Parser CI 48817512161 与 Project Integrity 48817512088 均成功。
- PR #74 exact-head Parser CI 48820776827 与 Project Integrity 48820776685 全通过；A/B RSS -1,302,528 B，elapsed +0.2177%，report delta 0，parity true。
- 接续：D2.4 多观察点 namespace/clock model → D2.5 UDP/TCP/SCTP Finding → SIP/SDP/RTP/RTCP 生命周期诊断和 KB → D6 工作台/报告。
- D1-A 授权现场 PCAP parity 仍 BLOCKED；D1-C 生产 decoder NOT_SELECTED；12 条 active KB 规则仍 synthetic-only。
- 真实内部互拨案例 PR #75 已逐帧人工定位并合并，状态 CASE_FRAME_PINNED_MANUAL_PARSE；未通过 TShark 5.0.0 field/value/offset oracle，未完成设备配置核验，不作为 FIELD_CONFIRMED 规则。

新会话先读 PROJECT_STATE.json、docs/48、docs/49、docs/11、docs/13 和最新 conversation memo，再实时读取 GitHub main、开放 PR 与 exact-head Actions。用户只需说“按 GitHub 的项目计划和工作方法进行推进”。

## 目录职责

| 路径 | 内容 |
|---|---|
| src/ | 按重要版本保留源码快照；当前主线 v0.3.1 |
| releases/ | 不可变发布包、SHA256SUMS |
| docs/research/ | 原始调研、评审稿和研究登记资料 |
| docs/teaching/ | 教材、讲义、教学抓包、hexdump 与 RCA |
| docs/blueprint/ | 蓝图页面源码与配套资源；线上 V9 对应关系见 docs/09 |
| docs/conversations/ | 原始聊天导出入口；导入规范见本目录 README |
| tools/i18n/ | 双语术语库与 CSV |
| scripts/ | 发布包完整性、解压、测试和对拍验收 |

## 归档纪律

- 原始文件、搜索文本提取、整理纪要和分析结论必须区分；文本提取不替代原始 DOCX/XLSX/PCAP/ZIP。
- 发布包不可原位修改；修复发布到新版本，保存 SHA-256。
- 每个里程碑同步代码、测试、Golden、CHANGELOG、版本记录、决策、对话纪要和验收结果。
- 每个研发里程碑按一次可审查 commit + annotated tag 管理；归档文档提交不冒充产品版本。
- 不编造原始聊天记录，不将单点抓包推断升级为根因，不把候选引擎提前写成已选生产引擎。


## 12. 项目架构与长期运行机制
12. [开发架构与模块边界](12_开发架构与模块边界.md)：当前真实代码分层、数据契约、依赖方向与后续扩展边界。
13. [研发工作流与每次会话 GitHub 同步协议](13_研发工作流与每次会话 GitHub 同步协议.md)：强制会话开始/结束流程、状态机和 commit/tag 规则。
14. [成熟项目研究、竞品对标与能力整合方法](14_成熟项目研究与竞品对标方法.md)：外部源码和证据研究如何转成工程差距。
15. [新会话启动指令](15_新会话启动指令.md)：只需说“按 GitHub 的项目计划和工作方法进行推进”。
16. [安全与语料隐私治理](16_安全与语料隐私治理.md)：真实 PCAP 授权、脱敏、本地目录和解析器安全。

- [直接竞品源码审查与新增 PCAP 工作流线索](research/competitor_source_audit_2026-11-30.md)：PcapAnalyzer 的 TShark 流式解析、TCP 会话聚合和测试结构源码核验；新增脱敏线索单独记录，不直接变成 TCP 需求。

## 2026-12-11 全局需求收敛与下一阶段计划

- [有线调度通信运维全局需求收敛与下一阶段执行计划](46_有线调度通信运维全局需求收敛与下一阶段执行计划.md)：统一端到端协议流程、常见故障、知识库/风险模型、成熟工具分工、D2.3 当前分支风险和后续唯一执行顺序。
- [全局需求架构复核与 D2.3 执行交接](conversations/2026-12-11_全局需求架构复核与D2.3执行交接.md)：全局架构、D2.3 clean-base 移植和历史 CI 交接。
- [D2.3 验收状态、时间戳有效性缺口与后续工作包](47_D2.3验收状态、时间戳有效性缺口与后续工作包.md)：PR #66 合并验收、SPB 无时间戳语义风险和唯一下一工作包。
- [D2.3 合并验收与时间戳有效性复核交接](conversations/2026-12-11_D2.3合并验收与时间戳有效性复核交接.md)：记录 PR #66 精确 CI、main post-merge 状态、SPB 下游时间分析缺口与 D2.3.1 验收步骤。
- [D2.3.1 时间戳有效性实现与 PR #71 验收交接](conversations/2026-12-11_D2.3.1时间戳有效性实现与PR71验收交接.md)：记录实现范围、精确 HEAD、Python/Project Integrity 结果、尚未完成的 TShark/TCP 性能门禁和下一步。

## 项目状态
以仓库根目录 PROJECT_STATE.json 为机器可读状态，以 docs/11_长期研发总控台.md 为详细计划。每次会话的输出与基线更新遵循 docs/13。


17. [GitHub Actions 启动故障排查记录](17_GitHub_Actions启动故障排查记录.md)：run/job ID、步骤与日志接口证据、可证明边界和下一步人工检查点。
18. [TCP 字段 Schema v1 设计与映射](18_TCP字段Schema_v1设计与映射.md)：稳定 field_id、wire/session/derived 分层、运行时映射和验收记录。


19. [IANA TCP Option Kind Registry Snapshot](../work/NetParse-Ops-Lab/docs/TCP_OPTION_REGISTRY_2026-11-12.json)：2026-11-12 IANA 注册表快照，覆盖 0–255 全部 Kind、状态和长度规则；发布前需刷新。

20. [原 TCP 常见问题设想（已被新策略取代）](19_TCP常见问题排查与知识库产品原则.md)：仅作为历史假设，不是已验证需求。


21. [市场调研驱动的数通工具整合原则](20_市场调研驱动的数通工具整合原则.md)：需求证据分类、成熟开源工具复用原则和当前工作流程。
22. [市场问题与开源工具证据摘录](research/market_signal_evidence_2026-11-30.md)：首轮社区/GitHub 用户问题和产品能力证据，明确证据等级与限制。
23. [TCP 工具市场问题与竞品源码审计](research/tcp_tool_competitor_audit_2026-11-30.md)：TCP 用户问题、竞品源码/测试核验、当前实现差距和下一步 POC。

- [TCP-SCALE-POC-01 可复现基准工具与运行规程](../work/NetParse-Ops-Lab/docs/TCP_SCALE_POC_01.md)：合成 PCAP 生成器、Python/TShark 流式入口对照、运行命令与验收边界。

- [数通协议工具市场驱动整合方法论](21_数通协议工具市场驱动整合方法论.md)：七阶段闭环，从真实用户问题、成熟工具源码核验、最小集成缺口到确定性样本、性能验收和 GitHub 接续。

- [仓库明文与 WSL 工作纪律](22_仓库明文与WSL工作纪律.md)：企业透明加密导致仓库密文的事件记录、D1–D6 硬性纪律、明文守卫判定口径与历史密文恢复来源。


## TCP 当前专项入口（2026-11-30 更新）

- [TCP 规模 POC 与资源数据](../work/NetParse-Ops-Lab/docs/TCP_SCALE_POC_01.md)：10/100 MiB 计数 parity、500 MiB Python MemoryError 与本机 RSS 结果。
- [TCP 发现级对照](../work/NetParse-Ops-Lab/docs/TCP_FINDING_PARITY.md)：1,667 条连接的 hard/soft/blind 比较、重复 ACK 规则纠偏和逐帧证据要求。
- [TCP 市场与竞品生命周期审计](research/tcp_tool_competitor_audit_2026-11-30.md)：PcapPlusPlus FIN 后延迟清理、乱序缓存上限与 GoPacket 长时内存案例。
- 新会话从 PROJECT_STATE.json、docs/11 和有线调度执行基线开始；TCP/PCAP 能力作为共享底座，当前业务主线为有线调度 IMS 端到端流程，协议扩展仍受现场证据与成熟工具整合门禁约束。

- [TCP 语义对照纠偏与证据工具增强会话纪要](conversations/2026-11-30_TCP语义对照纠偏与证据工具增强.md)：记录本轮 RFC 规则修正、现场差异归因要求、测试边界和新会话接续顺序。

- [TCP SACK scoreboard 与 RST 迟到包回归推进纪要](conversations/2026-12-01_TCP_SACK与FIN重组回归推进.md)：当前 rebased 分支、RFC 规则、SACK 状态边界、测试清单和新会话接续步骤。
- [TCP diagnostics-only 与惰性 PCAP 读取推进纪要](conversations/2026-12-01_TCP诊断模式与惰性抓包读取推进.md)：模式兼容边界、PCAP/PCAPNG iterator、内存收益边界、测试与下一 POC。

- [TCP 逐帧 ACK 归因与重组模式复核纪要](conversations/2026-12-01_TCP逐帧ACK归因与重组模式复核.md)：记录新逐帧状态机证据、同帧对拍类别、内存边界和现有 API/CLI/UI 重组消费者合同。

- [TCP diagnostics-only 与惰性抓包读取推进纪要](conversations/2026-12-01_TCP诊断模式与惰性抓包读取推进.md)：PR #6 的序列几何诊断、惰性 PCAP/PCAPNG 读取、CI 失败修正、内存边界与下一阶段验收。

- [TCP FIN 文件顺序与序列空间诊断证据](research/market_signal_evidence_2026-11-30.md)；当前实现与验收状态见 [FIN 诊断推进纪要](conversations/2026-12-01_TCP_FIN文件顺序与序列空间诊断推进.md)。

- [TCP 全量与轻量诊断模式基准推进](conversations/2026-12-01_TCP全量与轻量诊断模式基准推进.md)：PR #9 基准方法、CI 验证、RSS/耗时/报告大小指标和下一步有界管线工作。
- [TCP 抓包分析架构模式与本项目取舍](research/tcp_packet_analysis_architecture_patterns_2026-12-01.md)：对标 Wireshark、Zeek、PcapPlusPlus、GoPacket、Arkime 与 Suricata，记录按需详情、资源边界及可复用协议工具方法论。
- [TCP 按需报文详情与架构对标推进纪要](conversations/2026-12-01_TCP按需报文详情与架构对标推进.md)：PR #11 的实现边界、竞品证据、CI 状态、尚未解决的资源问题和新会话接续顺序。

- [TCP batch API 报告压缩与报文分页推进纪要](conversations/2026-12-01_TCP批量报告压缩与报文分页.md)：PR #12 的真实 API 基准、多点关联签名压缩、200 行分页、CI 和下一阶段 TCP 数据合同/资源边界。

- [File-backed capture ingress 竞品审查](research/file_backed_capture_ingestion_competitor_review_2026-12-02.md)：GoPacket、PcapPlusPlus、Wireshark 的 reader/缓冲区所有权/重组资源边界对照，以及 NetParse 本轮输入路径改造范围和验收门禁。
- [TCP file-backed upload ingress 推进纪要](conversations/2026-12-02_TCP_file_backed_upload_ingress_and_competitor_review.md)：记录 main 基线、feature branch、改动文件、提交、竞品证据、CI pending 状态和下一会话具体接续步骤。

- [TCP file-backed ingress PR #13 最终验收与资源收益](conversations/2026-12-02_TCP_file_backed_upload_ingress_and_competitor_review.md)：合并 SHA、Python/TShark Golden/Project Integrity、10/100 MiB 实测、单次 SHA 纠偏和下一 P0 对象生命周期/服务端分页门禁。


- [TCP Session Facts 架构对标与 P0-A 决策](research/tcp_session_facts_architecture_review_2026-12-02.md)：Arkime/TShark/GoPacket/PcapPlusPlus 的数据访问、buffer ownership 与 TCP 重组生命周期对照。
- [TCP P0-A SessionPacketFact 与 GitHub 远程研发交接](conversations/2026-12-02_TCP_on_demand_session_facts_and_github_remote_workflow.md)：PR #14 当前代码、语义约束、CI 门禁、远程 GitHub 工作流和下一 P0。


- [TCP 服务端分页架构对标与验收](research/tcp_server_side_paging_architecture_review_2026-12-02.md)：Arkime/TShark/Termshark 与 SQLite/JSONL 对比，API 合同、存储边界、部署限制和验收门禁。
- [TCP P0-B 服务端分页实施交接](conversations/2026-12-02_TCP_server_side_paging_implementation.md)：PR #14 已合并基线、当前分支、已实现文件、验收与下一步。


- [TCP 资源预算与生命周期竞品复核](research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md)：当前 Full/Diagnostics-only 状态对象盘点、Linux/GoPacket/PcapPlusPlus/Wireshark/Arkime 对照、逆序区间复杂度风险、TCP-RESOURCE-01 预算/不完整证据及验收。


- [TCP 资源治理对抗区间基准](research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md)：固定 seed 的 reverse-disjoint/random/sparse/overlap benchmark 与语义冻结测试；当前只量测，不提前引入替代索引。


- [TCP-RESOURCE-01 对抗区间基准](research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md)：P0-B 已 merge；P0-C 当前 benchmark、semantic tests、竞品证据、CI 与接手顺序。

- [TCP 现场排障工作流与风险定位产品要求](22_现场排障工作流与风险定位产品要求.md)：多文件/多观察点输入、协议/场景聚焦、风险分级、证据链、节点定位边界和安全归档输入验收。
- [2026-12-03 TCP 资源基准与产品工作流交接](conversations/2026-12-03_TCP_resource_benchmark_and_product_workflow_handoff.md)：PR #16 exact-head CI、16k/32k/64k benchmark、竞品源码复核、下一 TCP budget implementation 和产品需求状态。
- [TCP 现场排障工作流与风险定位产品要求](22_现场排障工作流与风险定位产品要求.md)：多文件/多观察点输入、协议/场景聚焦、风险分级、证据链、节点定位边界和安全归档输入验收。
- [2026-12-03 TCP 资源基准与产品工作流交接](conversations/2026-12-03_TCP_resource_benchmark_and_product_workflow_handoff.md)：PR #16 exact-head CI、16k/32k/64k benchmark、竞品源码复核、下一 TCP budget implementation 和产品需求状态。

- [TCP-RESOURCE-02 bounded reassembly implementation handoff](conversations/2026-12-03_TCP_resource_budget_implementation.md)：per-flow/analysis/batch budget owner、limit-event schema、incomplete evidence、自动化测试和 100 MiB 复验门禁。

- [TCP-RESOURCE-02 final acceptance and TCP-LIFECYCLE-01 handoff](conversations/2026-12-03_TCP_resource_budget_implementation.md)：PR #17 合并 SHA、四版本 CI、100 MiB A/B、分页导出、高基数区间结果、剩余边界和下一工作包。


- [TCP-LIFECYCLE-01 offline EOF and TShark timeout implementation](conversations/2026-12-03_TCP_lifecycle_offline_eof_and_tshark_timeout.md)：离线 EOF 与 FIN/RST 的证据状态、竞品 lifecycle 语义、TShark timeout、A/B additive metadata 合同及验收门禁。

- [TCP-LIFECYCLE-01 first accepted slice and remaining cleanup/soak](conversations/2026-12-03_TCP_lifecycle_offline_eof_and_tshark_timeout.md)：PR #19 merge SHA、四版本 CI、100 MiB A/B 和服务端分页/导出结果，明确区分已交付与仍未完成的生命周期工作。


## 有线调度通信运维方向（2026-12-10）

- [有线调度 IMS 通信运维需求与协议清单](23_有线调度IMS通信运维需求与协议清单.md)：注册、呼叫、媒体、挂断候选流程和协议承载。
- [有线调度通信运维工具目标架构](24_有线调度通信运维工具目标架构.md)：协议适配器、业务关联、通话生命周期、证据模型和简洁 UI 的目标结构。
- [有线调度 IMS 市场与开源项目审计](research/ims_dispatch_open_source_market_audit_2026-12-10.md)：sngrep、HOMER、Asterisk、Kamailio 等公开用户问题和成熟能力边界。
- [有线调度完整通话抓包交接模板](25_有线调度完整通话抓包交接模板.md)：完整 PCAP/PCAPNG 的采集范围、观察点、脱敏和交付说明。
- [2026-12-10 有线调度 IMS 架构规划纪要](conversations/2026-12-10_有线调度IMS通信运维架构规划与市场调研.md)：当前范围调整、GitHub 基线、未完成 TCP 事项和下一步接续指令。


- [有线调度真实现场 PCAP 复盘报告](research/ims_dispatch_field_capture_analysis_2026-12-10.md)：SLL2 双接口、REGISTER/SIP Dialog/SDP/RTP/RTCP、Diameter Cx/Sh 的现场证据与 D1–D5 工作包。
- [2026-12-10 有线调度 PCAP 复盘纪要](conversations/2026-12-10_有线调度真实PCAP复盘与实施路线更新.md)：本轮结果、纠偏、隐私边界与下一会话入口。
- [有线调度通信运维总体架构与端到端流程](26_有线调度通信运维总体架构与端到端流程.md)：L0–L7 结构、DispatchCall 证据对象、协议关联和代码渐进拆分。
- [通信运维故障知识库与风险诊断规范](27_通信运维故障知识库与风险诊断规范.md)：逐协议故障目录、规则 schema、风险/置信度/抓包完整度及验证状态。
- [有线调度协议分析矩阵与验收计划](28_有线调度协议分析矩阵与验收计划.md)：现场协议矩阵、SIP/SDP/RTP/RTCP 精细化要求及 D1–D5 退出条件。
- [2026-12-10 架构、知识库与协议矩阵会话纪要](conversations/2026-12-10_通信运维架构知识库与协议矩阵推进.md)：PR #23 exact-head 结果、D1 剩余事项和新会话接续入口。
- [IMS 解码 POC 与数据合同](29_有线调度IMS解码POC与数据合同.md)：PR #23 解码器模块、报告字段、数据合同、隐私/性能边界与代码验收记录。
- [有线调度协议精细分析与故障知识库执行计划](30_有线调度协议精细分析与故障知识库执行计划.md)：SIP 阶段、SDP revision、RTP/RTCP、SCTP/Diameter 的细化事项、故障规则与实施门禁。
- [有线调度运维分析工作流与首批故障规则](31_有线调度运维分析工作流与首批故障规则.md)：普通运维人员的分析入口、症状流程和首批可回归故障规则。
- [IMS 开源工具与真实问题市场更新](research/ims_dispatch_open_source_market_update_2026-12-10.md)：Asterisk/SIP/媒体问题、sngrep/HOMER/VoIPmonitor 的近期能力与证据边界。
- [SIP 生命周期状态机与界面证据推进纪要](conversations/2026-12-10_有线调度SIP生命周期状态机与界面证据推进.md)：PR #23 中 SIP fork/RSeq/PRACK、Session Timer、491 glare、SDP/RTP/RTCP 规则实现记录。
- [主架构合并与 PR #23 分支收敛交接](conversations/2026-12-10_主架构合并与PR23分支收敛交接.md)：PR #26 merge SHA、PR #23 dirty 原因、POC 文档重命名及干净代码 PR 重建步骤。
- [IMS 解码 POC 干净分支重建进度](conversations/2026-12-10_IMS解码POC干净分支重建进度交接.md)：PR #30 代码迁移、后续 SLL2 元数据增量、截断测试夹具修复和当前 exact-head CI 状态。

- [有线调度通信运维架构复核与下一阶段执行基线](32_有线调度通信运维架构复核与下一阶段执行基线.md)：在 docs/26–31 基础上增量复核共享底座、业务 Profile、端到端链路、逐协议故障边界、成熟工具取舍和 D1–D5 执行门禁。
- [有线调度通信运维架构优化审查与执行路线](34_有线调度通信运维架构优化审查与执行路线.md)：复核 PR #30 合并后的真实状态，细化 SIP/SDP/RTP/RTCP 分析边界，更新工具对标、知识库治理、渐进模块化和 D1–D6 实施门禁。
- [2026-12-10 有线调度运维架构优化审查与 GitHub 同步纪要](conversations/2026-12-10_有线调度运维架构优化审查与GitHub同步.md)：记录本轮状态核对、文件同步、开源对标证据、未完成事项和下一会话唯一主任务。
- [2026-12-10 有线调度通信运维架构复核与计划同步](conversations/2026-12-10_有线调度通信运维架构复核与计划同步.md)：本轮 main/PR/Actions 读回状态、已完成事项、未完成验收和唯一下一主任务。
- [有线调度运维现场排障工作流补充研究](research/ims_dispatch_operator_workflow_research_2026-12-10.md)：基于 VoIPmonitor、LiveKit 官方排障手册补足采集点质量门、SIP/SDP/RTP 分层排查和实际故障模式。

- [IMS 成熟工具语义对照（D1-B）](research/ims_dispatch_mature_tool_semantics_2026-12-10.md)：核验 TShark、sngrep、HOMER、VoIPmonitor、SIPp 的版本、职责、许可与最小整合缺口。
- [Decoder Adapter 候选评估 ADR-36](36_Decoder_Adapter候选评估与集成决策ADR.md)：生产引擎保持 NOT_SELECTED，记录外部 TShark CLI 条件候选和许可/部署/资源门禁。


## 2026-12-10 最新架构增量与会话接续

- [有线调度 IMS 端到端分析实施计划与架构更新](37_有线调度IMS端到端分析实施计划与架构更新.md)：基于 PR #39 最新代码，明确采集质量门、承载与 SIP/SDP/RTP/RTCP 生命周期、故障规则、风险模型、模块化顺序和 D1–D6 门禁。
- [有线调度 IMS 架构增量复核与下一阶段路线](conversations/2026-12-10_有线调度IMS架构增量复核与下一阶段路线.md)：本轮 main SHA、CI、模块状态、知识库状态、未关闭阻塞和下一会话恢复顺序。


## 2026-12-10 D1-B 运行对照补充

- [D1-B 同语料工具对照与协议覆盖边界计划](38_D1-B同语料工具对照执行计划与覆盖边界.md)：按工具真实角色定义比较方法，记录 PR #39 UDP-only 语料边界、未覆盖传输/核心网/采集场景、工具运行证据清单和 D1-A/D1-B/D1-C 门禁。
- [D1-B 工具运行对照与下一阶段执行交接](conversations/2026-12-10_D1-B工具运行对照与下一阶段执行交接.md)：本轮环境检查、实际阻塞、PR 基线与下一会话执行次序。


## 2026-12-11 公开工具与故障证据增量

- [有线调度通信运维：开源工具与真实排障证据复核](research/wired_dispatch_ops_tool_and_failure_evidence_2026-12-11.md)：整理 VoIPmonitor 采集质量排障、HOMER 11 HEP/SIP 数据分型、Wireshark 802.1ad 字段、SIPp 场景生成及 Asterisk RTP/NAT/m-line/socket 故障案例，明确公开样本不是故障频率统计。


## 2026-12-11 D2.1.1 完成

- [D2.1.1 LinkType/TShark/PCAPNG 验收与 D2.2 接续纪要](conversations/2026-12-11_D2.1.1_LinkType_TShark_PCAPNG验收与D2.2接续纪要.md)：PR #57、精确 HEAD/Actions、8 captures/70 fields/0 mismatches、TCP 100 MiB 资源基准和 D2.2 fragment facts 验收边界。


## 2026-12-11 D2.2 clean-base 实施与验收

- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)：记录旧 PR #61 分支与 main 的 9-commit divergence、clean-main 重建、功能/测试移植清单和新分支验收门禁。
- [D2.2 clean-base 实施与执行基线](45_有线调度通信运维架构复核与协议工作包执行基线.md)：记录代码边界、资源限额、IPv6 payload/capture bounds 和 D2.3 后续路线。


## 2026-12-11 D2.2 主线验收完成与 D2.3 启动

- [D2.2 clean-base 合并与验收记录](conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)：PR #62、main merge commit、exact-head Parser CI/Project Integrity、100 MiB A/B 与 post-merge CI。
- [D2.3 CaptureObservation / 抓包质量与覆盖度执行基线](45_有线调度通信运维架构复核与协议工作包执行基线.md)：PCAP/PCAPNG 观察事实、外部采集元数据、方向/截断/时间/接口覆盖、风险提示和验收语料。


## 2026-12-13 最新架构/市场复核

- [61 · 有线调度通信运维工具架构复核、市场对标与下一阶段执行基线](61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md)：统一代码事实、L0–L6、注册到释放流程、协议矩阵、KB/Risk 规范、开源工具边界和下一唯一工作包。
- [2026-12-13 架构复核、市场对标与 B3-2.4 接续纪要](conversations/2026-12-13_架构复核_市场对标与B3-2.4执行接续纪要.md)：本轮精确 main/CI 基线、上游核验和下次执行事项。


## PR #137 已合并（2026-12-13）

- 架构/市场对标文档 PR [#137](https://github.com/yqh-core/netparse-ops-lab/pull/137) 已合并至 main，merge commit `ae2cc2b21e6c58df5a0ebbee12c842329076569d`。
- exact-head Project Integrity `49061027509` 与 main post-merge Project Integrity `49061061202` 均 SUCCESS。
- 本轮未触发 Parser CI（文档/状态路径变更）；最近产品代码 PR #134 的 Parser CI `49058627688` 仍为产品代码基线上的已核验成功结果。


## 2026-12-13 B3-2.4 code progress

- [docs/61 §13 · RTP timestamp completeness slice](61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md)：PR #139 merge 状态、代码边界和验收结果。
- [2026-12-13 架构复核、市场对标与 B3-2.4 接续纪要](conversations/2026-12-13_架构复核_市场对标与B3-2.4执行接续纪要.md)：当前代码 PR、精确 SHA、CI 和下一工作包。


## 2026-12-13 B3-2.4 MediaLeg 抓包质量证据接续

- [B3-2.4 MediaLeg 抓包质量证据与市场需求接续纪要](conversations/2026-12-13_B3-2.4_MediaLeg抓包质量证据与市场需求接续纪要.md)：PR #141 精确 SHA、CI 状态、Section/interface 证据范围审查、VoIPmonitor/sngrep/SIPp/TShark 市场映射和下一唯一工作包。
- [docs/61 §14](61_有线调度通信运维架构复核与市场对标执行基线_2026-12-13.md)：架构基线增量、市场信号到产品验收的映射与 B3-2.4 顺序。


## 2026-12-13 B3-2.4 合并后接续

- [B3-2.4 合并后基线、RTP Findings 与下一工作包接续纪要](conversations/2026-12-13_B3-2.4_PostMerge-RTP-Findings与下一工作包接续纪要.md)：PR #141/#143/#144 已合并、当前主线 CI 状态、KB v1.7.0、市场调研和下一唯一执行顺序。
- [2026-12-13 开源社区故障信号与工具整合研究](research/dispatch_oss_operator_signal_refresh_2026-12-13.md)：HOMER #536/#412、sngrep #331、SIPp #838，以及 TShark/HOMER/VoIPmonitor/SIPp/Ostinato/Scapy/Tcpreplay 的职责边界。



## CI 终态补充（2026-12-13）

- [B3-2.4 main post-merge CI 终态](conversations/2026-12-13_b3_2_4_final_ci_closeout.md)：Parser CI 49065103196 与 Project Integrity 49065103213 均 SUCCESS；Python 矩阵、TShark 5.0.0、TCP 10/100 MiB、paging/export、adversarial/high-cardinality 通过。说明了 main push 对 PR-only same-run A/B 的 skip 语义。


## 2026-12-13 全局架构复核与 B3-4 执行设计

- [69 · 有线调度通信运维全局复核与 B3-4 执行设计](69_有线调度通信运维全局复核与B3-4执行设计_2026-12-13.md)：本轮代码事实、B3-4 时钟可比性合同、UDP/TCP/SCTP → REGISTER-to-release → 跨协议知识库路线及 session sync 规则。
- [成熟工具职责与故障信号研究](research/dispatch_tool_responsibility_and_failure_signal_review_2026-12-13.md)：Wireshark/TShark、sngrep、VoIPmonitor、HOMER/HEP、heplify、SIPp、Scapy 与社区故障场景映射；公开线索不作为故障频率统计。
- [全局架构复核与 B3-4 计划同步纪要](conversations/2026-12-13_全局架构复核_B3-4计划同步与后续开发接续纪要.md)：main/Actions 精确基线、PR #180 关闭原因、B3-4 下一代码包和新会话恢复顺序。


## 2026-12-14 全局复核与 RTP trust key boundary 切片

- [docs/80 · 全局架构校准、开源对标与可信证据实施计划](80_有线调度通信运维工具全局复核_开源对标与可信证据实施计划_2026-12-14.md)：L0–L6 产品流程、开源工具职责边界、Stage 02B 分片、验收和生产门禁。
- [2026-12-14 可信密钥边界切片与接续纪要](conversations/2026-12-14_可信密钥边界切片与通信运维工具接续纪要.md)：代码分支、当前实现、未完成项和下一会话恢复步骤。
- [OSS release 纠正](research/dispatch_oss_operator_signal_refresh_2026-12-14_addendum.md)：SIPp/Zeek 官方版本复核，HOMER 安全发布核验。


## 2026-12-15 故障归因与市场/运营证据增补

- [docs/81 · 有线调度通信运维故障归因架构与实施基线](81_有线调度通信运维故障归因架构与实施基线_2026-12-15.md)：network/endpoint/capture/analysis/storage 五类故障域候选、普通运维五步排障和 02B→D2.5-B1 顺序。
- [2026-12-15 OSS/运营问题研究](research/dispatch_oss_market_signal_refresh_2026-12-15.md)：HOMER #1162/#1160、heplify #422/#411、VoIPmonitor #142/#143/#117、PcapPlusPlus #1979、sngrep #466 与 Reddit operator workflow signals。
- [2026-12-15 PR #232 合并与接续纪要](conversations/2026-12-15_通信数通运维工具续接及PR232合并纪要.md)：代码 merge SHA、exact-head CI、合并后检查、剩余 02B 工作和新会话恢复顺序。


## 2026-12-15 · RTP-stop 02B.2 Secret Source adapter 开发中

- 当前分支 `feat/dispatch-rtp-secret-source-allowlist-2026-12-15`：平台无关的 `RtpStopSecretSource` Protocol + `AllowlistedRtpStopTrustKeyResolver`，secret reference 仅来自可信 bootstrap allowlist。
- 绑定按 `record_type + issuer_id + key_id` 精确匹配；先检查 active/revoked 与 not-before/not-after，再访问 host secret source；key 长度 32–4096 bytes；不缓存 key bytes；后端错误转为通用 fail-closed。
- [docs/82 · 02B.2 实施合同](82_02B.2平台无关SecretSource适配器与IssuerAllowlist实施合同_2026-12-15.md)。
- 该分支尚未创建 PR/跑 CI；不代表生产 Secret Manager/KMS 已接通。RTP-stop 仍 not_assessed。


## 2026-12-15 · 02B.2 Secret Source adapter 合并

- [PR #235](https://github.com/yqh-core/netparse-ops-lab/pull/235)：平台无关 `RtpStopSecretSource` host adapter Protocol + `AllowlistedRtpStopTrustKeyResolver` 已合并至 main（`0ac2dff04d91cd13ae1883157d2fbb2be29d1671`）。
- Exact-head Parser CI 49335132445、Project Integrity 49335132637 均 SUCCESS；main post-merge Project Integrity 49337266080、Parser CI 49337265962 均 SUCCESS。
- Python 3.10–3.13 各 640 passed / 2 skipped；TShark 5.0.0 与 TCP 10/100 MiB、paging/export、A/B、adversarial/high-cardinality 全通过。
- [docs/82 · 02B.2 合同](82_02B.2平台无关SecretSource适配器与IssuerAllowlist实施合同_2026-12-15.md)；[02B.2 接续纪要](conversations/2026-12-15_02B2_SecretSourceAllowlist实施与接续纪要.md)。
- 这只是平台无关接口/allowlist 合同，不是实际云 KMS/Vault；下一步唯一代码包为 02B.3 collector identity/continuity attestation。


## 2026-12-18 · 媒体 Finding 展示数量透明化

- [媒体 Finding 展示数量透明化与接续纪要](conversations/2026-12-18_媒体Finding展示数量透明化与接续纪要.md)：PR #272 双语展示 shown/total、12 条预览上限、完整导出不变、精确 HEAD CI 状态与 02B.7 下一步。


## 2026-12-18 · RTP Finding 资源上限计数

- [RTP Finding 资源上限计数与 CI 接续纪要](conversations/2026-12-18_RTP-Finding资源上限计数与CI接续纪要.md)：记录 PR #274 的 4,000 Finding / 2,000 Dialog 截断计数、下界语义、回归用例及 PR #272 性能验收状态。


## 2026-12-18 · RTP Finding 投影计数与 UI 接续

- [RTP Finding 投影计数与界面接续纪要](conversations/2026-12-18_RTP-Finding投影计数与界面接续纪要.md)：PR #274 后端 4,000/2,000 资源上限计数、PR #277 双语界面三类数量与截断提示、CI 真实状态及 02B.7 接续顺序。


## 2026-12-18 · 02B.7 Finding 展示与隐私修复

- [02B.7 资源提示合并与上传错误隐私修复接续](conversations/2026-12-18_02B7-资源提示合并与上传错误隐私修复接续.md)：PR #277、#269 合并状态，PR #280 文件名隐私修复及精确 HEAD 验收边界。


## 2026-12-18 · 02B.7 Dialog 歧义原因与 UI 呈现

- [Dialog 歧义原因与 UI 呈现接续纪要](conversations/2026-12-18_02B7_Dialog歧义原因与UI呈现接续纪要.md)：记录 PR #280/#282 合并、PR #283 双语 UI、精确 HEAD CI/benchmark 状态、隐私审查剩余风险与 02B.7 DoD 顺序。
