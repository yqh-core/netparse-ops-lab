# NetParse Ops Lab · 文档与项目入口

**最新项目状态（2026-12-12）：** 最近代码主线提交 `f61f3a1c056b5962740d7056d1dde7bbb8e68fdc`；文档同步 PR #100 已合并，提交 `0995a7f07a185fd2bc5b596ca6453d2b4d520d5a`。D2.4.3-B2-A（PR #96）与 B2-B（PR #99）均已合并。PR #99 exact-head Parser CI `48946257436` / Project State `48946257440` / Project Integrity `48946209967` SUCCESS，Python 3.10–3.13、TShark 5.0.0、10/100 MiB、paging/export、A/B、adversarial/high-cardinality 全部通过。Main post-merge Parser CI `48946857666` 与 Project Integrity `48946857668` 均 SUCCESS。
**当前接续：** main post-merge Parser CI `48946857666` 和 Project Integrity `48946857668` 均 SUCCESS。先补非空 synthetic Dialog-edge UI 正例回归（fork 分离、双方帧跳转、转义、truncation、双语、列表限额），随后进入 B3 SDP revision/m-line/MID ↔ RTP/RTCP MediaLeg evidence，再 B4 lifecycle view，最后 D2.5-A transport Findings 与 D2.5-B diagnostics/KB。
**本轮最新接续纪要：** [2026-12-12 通信运维平台全局复核与本轮接续（PR #104 已合并）](conversations/2026-12-12_通信运维平台全局复核与本轮接续.md)。
**证据路径：** Dialog 是 `communication_analysis.calls.groups[].dialogs[]`，SIP messages 是 sibling path `communication_analysis.sip.messages[]`；TCP SIP 消息要保留全部 `evidence_locations[]`。
**全局架构复核：** [55 · 2026-12-12 有线调度架构复核与市场对标](55_有线调度通信运维架构复核与市场对标_2026-12-12.md)。
**会话接续：** [2026-12-12 通信运维项目全局复核与接续纪要](conversations/2026-12-12_通信运维项目全局复核与架构执行接续.md)


## 当前工作入口

- [D2.4.3 跨观察点 SIP/SDP/RTP 证据关联计划与 B2 实施合同](52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md)
- [D2.4.3-B1.1 closeout 与 B2 handoff](conversations/2026-12-12_D2.4.3-B1.1_closeout_and_B2_handoff.md)
- [D2.4.3-B2-B 实施与验收交接](conversations/2026-12-12_D2.4.3-B2-B_implementation_handoff.md)
- [D2.4.3-B2-A implementation handoff（core CI green；TCP benchmark in progress）](conversations/2026-12-12_D2.4.3-B2-A_implementation_handoff.md)
- [D2.4.3-B1 merge 与 B1.1 handoff](conversations/2026-12-12_D2.4.3-B1_merge_and_B1.1_handoff.md)
- [D2.4.3-B1 首个实现与验收交接](conversations/2026-12-12_D2.4.3-B1_implementation_handoff.md)
- [D2.4.3-A2 合并与 B1 接续纪要](conversations/2026-12-12_D2.4.3-A2_merge_and_D2.4.3-B_start.md)
- [D2.4.2 合并与 D2.4.3 接续纪要](conversations/2026-12-12_D2.4.2合并与D2.4.3接续纪要.md)
- [D2.4 Multi-observation / Clock Evidence 设计与实施计划](50_D2.4_Multi_Observation与Clock_Evidence设计与实施计划.md)
- [最新市场研究](research/dispatch_market_signal_refresh_2026-12-12.md)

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


## 历史执行顺序（2026-12-11；已由 2026-12-12 B2 主线更新）

**当时工作包（历史）：DISPATCH-IMS-D2.4 Multi-observation / clock model。** 当前已推进至 D2.4.3-B2。

- D2.3 CaptureObservation 和 D2.3.1 timestamp validity / scope isolation 已合并 main。
- PR #72 exact-head Parser CI 48766432094、Project Integrity 48766432111 成功；main post-merge Parser CI 48817512161 与 Project Integrity 48817512088 均成功。
- PR #74 exact-head Parser CI 48820776827 与 Project Integrity 48820776685 全通过；A/B RSS -1,302,528 B，elapsed +0.2177%，report delta 0，parity true。