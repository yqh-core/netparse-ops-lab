# NetParse Ops Lab · 文档与项目入口

本文件是项目接手、持续开发和 AI/人工交接的统一入口。当前实施主线为 **DISPATCH-IMS-D2.1 抓包链路/LinkType 回归**；D1-B 工具运行对照已合入 main，D1-A 现场 parity 仍阻塞、D1-C 生产 decoder 未选型。机器状态以 [PROJECT_STATE.json](../PROJECT_STATE.json) 为准；当前产品化基线见 [docs/39](39_有线调度通信运维产品化收敛与下一阶段执行基线.md)，最新 D2 路线见 [docs/43](43_D2抓包链路与承载层扩展计划.md)。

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

## 当前执行顺序（2026-12-11）

**唯一当前实施工作包：DISPATCH-IMS-D2.1。** main HEAD：`105c95f8d801c61d766e8c5ef0379dba5fac605e`。

- PR #50 合并 HOMER HEP runtime（commit `06b8898fc152796b3673de1ce33819c329b2c84e`）；main HOMER run #11、Parser CI #616、Project Integrity #792 全部 SUCCESS。
- PR #49 合并 D2 抓包链路与承载层路线（commit `105c95f8d801c61d766e8c5ef0379dba5fac605e`）。
- PR #53 为 clean-base D2.1 代码 PR，当前只修改 decoder.py 与新增 test_capture_link_types.py；Parser CI #618、Project Integrity #796 在最后回读仍运行中。
- D1-A 授权现场 PCAP parity 继续 BLOCKED；D1-C 生产 decoder 继续 NOT_SELECTED。
- 知识库 v1.5.0：20 条（12 active / 8 planned）；12 条 active 均 synthetic-only，field-confirmed=0、production-verified=0。

执行顺序：
1. 完成 PR #53 的精确 HEAD 门禁；未全部成功不得合并。
2. D2.1 后续补 Raw IP / PCAPNG multi-interface 回归。
3. D2.2 只建立 IPv4/IPv6 fragment facts 与不完整证据；不立即实现 fragment reassembly。
4. 只有真实问题证据与资源预算明确后，分别评估有界 IP fragment reassembly 和 SCTP I-DATA。
5. D1-A 与 D1-C 保持独立验收，不把 synthetic 结果升级成现场/生产结论。

最新会话接续：[架构复核与 D2 接续纪要](conversations/2026-12-11_通信运维工具架构与D2接续纪要.md)。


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
