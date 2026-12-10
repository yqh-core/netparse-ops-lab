# NetParse Ops Lab · 文档与项目入口

本文件是项目接手、持续开发和 AI/人工交接的统一入口。**当前主线：基于开源社区、论坛和 GitHub 的真实问题，整合成熟数通解析工具。** 当前产品基线为 v0.3.1 Preview。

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

## 当前执行顺序

**MARKET-01：用户问题证据 → 成熟工具能力核验 → 整合缺口 → 最小集成实现。** 当前产品主线已扩展为 TCP 共享底座 + 有线调度 IMS 业务配置文件；当前优先工作包为 DISPATCH-IMS-02 / D1。

M2 的 TCP 序列空间流重组阶段一已交付，但完整状态机和大规模真实语料验证未完成；剩余正确性要求贯穿 M3/M4/M6，不得标为全部完成。

当前工作包：**DISPATCH-IMS-02 · 成熟解码器对照与通信业务数据合同**。D0 现场分析已完成；D1 的 Python 协议解码 POC 已在功能分支，等待 CI/TShark parity。旧的八个 TCP 场景仅是未经验证的假设；已有 TCP 技术保留为共享底座。详见 docs/20、docs/24、docs/26 和 docs/11。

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
- 新会话从 PROJECT_STATE.json 和 docs/11 开始；TCP 作为共享底座持续维护，当前有线调度 IMS 是已授权的跨协议业务主线。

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

## 有线调度 IMS 当前实现与接续（2026-12-10 更新）

- [协议解码基础 POC 与数据合同](26_有线调度IMS协议解码基础POC与数据合同.md)：代码模块、输出结构、隐私、未实现边界和 D1 验收门禁。
- [IMS 市场工具版本与集成复核](research/ims_dispatch_open_source_market_audit_2026-12-10.md)：补充 TShark/sngrep/HOMER/VoIPmonitor 的官方版本、接口和 license 事实。
- [当前 D1 会话纪要](conversations/2026-12-10_有线调度IMS协议解码POC实施与接续.md)：功能分支、已写文件、待 CI/对拍和接续顺序。


## 有线调度 IMS 专项（2026-12-10）

- [协议精细分析、故障知识库与风险诊断实施计划](27_有线调度协议精细分析与故障知识库实施计划.md)：注册到挂断的阶段模型、SIP/SDP/RTP/RTCP/SCTP/Diameter 分析点、首批故障规则、风险/置信度模型、实施门禁。
- [IMS 协议解码基础 POC 与数据合同](26_有线调度IMS协议解码基础POC与数据合同.md)：当前分支实现、统一事实对象、安全边界和 POC 验收状态。
- [需求深化与知识库架构/PR #23 复核纪要](conversations/2026-12-10_有线调度需求深化与知识库架构及PR23复核.md)：本轮复核、CI 证据和下一项可执行任务。


## 有线调度现场工作流和 2026-12-10 市场更新
- [现场排障工作流与首批故障规则](29_有线调度运维分析工作流与首批故障规则.md)
- [IMS 开源工具与真实问题市场更新](research/ims_dispatch_open_source_market_update_2026-12-10.md)
- [本轮市场复核、媒体规则和 P0 修复纪要](conversations/2026-12-10_有线调度市场复核_媒体验证与P0修复.md)

新会话在检查 PROJECT_STATE 和 PR #23 exact-head Actions 后，应阅读 docs/29、市场更新研究、docs/27 和 docs/26；不复用旧 head 的基准状态。

- [PR #23 最新性能门禁复核与实施记录](conversations/2026-12-10_有线调度需求深化与知识库架构及PR23复核.md)
- [IMS 开源工具与真实问题市场更新](research/ims_dispatch_open_source_market_update_2026-12-10.md)


## 2026-12-10 有线调度 IMS 当前执行入口

- 当前代码分支：feat/ims-protocol-decoder-foundation-2026-12-10，PR #23 open/unmerged。
- 最新代码 head：3c2ff756cdc9366ef1e8fe61ac9924e888bc489e。当前 Parser CI 48502048706 排队，Project Integrity 48502048780 执行中；以该 head 的最终结果为准，不复用前序提交的绿灯。
- 代表性性能门禁：same-run 100 MiB benchmark 48489306548 在历史 head 605b34b 成功，TCP core parity 全部一致；RSS 改善 2.2173%，耗时改善 0.4597%，报告净增 676 B、未解释差额 0；100 MiB on-demand 分页中位延迟 9.694 ms，约 98 MB 流式 JSON 导出 2.949 s。此结果不是最新 SIP/UI head 的复测。
- SIP 首轮状态机已加入 REGISTER challenge/retry/refresh/unregister、100/180/183、100rel/RSeq/RAck/PRACK、Dialog fork/tag 方向、INVITE ACK、CANCEL/487、BYE/2xx；时间线和中英文 UI 可展示 RSeq/RAck 与方向证据。最新实现和已知缺口见 docs/27 §16。
- 仍未完成：最新 head 完整 Parser/A-B 门禁、真实现场脱敏 PCAP 与 TShark 逐字段/offset 对拍、sngrep/HOMER/VoIPmonitor 语义对照、SDP 生效版本区间、RTCP reporter/source 对应、版本化数据知识规则目录。
- 第一批运维流程/12–15 条候选故障规则见 docs/29_有线调度运维分析工作流与首批故障规则.md；原始现场 PCAP 包含认证/社区串敏感信息，不得上传公开仓库或 CI。
- 新会话首先核对 PR #23 当前 HEAD 与 Actions；不得把历史 run 的结果冒充最新 HEAD 验收。
