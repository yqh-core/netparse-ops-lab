# 通信运维开源工具与用户工作流证据增补（2026-12-18）

## 目的与证据边界

本次增补校准 NetParse 的用户工作流和协议工程顺序。搜索结果、GitHub stars、issue 数量均不等于市场份额或真实故障发生率。以下 sngrep issue/TODO 是公开工程案例或上游维护者自述，能说明某些边界真实存在，但不能推断普遍发生频率。核验日期：2026-12-18。

既有 2026-11-27 九表 389 条研究登记，以及 12 月 10–15 日 IMS/运营商研究，仍是更广泛的市场与业务研究基线。本文件只追加本轮能直接核验的公开资料。

## 公开成熟工具：职责与可复用工作流

| 来源 | 公开能力/证据 | 对 NetParse 的取舍 |
|---|---|---|
| [Wireshark User Guide](https://www.wireshark.org/docs/wsug_html/) / [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) | TCP stream following/reassembly、SEQ/ACK 专家分析、协议字段与过滤；Telephony 工作流含 VoIP Calls/RTP Player，可按通话查看 RTP stream、waveform 与媒体负载（具体播放受 codec/解密条件限制） | 继续作为字段/值/offset oracle 与专业深挖参照；不重复开发通用显示过滤器、通用 dissector 或完整 RTP Player |
| [sngrep upstream](https://github.com/irontec/sngrep) | 以 Call-ID 分组 SIP 消息、箭头 ladder、live capture 与离线 PCAP | 作为 Call-ID/Dialog/SIP ladder 对照；NetParse 要补上跨层业务生命周期、采集质量、媒体关联、范围/不确定性和操作建议 |
| [sngrep TODO](https://github.com/irontec/sngrep/blob/master/TODO) | 上游 TODO 明确写到：IP 分片/TCP 分段重组要求片段按序到达；TCP assembly 曾假设 PSH 表示一个完整消息，可能将多个 SIP 消息合并；长时间运行内存增长和 dialog limit 耦合仍需改善；RTCP 解析信息有待增强 | 形成回归要求：乱序 IP fragment、TCP 多消息/跨 segment Content-Length framing、重传去重、重组超时/字节上限、Dialog limit 与内部结构预算分离；不能把 PSH 当 SIP message boundary |
| [sngrep issue #304](https://github.com/irontec/sngrep/issues/304) | 单个公开报告描述 UDP IP fragmented SIP 在某些捕获顺序下未进入 sngrep call flow；维护者讨论片段组装顺序 | 作为负向测试案例，不视为故障频率统计；区分“PCAP 可见 IP fragments”与“应用层 SIP message 已被完整解码” |
| [sngrep issue #408](https://github.com/irontec/sngrep/issues/408) | 单个公开报告讨论 Call Flow 的消息顺序异常；后续维护讨论涉及 TCP retransmission/重复箭头和流重组边界 | SIP ladder 应保留原始 frame evidence，同时按事务/重传语义合并展示；原始包数不能直接等于业务消息数 |
| [HOMER 11 docs](https://sipcapture.github.io/homer/) / [upstream](https://github.com/sipcapture/homer/tree/homer11) | HEP ingest、DuckLake/Parquet storage、Node/FlightSQL query service、Coordinator REST API；可选 VQRTCP QoS collector 与 SIPREC | 借鉴 HEP 摄取、索引检索、多点和 API/数据层职责；HOMER 是通信观测/存储平台，不是离线 PCAP parser 替代品。AGPL-3.0 及部署/数据驻留/授权条件需独立评估，不能未经 ADR 直接复制代码 |
| [VoIPmonitor RTP protocol guide](https://www.voipmonitor.org/doc/Understanding_the_RTP_Protocol) / [database structure](https://www.voipmonitor.org/doc/Database_structure) | 展示 jitter、packet-loss、MOS 与 RTCP report 指标；文档区分 sniffer 根据 jitter-buffer simulation 计算的 QoS 指标，与 endpoint RTCP 报告块上报的 loss/jitter/RTT | 借鉴媒体质量的方向性与双来源展示；NetParse 必须把“抓包观察到的序列缺口”“端点 RTCP 报告值”和“模型推算 MOS”分开，不得把它们合并成一个未经解释的丢包/MOS结论 |

## 产品路径：先给普通运维一条可执行的主线

1. **导入与采集质量**：确认文件、观察点角色、方向、接口/Section、snaplen、过滤器、drop counter、时间戳覆盖；缺少信息时保留 UNKNOWN/limited。
2. **定位注册与目标通话**：先按时间/端点/Call-ID 指纹筛选；避免用户先浏览几万条原始帧。
3. **SIP 业务时间线**：REGISTER/challenge/auth retry；INVITE、100/180/183、PRACK、最终响应、ACK、CANCEL、fork/Dialog、re-INVITE/hold、BYE/响应。
4. **SDP 媒体合同**：按 Dialog + offer/answer revision + m-line/MID + observation scope 保留身份；不能用地址/端口/时间接近度作为替代关联。
5. **RTP/RTCP 证据**：按方向、SSRC、payload type、媒体合同展示 RTP；单独显示 RTCP SR/RR/XR 的 reporter/target 和端点上报值；未关联流保持 RTP candidate。
6. **释放与结论**：区分成功观察、失败观察、请求未匹配、抓包不完整、未评估和输出截断。受上限影响时展示 source/emitted/omitted，不把未显示事件说成未发生。
7. **操作建议**：每个发现默认给 1–3 个下一步采集/核查动作，并可回跳到原始帧/字段；完整协议字段与复杂关联放在按需下钻。

## 从竞品研究转化的工程要求

- **IP fragmentation**：无序/缺失/重叠 fragments 必须有明确重组状态、内存/时间上限；不完整就不能向 SIP 层伪装成完整消息。
- **TCP SIP framing**：跨 TCP segments 的 SIP parser 必须按 Content-Length/transport framing 解析，PSH 不能作为消息边界；TCP retransmission 不能在业务 ladder 中伪装成另一条 SIP transaction。
- **SIP ladder**：原始 frame evidence 不能被 UI 合并掉；用户视图要显示事务/分支，同时保留原帧数、重传和重复证据。
- **RTP media**：SIP 200 OK ≠ RTP 双向正常；SDP contract observed ≠ endpoint received/playback. RTP sequence gap、RTCP endpoint report 和 simulated MOS 必须分来源显示。
- **资源与截断**：内部对象限制和展示限制分开计数；为 call group、Dialog、event、Finding、Evidence 和 per-capture memory/batch budgets 各自报告 scope。
- **隐私**：Call-ID、URI、内部 IP、SSRC、签名 envelope、签名值和密钥材料不应出现在不必要的日志或导出字段中；默认本机运行，分享前脱敏。

## NetParse 的整合策略

- TShark/Wireshark：作为 decoder oracle、字段/偏移差异定位工具。
- sngrep：作为 SIP ladder/Call-ID/事务展示对照，不直接照搬其已知分片/PSH/长运行边界。
- HOMER：作为 HEP 摄取、存储、检索、多点观测架构参照；后续如需 HEP integration，独立设计 adapter 与许可证/部署 ADR。
- VoIPmonitor：作为媒体指标来源与展示语义参照；不复制或虚构未经充分证据支持的 MOS。
- NetParse 的差异化：本地/离线 PCAP 快速定位 + 端到端业务生命周期 + scope-aware evidence + 清晰的 UNKNOWN/CANDIDATE/not_assessed + 简明下一步。

## 不应做的事

- 不以 stars、issue 数或搜索量推导市场份额/故障发生率。
- 不从单观察点 packet absence 推断线路或设备丢包。
- 不把 SIP 2xx 等同于媒体正常。
- 不把 RTCP endpoint-reported loss 等同于 sniffer-observed packet loss。
- 不把 simulated MOS 写成实测主观音质。
- 不用地址/端口/时间近似替代 Dialog/SDP/MediaLeg 精确身份关联。
- 不将 synthetic oracle 通过写成 field-confirmed 或 production-verified。

## 当前阶段与下一步

截至 2026-12-18：PR #297 的 Finding/Evidence 输出预算、PR #298 的通信生命周期截断提示、PR #299 的 RTP trust 隐私负例均已合并；主分支 Parser CI [#50240346375](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346375) 与 Project Integrity [#50240346387](https://github.com/yqh-core/netparse-ops-lab/actions/runs/50240346387) 全部 SUCCESS，包含 Python 3.10–3.13、TShark 5.0.0 和 10/100 MiB、分页/导出、A/B、adversarial/high-cardinality 测试。**02B.7 已正式关闭。**

下一步按仓库冻结顺序：KB-A0 逐条核验 21 条规则的代码触发、诊断码、测试、前置条件和反证，再做 KB-A1–A4 的规则收敛与正反例补齐，最后推进 UX-02/UX-03/04。知识规则要简短、证据约束明确、普通通信运维可读；不要为了协议数量牺牲 TCP、SIP/SDP/RTP 生命周期可信度。


## KB-A1 补充调研：SCTP 与 Diameter 故障域边界（2026-12-18）

本次以标准正文和成熟工具工作流核验规则边界，不用 issue 数或单个用户报告推导市场故障频率。

### 标准与字段核验

- [RFC 9260 — SCTP](https://www.rfc-editor.org/rfc/rfc9260) 定义 SCTP DATA chunk 的 TSN、U、B/E 和 user-message fragmentation/reassembly 语义；RFC 9260 已取代 RFC 4960 作为基础 SCTP 规范。NetParse 的 TSN gap/conflict、B/E 消息边界和 association generation 都属于承载层事实。
- [RFC 8260 — User Message Interleaving](https://www.rfc-editor.org/rfc/rfc8260) 定义 I-DATA 与用户消息交错扩展。当前实现未支持 I-DATA 时应输出 unsupported 状态，并保留原始 frame evidence；不能将 unsupported 宣称为丢包或 Diameter transaction error。
- [RFC 6733 — Diameter Base Protocol](https://www.rfc-editor.org/rfc/rfc6733) 把 Hop-by-Hop Identifier 定义为 Request/Answer 匹配辅助字段；End-to-End Identifier 用于 duplicate detection，并且答案按对应请求携带的值回送。故事务关联需要应用/命令/Hop-by-Hop/peer 方向及 End-to-End consistency evidence，不能把这些字段统称为一个不透明 transaction ID。
- [Wireshark SCTP display filter reference](https://www.wireshark.org/docs/dfref/s/sctp.html) 可作为 TSN、SACK acknowledgment、association/chunk 字段的 oracle；不需要另造一个通用 SCTP dissector。

### 工具定位与取舍

- [sngrep](https://github.com/irontec/sngrep) 主要解决 SIP call/message flow 的快速终端查看；其 [TODO](https://github.com/irontec/sngrep/blob/master/TODO) 明确记录 IP fragmentation/TCP segmentation 顺序假设、PSH 不能可靠代表一个 SIP message、长时间运行内存及 dialog limit 内部耦合等工程事项。它对 SIP ladder UX 有参考价值，但不是 Diameter/SCTP 事务诊断器。
- [sngrep Issue #408](https://github.com/irontec/sngrep/issues/408) 是 Call Flow 消息次序异常的单个公开问题，可用于构造 ordering/retransmission negative fixtures；不能据此推断该问题发生频率。
- [HOMER 11 documentation](https://sipcapture.github.io/homer/) 与 [HOMER 11 repository](https://github.com/sipcapture/homer/tree/homer11) 展示 HEP ingestion、DuckLake/Parquet storage、查询/API 与多观察点检索架构；它属于 telecom observability/storage 平台，不是本地离线 PCAP parser 的替代品。其 AGPL-3.0 许可意味着代码整合需要单独许可证/部署 ADR；本轮不复制其代码。
- [VoIPmonitor RTP guide](https://www.voipmonitor.org/doc/Understanding_the_RTP_Protocol) 继续作为 RTP/jitter/MOS/RTCP 语义参考；与本次 SCTP/Diameter split 无直接 parser 依赖，不应被扩张成额外的媒体质量推断。

### 对产品流程的直接影响

- 诊断筛选新增“承载与重组 / Transport & reassembly”，只呈现 TCP SIP stream 与 SCTP DATA reassembly 线索。
- Diameter 筛选只呈现 Diameter message framing 与 request/answer transaction 线索。
- Finding 卡显示知识规则所属 protocol layer；用户可以从“承载没有完整重组”转到“Diameter 消息或事务是否成立”，不再看到一条同时建议检查 TSN 和 HSS/AS 的混合规则。
- 两类发现仍回到各自的原始帧集合；不得跨层合并证据或用缺片推断应用超时。

该补充仅说明协议职责、成熟工具定位和用户操作路径，不构成市场规模/高频故障统计。现场案例与生产验证计数仍为 0。


## 2026-12-18 晚间补充：上游产品能力与本地离线工具的边界

本次复核了当前可访问的上游项目/官方文档。以下是能力对照，不把下载量、stars 或单条 issue 当作市场份额或故障率。

| 项目 | 公开能力证据 | 借鉴点 | 不直接照搬的部分 |
|---|---|---|---|
| Wireshark / TShark | 官方手册支持离线 PCAP/PCAPNG 解码、字段过滤；TCP 分析追踪序列号/ACK 并提供 Expert 线索。 | 继续作为字段、协议值、原始帧和偏移量 oracle；在 Finding 上保留 filter/field/frame 的核验入口。 | 不重复实现通用 dissector、显示过滤器或完整 Wireshark 工作台。 |
| HOMER 11 | 上游 README 展示 all-in-one writer/reader/coordinator/compactor、DuckDB/DuckLake/Arrow/Parquet、HEP 兼容、多节点查询和可选 VQRTCP collector。 | 将来需要跨设备/多观察点长期留存时，单独设计 HEP adapter、存储/检索服务和数据驻留 ADR；离线分析 API 保持边界清晰。 | 不把 HOMER 数据湖和 Linux/K8s 服务栈变成 Windows Preview 的强制依赖；AGPL-3.0 代码不能未经许可证评估直接复制。 |
| VoIPmonitor | 上游 sniffer 支持 SIP/RTP/RTCP 等 VoIP 协议；文档介绍 jitter、loss、RTCP 和 E-model/MOS 指标。 | 媒体页分别呈现抓包侧序列/时间观察、RTCP endpoint-reported 指标和模型估算；每个指标必须标明来源、方向、样本范围。 | 不用单点 PCAP 推断端到端丢包，不把端点报告值冒充抓包实测，也不伪造 MOS。 |
| Arkime | 上游定位为大规模全包捕获、索引、搜索和 PCAP 导出系统，提供 API 与会话元数据。 | 大文件/长期归档阶段可考虑可选索引适配器，保留原始 PCAP 可导出、可由 Wireshark 复核。 | 当前单机离线 Preview 不引入 Elasticsearch/OpenSearch 集群作为运行前提。 |

### 直接影响本项目的产品决定

1. **本地优先**：Windows 单机分析保持零外部服务依赖；TShark 作为可选 oracle，不是启动依赖。
2. **通话中心而非报文中心**：普通用户先看到注册、呼叫、协商、媒体、释放五段业务流程；专家再下钻到帧、字段、字节偏移。
3. **媒体指标分来源**：RTP 序列观察、RTCP 报告块、时延/抖动估计和任何模型评分分栏，不能混成一个“网络丢包率”。
4. **跨观察点不自动拼接**：只有明确 sensor/section/interface/time scope 与身份键才允许关联；时钟未校准时标记不可比较。
5. **输出必须可复核**：每个结论展示证据帧、方向、观察范围、截断/遗漏状态和“不足以证明什么”。
6. **许可证隔离**：HOMER AGPL-3.0 及其他依赖在引入代码前做许可证和部署 ADR；本阶段只借鉴公开架构，不复制代码。

### 本次核验来源（2026-12-18）

- Wireshark TShark manual: https://www.wireshark.org/docs/man-pages/tshark
- Wireshark display filter manual: https://www.wireshark.org/docs/man-pages/wireshark-filter.html
- Wireshark User Guide / TCP Analysis: https://www.wireshark.org/docs/wsug_html/
- HOMER upstream: https://github.com/sipcapture/homer
- VoIPmonitor sniffer: https://github.com/voipmonitor/sniffer
- VoIPmonitor project/release overview: https://sourceforge.net/projects/voipmonitor/
- Arkime upstream: https://github.com/arkime/arkime

本补充是公开能力对照，不是量化市场份额研究。历史市场研究登记仍以 docs/research 中既有九表 389 条研究基线和逐日调研记录为准。
