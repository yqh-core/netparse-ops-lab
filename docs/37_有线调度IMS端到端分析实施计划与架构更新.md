# 有线调度 IMS 端到端分析：架构增量复核与实施基线

**日期：2026-12-10**  
**基线主线：** \`main\`，复核 HEAD：\`4191a64e60080a24ce91f3b46ff528733b4ea7a5\`  
**当前主工作包：** \`DISPATCH-IMS-D1\`  
**文档性质：** 对 docs/23–36 的增量复核；不另造一套平行架构，也不代表现场/生产验收。

## 1. 本次决策摘要

本项目的目标不是做一个“协议字段越多越好”的通用解码器，而是让普通通信运维人员导入一份 PCAP/PCAPNG 后，能够回答三个问题：

1. **一次业务走到了哪一步？** 从采集点、网络承载、终端注册、SIP 呼叫、SDP 协商、RTP/RTCP 媒体到 BYE 释放，按真实时间顺序展示。
2. **当前能从报文证明什么？** 结论必须链接到帧、字段、方向、时间、观察点和关联依据；同时明确缺失或不完整的证据。
3. **下一步先查什么？** 对照对应协议阶段的常见故障知识，给出风险等级、判断置信度和 1–3 项可执行检查，不把猜测写成根因。

本轮复核后的架构结论：

- 沿用现有 TCP/PCAP 底座、IMS 多协议 POC、协议解码模块、20 条知识规则和 PR #39 确定性场景库。
- **按业务生命周期组织分析，不按协议菜单堆砌功能。** 协议分析仍保留独立详情入口，但默认报告先给出通话阶段与故障定位。
- SIP、SDP、RTP、RTCP、SCTP、Diameter 的解码已经分模块；下一项架构工作是渐进拆分 \`communications.py\` 内的事务、Dialog、媒体时间线和业务关联编排，不做整文件重写。
- D1-A 授权现场报文对拍仍受现场数据可用性约束；D1-B 成熟工具同语料运行对照可使用 PR #39 的合成语料继续；D1-C 生产 Decoder Adapter 仍未批准。
- 当前知识库 12 条 active 全部是 synthetic regression only；field-confirmed=0、production-verified=0。不能为了显示“完成度”而升级标签。

## 2. GitHub 基线与实际实现检查

### 2.1 本轮核验到的状态

| 项目 | 已核实结果 |
|---|---|
| 仓库 | yqh-core/netparse-ops-lab |
| 本轮复核 main HEAD | 4191a64e60080a24ce91f3b46ff528733b4ea7a5 |
| 最近功能合并 | PR #39，确定性调度场景语料及生命周期修正 |
| 最新 HEAD 自动检查 | Python 3.10/3.11/3.12/3.13、TShark 5.0.0 IMS oracle、Project Integrity、TCP 10 MiB benchmark 均 SUCCESS |
| 未关闭 GitHub Issue | 本轮查询为 0 |
| 协议解码目录 | SIP、SDP、RTP、RTCP、SCTP、Diameter、TCP 已分模块 |
| 外部工具适配器 | 当前已有 TShark adapter 实现；生产 decoder 仍 NOT_SELECTED |
| 业务编排 | \`communications.py\` 约 226 KB；通话状态和跨协议关联仍集中，需渐进拆分 |
| 知识库 | v1.5.0，共 20 条：12 active / 8 planned；12 条 active 均为 synthetic regression only |

### 2.2 PR #39 实际增加的测试证据

PR #39 已合并至 main，增加可重复生成的合成 PCAP 及 manifest，覆盖：

- REGISTER：401 challenge → authenticated retry → 200。
- INVITE：100 / 180 / reliable 183 + 100rel/RSeq → PRACK/RAck → final response / ACK → BYE。
- CANCEL：200(CANCEL) 与原 INVITE 的 487 分属不同事务。
- Fork：同一 INVITE 的不同 To-tag Dialog 分开建模。
- 多媒体 SDP：audio/video 多个 m-line；双向 RTP；RTCP SR/SDES 与 RR reporter/target SSRC。
- 组合场景 PCAP、SHA-256、帧数、场景说明和预期证据清单。

最新提交还修复了匹配 BYE 2xx 后按确切 Dialog 关闭有效 SDP 媒体合同，并保留 RTCP compound 内子包 offset/字段 span。

**证据边界：**这些是合成回归证据，不等于授权现场 PCAP 的逐帧/逐字段/offset 对拍；也不证明运营商或具体 IMS 设备的厂商私有语义已完全覆盖。

### 2.3 代码架构问题与取舍

当前代码已经具备以下拆分：

- \`protocols/sip.py\`：SIP datagram / TCP stream message framing。
- \`protocols/sdp.py\`：SDP 结构解析。
- \`protocols/rtp.py\`、\`protocols/rtcp.py\`：RTP 包与 RTCP compound 报文。
- \`protocols/sctp.py\`、\`protocols/diameter.py\`：SCTP 与 Diameter。
- \`protocols/tcp.py\`、\`stream.py\`、\`sessions.py\`：TCP 和通用会话基础。
- \`engines/tshark.py\`：外部 TShark 适配器入口。
- \`knowledge/ims_rules_v1.json\`：版本化知识规则。

当前主要架构债务不在“缺少更多 parser 文件”，而在 \`communications.py\` 集中了较多业务编排：SIP transaction 归属、Dialog/fork、SDP 生效版本、媒体合同和通话状态聚合。

**决定：保留兼容 facade，逐个抽取独立职责，每个 PR 只移动/实现一个状态域并保持旧 API、报告 JSON、Golden 与 frame evidence 合同。禁止一次性重写整个通信分析模块。**

## 3. 目标架构：事实、状态、关联、诊断分开

建议的稳定处理链：

\`PCAP/PCAPNG\`
→ \`CaptureObservation\`
→ 链路层 / 网络层事实
→ UDP / TCP / SCTP 承载事实
→ 协议消息与字段事实
→ Registration / Transaction / Dialog / SDP Timeline / Media Leg / Diameter Transaction 状态对象
→ 显式跨协议关联边
→ \`DispatchCall\` 业务时间线
→ Knowledge Rule Evaluation
→ \`Finding\` / 风险提示 / 运维下一步
→ 简洁报告与可展开的专家详情。

### 3.1 六种数据对象的职责

| 对象 | 保存内容 | 不应承担的工作 |
|---|---|---|
| CaptureObservation | 文件、LinkType、接口/采集点、方向、VLAN、时间窗、snaplen、截断、丢包元数据、时钟域 | 不直接判断终端或设备故障 |
| FrameEvidence / ProtocolFact | 帧号、时间、方向、字段路径、值、byte offset/length、来源 decoder/version、解析警告 | 不将字段事实解释成业务成功 |
| StateObject | REGISTER binding、SIP transaction、Dialog、SDP revision、媒体腿、SCTP association、Diameter request/answer | 不隐式跨对象合并 |
| CorrelationEdge | source/target、关联键、证据帧、规则、强度、冲突/反证 | 不因 IP 相同或时间接近就强行归并 |
| DispatchCall | 一次业务尝试的可解释时间线、多个 fork/Dialog、媒体腿、辅助信令与释放过程 | 不抹去并行分支或缺失证据 |
| Finding | 规则 ID、影响阶段、严重度、置信度、证据完整度、正证/反证/缺失证据、下一步检查 | 不把“候选原因”写为确定根因 |

每个关联必须能追溯到输入事实。无法唯一关联时保留 \`UNLINKED\` / \`CANDIDATE\`，宁可显示“待确认”，也不把两个终端或两通电话合并。

### 3.2 模块边界（目标结构，不要求一次性建齐）

建议按以下职责逐步落地：

- \`capture/\`：采集观察点元数据、抓包完整度和时间质量。
- \`transports/\`：UDP datagram、TCP byte stream、SCTP association；三者不共享错误的重组语义。
- \`protocols/\`：只负责解析协议事实，不负责业务根因。
- \`state/\`：registration、SIP transaction、Dialog/fork、SDP timeline、RTP/RTCP media state、Diameter transaction。
- \`correlation/\`：维护跨协议显式关联边、强度和冲突解释。
- \`knowledge/\`：版本化规则、正例/反例、证据要求和风险提示。
- \`reporting/\`：通话时间线、Finding、帧证据索引和普通运维语言。
- \`engines/\`：外部解码器适配器；保留原生解析器回退状态和 coverage gap。

以上是目标边界，不是立即创建大量空目录的任务。每次拆分必须由测试和已确认的集成缺口驱动。

## 4. 一次有线调度通话的标准分析流程

### 4.1 首先验证抓包有没有资格支持后续结论

这是所有协议分析之前的第一道门：

1. 抓包时间范围是否覆盖注册/呼叫/媒体/释放；是否有多个文件或多个观察点。
2. LinkType 是 Ethernet 还是 Linux SLL/SLL2；Loopback、物理网卡、镜像口的来源是否区分。
3. 是否双向采集；SPAN/TAP 是否同时镜像 ingress 与 egress；VLAN tag 是否保留。
4. snaplen、截断、接口 RX drop/error、过滤条件是否影响证据。
5. 多观察点时间戳是否存在偏差；不能未经校时就用毫秒级先后顺序强行归因。

缺 INVITE 时，默认结论应为“当前采集点未观察到 INVITE”，而不是“终端没有发起呼叫”。缺 RTP 时同理，先说明观察点和方向覆盖程度。

### 4.2 网络与承载层

| 阶段 | 主要协议 / 事实 | 常见排查方向 |
|---|---|---|
| 链路 | Ethernet、Linux SLL/SLL2、802.1Q VLAN | 接口来源、VLAN 不一致、镜像方向、Loopback 与物理口混淆 |
| 地址解析 | ARP | 请求是否到达观察点、是否有可见响应、是否跨 VLAN/网关 |
| 网络层 | IPv4 / IPv6 / ICMP | 地址、分片、不可达、TTL/time-exceeded、路由路径线索 |
| UDP | datagram、方向、长度、时间、端口 | 请求与响应候选、单向可见、丢失/重复；UDP 不保证存在应用层响应 |
| TCP | SYN/SYN-ACK/ACK、重传、窗口、选项、序列空间、重组与应用 framing | 建连失败、单向流、重传、零窗口/窗口受限、截断、Content-Length/framing 异常 |
| SCTP | association、INIT/COOKIE、stream、TSN、DATA/I-DATA、重组完整度 | association 未建立、DATA 缺片、乱序/重组不完整；不得套用 TCP 序列空间模型 |

承载层先判断“消息如何到达/是否完整”，再判断 SIP、Diameter 等上层业务事务；不要仅凭端口号推断上层协议。

### 4.3 SIP：按方法、事务和 Dialog 生命周期解释

| 阶段 | 典型事件 | 分析要点与易错点 |
|---|---|---|
| 注册挑战 | REGISTER → 401/407 → 带认证重试 → 200 | 认证挑战通常是流程一部分；核对 CSeq、Contact、Expires、响应文本和后续刷新；凭据必须脱敏 |
| 呼叫启动 | INVITE → 100 Trying | 100 是事务进展，不是振铃或接通 |
| 振铃进展 | 180 Ringing | 代表网络侧振铃进展；抓包不能证明实体终端已发声/振铃 |
| 早期媒体 | 183 Session Progress（可能带 SDP） | 183 不一定带 SDP；出现 SDP 不代表 RTP 一定可用 |
| 可靠临时响应 | 100rel、RSeq、PRACK、RAck | 仅当协商/报文确实要求可靠临时响应时检查；不能要求所有 18x 都有 PRACK |
| 最终应答 | 200 OK（CSeq: INVITE）→ ACK | 只把对应 INVITE 事务的最终成功响应视为应答证据；仍需核对 ACK 和 SDP |
| 取消 | CANCEL → 200(CANCEL)；原 INVITE 常见 487 | 200 属于 CANCEL，不等于 INVITE 接通；两个事务分别建模 |
| 分叉 | 同一 INVITE 出现多个 To-tag | 每个远端 tag 代表独立 Dialog 分支，不能因 Call-ID 相同就合并生命周期 |
| 会话更新 | re-INVITE / UPDATE / session timer | 更新 SDP 和 session state；不得覆盖历史版本 |
| 释放 | BYE → 200(BYE) | 只有匹配正确 Dialog 的 BYE 成功事务才关闭对应 Dialog/媒体合同 |

**通用强制规则：**所有 SIP response 必须按 CSeq method、Via branch、Call-ID、From/To tag、方向和事务上下文归属。200 是状态码，不是“业务成功”通用结论；REGISTER、INVITE、CANCEL、BYE 的 200 各自代表不同事务结果。

### 4.4 SDP：保留每版 Offer/Answer 和每个媒体行

必须保留每次 SDP 出现的 revision/来源帧，不只保留最后一份文本摘要。逐个 m-line/MID 解析：

- 媒体类型与传输协议、端口、端口 0 拒绝状态。
- session/media 级 c= 地址；继承关系要可解释。
- a=sendrecv/sendonly/recvonly/inactive 等方向属性。
- rtpmap 的动态 payload type、codec、clock rate、channels。
- fmtp、rtcp、rtcp-mux、rtcp-fb 等影响媒体解释的属性。
- offer/answer 的对应关系、每个 m-line 的协商状态，以及 re-INVITE/UPDATE 后生效版本。

音频和视频独立；某条 m-line 没有 RTP，不能让整通电话或其他媒体行自动判失败。

### 4.5 RTP：按媒体腿、方向、SSRC 和当前 SDP 版本关联

每条媒体腿至少区分本地/远端方向、观察点、实际五元组、SSRC、payload type、序列号、时间戳、包数和时间覆盖。关联顺序：

1. 选择该时刻有效的 SDP revision 与 m-line/MID。
2. 比较 SDP 宣告 endpoint 与观察到的 RTP tuple。
3. 检查 payload type 是否能映射到该版本 SDP 的 codec。
4. 分方向检查 SSRC、序列范围、到达间隔和媒体持续时间。
5. 允许 NAT、SBC、RTP relay 的解释性映射，但每条映射必须有观察点/拓扑/对端证据；不能因为 tuple 不相等就直接报错，也不能只凭时间接近强行关联。
6. Early media 和最终应答后的 connected media 分开统计；多 fork、多 m-line 互不覆盖。

RTP 到达抓包接口只能证明“该观察点看到了包”，不能证明应用 socket 已读取、媒体引擎已消费或终端扬声器已播放。

### 4.6 RTCP：报告者与被报告源必须分开

解析 compound 内每个子包、子包 offset 和报告块。至少保留：

- SR/RR/SDES/BYE/APP 类型和长度。
- packet sender / reporter SSRC。
- 每个 report block 的 report target/source SSRC。
- fraction lost、cumulative lost、extended highest sequence、interarrival jitter、LSR/DLSR 等字段。
- 报告方向、媒体腿、统计窗口、单位和来源。

**无可正确关联的 RR/XR 时，不生成接收端丢包、jitter 或 MOS 的推断。** 单点 RTP 序列缺口只称为观察点的“缺口候选”，不自动等同路径端到端丢包率。

### 4.7 Diameter 与辅助协议

现场样本确实观察到 SCTP、Diameter Base、Cx/Sh；它们作为辅助控制面证据纳入流程，但不能仅按时间或用户 IP 推断用户身份或呼叫绑定。必须保存 SCTP association、Diameter transaction/应用标识和明确关联键。

DNS、NTP、SNMP 等只在样本实际观察到、且确实能帮助解释当前故障时进入报告。SNMP community、认证头、真实用户标识和敏感 AVP 不得展示或写入普通日志。

TLS/SIPS、IPsec、SRTP、DHCP、SIP/TCP、RTCP-XR、IGMP/MLD、MCPTT 等在当前样本中未观察到或属于条件性范围：保持候选，不宣称已实现，也不因一份抓包未出现就断言部署环境不存在。

## 5. 首批常见故障目录（按症状和阶段，不追求规则数量）

| 层次 / 阶段 | 故障症状 | 先核对的证据 | 结论边界 |
|---|---|---|---|
| Capture | 没有 INVITE / 没有 RTP | 接口、时间窗、方向、过滤、VLAN、snaplen、drop | 先说“当前点未见”，不直接归责终端 |
| Capture | SIP/RTP 单向可见 | ingress/egress 镜像、非对称路由、多个采集点和时钟 | 分清真实单向与采集单向 |
| ARP/IP | ARP 无可见响应、ICMP unreachable/time-exceeded | 请求/响应帧、VLAN、下一跳、方向 | 没看到响应不代表网络中必然没有响应 |
| UDP | 应用事务没有匹配响应 | datagram、事务标识、时间窗口、反向采集覆盖 | UDP 业务不一定设计为每包响应 |
| TCP | SIP 消息断裂或多消息粘连 | 握手、序列空间、重组缺口、Content-Length、捕获截断 | 先判 stream completeness，再判 SIP 超时 |
| SCTP | Diameter 消息不完整 | association、TSN、stream、DATA chunk/reassembly | 区分传输缺片与 Diameter 事务不完整 |
| SIP REGISTER | 反复 401/407、注册未确认、刷新失效 | Challenge/Authorization、CSeq、Contact/Expires、响应文本 | 不能把一次 401 直接判为失败 |
| SIP INVITE | 停在 100/180/183/最终响应 | transaction branch、CSeq method、方向、超时窗口 | 说明最后可观察阶段，根因仍需证据 |
| SIP PRACK | 183/100rel 后 PRACK 缺失或 RAck 不匹配 | RSeq、RAck 中的 RSeq/CSeq/method、事务方向 | 只对可靠临时响应场景触发 |
| SIP ACK | INVITE 2xx 后未观察到 ACK | 对应 Dialog、方向、观察点、ACK 超时范围 | 不能因当前点未见就断言对端未发送 |
| SIP CANCEL | CANCEL 200 被误标为接通 | CANCEL CSeq method 与原 INVITE 的最终响应 | CANCEL 200 不等于 INVITE 200 |
| SIP fork | 多分支被合并或释放错误 | To-tag、ACK/BYE 与各 Dialog 归属 | 每个分支独立 |
| SIP BYE | 挂断后媒体合同未关闭 | BYE/200(BYE) 是否匹配正确 Dialog | 不要用另一分支的 BYE 关闭当前分支 |
| SDP | codec/PT 不匹配、地址/端口不符、m-line 无媒体 | 当前 revision、offer/answer、m-line/MID、方向和 payload map | 不只检查最初 INVITE 的 SDP |
| RTP | 无媒体 / 单向媒体 | SDP 版本、双向观察点、媒体腿、NAT/SBC 映射 | RTP 可见不等于播放成功 |
| RTP | 序列缺口、SSRC/PT 变化、疑似端口复用 | 时间线、媒体腿、SSRC、PT、capture completeness | 输出候选，不将单点统计当作端到端质量 |
| RTCP | 无 RR、reporter/target 错配 | compound 子包、report block、SSRC、方向、窗口 | SR/SDES 不足以推出接收端质量 |
| Diameter | 请求无答案、应用/事务不匹配 | SCTP reassembly、Diameter command/application/transaction | 缺少拓扑和身份映射时不推断业务归属 |

这张目录是首批故障覆盖范围，不代表每个条目都已经变成 active 规则。当前实现的规则状态以 JSON 目录为准。

## 6. 知识库与风险模型

### 6.1 单条规则的最低数据合同

每条规则必须包含：

- 稳定 rule_id、版本、协议、业务阶段、症状标题。
- 触发条件、前置条件、适用观察点/传输、时间窗口。
- 必需正证据（帧号、字段、方向、offset）和关联依据。
- 反证条件、缺失证据、捕获质量限制。
- 风险严重度、置信度、证据完整度，三者分别保存。
- 1–3 项下一步检查：检查对象、操作建议、期望观察结果。
- 参考标准/上游 issue/现场工单来源及日期。
- 正例、反例、边界例、误报相似例和当前验证状态。

### 6.2 风险等级与证据质量不可混为一个分数

| 属性 | 建议枚举 | 含义 |
|---|---|---|
| Severity | CRITICAL / HIGH / MEDIUM / LOW / INFO | 故障若成立，对业务的影响等级 |
| Confidence | HIGH / MEDIUM / LOW / UNKNOWN | 现有证据对该判断的支持程度 |
| Evidence completeness | COMPLETE / PARTIAL / POOR | 抓包是否覆盖关键接口、方向、时间和所需字段 |
| Evidence class | OBSERVED / DERIVED / HYPOTHESIS | 直接观察、可复算推导、待外部验证假设 |
| Validation status | RESEARCH_ONLY / SYNTHETIC_REGRESSION / FIELD_CONFIRMED / PRODUCTION_VERIFIED | 规则自身经过的验证阶段 |

例如“媒体中断”可能是 HIGH 严重度，但若只在单向镜像点没看到 RTP，则置信度应 LOW、完整度 POOR、结论为 HYPOTHESIS，而不是直接写“防火墙阻断”。这能让运维人员知道优先级，也知道证据不足。

### 6.3 升级规则状态的门禁

\`RESEARCH_ONLY → SYNTHETIC_REGRESSION → FIELD_CONFIRMED → PRODUCTION_VERIFIED\`

- 合成 PCAP 只允许升级到 SYNTHETIC_REGRESSION。
- FIELD_CONFIRMED 必须有授权脱敏现场报文或工单证据、采集点信息、正反例和可回溯帧。
- PRODUCTION_VERIFIED 必须有目标部署版本、真实拓扑和运维结果复核；不能由 CI 单独证明。
- 每次规则变更同时检查 false positive / false negative、capture-incomplete、单向抓包、fork、NAT 和类似响应码误判。

## 7. 成熟开源工具取长补短：已知职责，不重复造轮子

| 工具 | 借鉴的能力 | 本项目采用边界 |
|---|---|---|
| Wireshark / TShark | 多协议 dissector、逐帧字段/值/offset、过滤、PDML/EK/fields | 继续作为固定测试 oracle；生产 CLI Adapter 需单独过许可、部署、资源和隐私门禁 |
| sngrep | SIP 呼叫列表、ladder、Dialog/fork 与媒体快速检查 | 借鉴操作路径；不复制 GPL 代码，不要求它承担完整 IMS 跨协议解析 |
| VoIPmonitor Sniffer | SIP/RTP/RTCP 方向统计、媒体腿、症状式采集/音频排障 | 借鉴采集质量优先、方向、NAT/端口映射与 RTCP 语义；不复制商业 GUI 或私有阈值 |
| HOMER | HEP 多采集点和按数据类型/观察点组织数据 | 借鉴 CaptureObservation/sensor 数据维度；不把完整观测平台作为本地 PCAP Preview 依赖 |
| SIPp | 可重复生成 REGISTER、认证、INVITE、PRACK、CANCEL、fork、BYE 和媒体场景 | 作为合成测试发生器，不是 parser，也不构成现场证据 |

外部问题证据给本项目的实际修正：

- VoIPmonitor 官方排障路径先检查采集接口是否真正收到流量、RX drop、SPAN ingress/egress、VLAN 与 snaplen；单向音频须分别统计两个 RTP 方向。
- Asterisk issue #1847 说明 NAT/SNAT 可能改变实际 RTP source port；所以 SDP endpoint 与 observed RTP tuple 应并列，不可简单做严格相等判断。
- Asterisk issue #2065 说明主机抓包看到 RTP 并不证明应用媒体引擎已读取；报告要区分网络可见、socket 接收、应用消费和终端播放。
- sngrep issue #466 涉及单个 TCP stream 中多条 SIP message 的 framing；因此要验证 stream reassembly 与 Content-Length framing，不能按 TCP packet 一包一条 SIP message。
- HOMER 的 HEP 观测模型提醒多采集点身份/时间是数据来源维度；不同观察点的相同 SIP 事件不能未经规则就重复或合并。

这些 issue 与官方手册证明“这种故障/工作流确实存在”，不证明其发生率、市场份额或所有调度现场都相同。不得把单个 issue 直接当成全量产品需求。

## 8. 分阶段执行路线与退出条件

| 顺序 | 工作包 | 具体工作 | 退出条件 |
|---|---|---|---|
| 0 | GitHub 基线同步 | 更新机器状态、入口文档、架构增量文档和会话交接 | 新会话只看到一个正确主工作包和最新 SHA |
| D1-A | 现场字段/值/offset 对拍 | 在授权受控环境，用脱敏现场 IMS PCAP 对固定版本 TShark 比对协议、frame、field、value、offset | 未解释差异全部有分类；原始 PCAP 不进入公共仓库/CI |
| D1-B | 成熟工具同语料运行对照 | 对 PR #39 语料固定版本运行 sngrep、VoIPmonitor；用 HEP 输入 HOMER；SIPp 场景作为生成来源；TShark/NetParse 做字段 oracle | 每项记录实际 binary/version、hash、命令、配置、可观察输出、盲区、差异和回归 ID；没有合法运行环境就标 BLOCKED |
| D1-C | Decoder Adapter ADR | 许可证/分发、Windows/Linux、用户安装方式、进程隔离、超时/取消/清理、输出限额、隐私、失败回退 | ADR 明确批准或明确不采用；通过前生产 decoder 保持 NOT_SELECTED |
| D2 | 统一数据合同 | 固定 CaptureObservation、FrameEvidence、ProtocolFact、StateObject、CorrelationEdge、DispatchCall、Finding | ID/时间/方向/帧号/offset/来源/UNKNOWN/INCOMPLETE 均可追溯；旧 TCP API/Golden 不回归 |
| D3 | 生命周期模块化 | 先 SIP transaction/registration，再 Dialog/fork，再 SDP timeline，再 RTP/RTCP media leg，再 SCTP/Diameter 和 DispatchCall | 每个状态模块有正/反/边界测试；一个职责一个 PR；兼容 facade 保持可用 |
| D4 | 规则逐条验收 | 先验证现有 12 条 active，再决定是否增加规则 | 正例、反例、缺包、截断、单向、误关联通过；验证状态按证据升级 |
| D5 | 运维工作台 | 抓包概况、业务/通话列表、通话详情三屏；中英双语；高级字段可展开 | 普通运维先看到阶段、风险、证据、缺口、下一步；专业字段不阻塞基本排障 |
| D6 | 条件性扩展 | 仅按新现场样本/工单加入 DHCP、TLS/SRTP、组播、H.248、ISUP/MCPTT 等 | 有真实需求证据和明确整合缺口；不做无差别协议大全 |

### 当前可直接执行的下一步

1. 以 PR #39 的 deterministic corpus 为共同输入，完成 D1-B 中可合法运行的工具实际对照；每个工具按它真实职责比较，不做“所有工具协议覆盖率排行”。
2. D1-A 仍等待可用的授权、脱敏 IMS 现场 PCAP；没有样本就保持 BLOCKED，不拿通用 TCP/DNS PCAP 冒充。
3. 对 D1-B/D1-A 形成的差距，确定 D1-C 的生产解码器决策；如无足够证据，继续 NOT_SELECTED。
4. 门禁未通过前，不启动大规模拆分或增加新协议；可以做隔离、无副作用的合同测试设计，但不能把设计写成已交付能力。

## 9. 首期 UI 输出要求：让非专家能看懂

默认报告只展示：

- **通话阶段：** 注册、呼叫中、振铃进展、早期媒体、已应答、媒体异常候选、释放、未完成/证据不足。
- **最重要的风险：** 影响程度、判断置信度、抓包完整度分别显示。
- **证据：** 关键帧、时间、方向、协议阶段；点击再展开字段/Hex/offset。
- **下一步：** 最多 1–3 项检查，写清楚去哪里查、预期看到什么。
- **不能确定的地方：** 明确“当前抓包不能证明什么”，避免把未观察到变成设备故障结论。

不在首屏铺满 RFC 字段、AVP 列表和解码树；保留专业详情供需要的工程人员展开。中英文术语统一复用现有 i18n 词库。

## 10. 隐私、安全和工程约束

- 原始现场 PCAP 曾包含 SIP Digest 与明文 SNMP community；不得提交公开 GitHub、公开 CI artifact、普通日志或外部 SaaS。
- 公共测试语料只使用合成或经过授权且充分脱敏的数据；manifest 不含真实号码、认证字段、私有地址和敏感 payload。
- 不复制第三方 GPL/AGPL 源码，也不自动捆绑工具二进制；项目自身 LICENSE 仍是仓库 owner 决策（K5）。
- 不使用 WSL；优先沿用 GitHub 原生分支/PR 工作流。
- 不改历史 release snapshot；不把 Preview 标记为生产发布。
- 每次代码 PR 必须跑当前 exact HEAD 的 Parser CI、Project Integrity、适用 oracle 和相关性能/资源门禁。
- 每个会话结束前同步 PROJECT_STATE、入口索引和 dated handoff，并回读 GitHub 实际内容。

## 11. 本轮引用的可追溯公开证据

- VoIPmonitor 官方 Sniffer troubleshooting：<https://www.voipmonitor.org/doc/Sniffer_troubleshooting>
- TShark 官方手册：<https://www.wireshark.org/docs/man-pages/tshark.html>
- Asterisk issue #1847（NAT/RTP source port）：<https://github.com/asterisk/asterisk/issues/1847>
- Asterisk issue #2065（host capture 与应用消费的证据边界）：<https://github.com/asterisk/asterisk/issues/2065>
- sngrep issue #466（TCP stream 多 SIP messages）：<https://github.com/irontec/sngrep/issues/466>
- 成熟工具版本、许可和角色：docs/36 及 docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md。
- 现有运维工作流补充研究：docs/research/ims_dispatch_operator_workflow_research_2026-12-10.md。

**本文件的当前状态：** 架构与执行计划已更新；D1-A、D1-B、D1-C 仍按上表独立验收。任何文档更新都不自动代表 parser 功能完成或生产接受。
