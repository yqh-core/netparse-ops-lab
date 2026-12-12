# 有线调度通信运维：开源社区故障信号与能力整合复核（2026-12-13）

> 目的：把公开 issue、维护者解释、成熟工具能力和协议标准，转化为 NetParse 的可测试需求与集成边界。  
> 证据声明：单个 issue/功能请求仅是定性信号，不代表市场份额、客户数量、故障发生率或某部署环境的真实根因。

## 1. 本轮结论

NetParse 不应以“支持多少协议名称”或“重复实现多少解码器”衡量竞争力。更有价值的差异是：在同一套可追溯证据模型上，把抓包质量、承载层事实、协议状态机、业务阶段、常见故障提示和风险检查串起来，并对“无法确认”给出清晰原因。

成熟工具分工应保持清楚：

- Wireshark/TShark：字段/偏移对照、独立 dissector oracle 和专家复核。
- sngrep：SIP Call List、事务/呼叫梯形图和快速定位参考。
- SIPp：生成 REGISTER/INVITE/180/200/ACK/BYE 等可重复场景；是流量/场景发生器，不是真实故障自动诊断器。
- VoIPmonitor：媒体侧运维问题参考，尤其是单向 RTP、NAT、VLAN/接口差异、relay 改写等检查。
- heplify：可选的采集/转发组件，已覆盖分片处理、重复包抑制、SIP-over-TCP 重组、Diameter TCP/SCTP、HEP fan-out 和运行指标。
- HOMER：HEP 接收、存储、查询和关联工作流参考；不是把原始 PCAP 自动转成正确业务结论的替代解析器。

本项目优先建设“证据→阶段→Finding→下一步检查”，而不是克隆上述产品。

## 2. GitHub 社区的具体故障/需求信号

| 来源 | 时间与信号 | 证据等级 | 转化为 NetParse 的约束 |
|---|---|---|---|
| [sngrep #466](https://github.com/irontec/sngrep/issues/466) | 2023-12-07：TCP 承载 SIP 时，一个字节流/数据段中可能出现多条 SIP 消息；用户报告只显示第一条 | C：单个可复现报告 | TCP 字节流重组后必须按 SIP framing 拆分多消息；不得用包边界或 PSH 作为 SIP 消息边界 |
| [RFC 3261 §7.5 / §18.3](https://www.rfc-editor.org/rfc/rfc3261) | stream-oriented transport 中使用 Content-Length 找到每条 SIP message 的结束位置 | 标准依据 | TCP 重组与 SIP framing 分层；分别测试一条消息跨多个 TCP segment、多个消息合并、头/体分割、缺失/冲突长度和截断 |
| [sngrep #499](https://github.com/irontec/sngrep/issues/499) | 2024-10-15：IP 分片首片可能不包含 UDP/TCP 端口，导致应用识别信息缺失 | C | L3 fragment facts 与 L4 decode eligibility 分开；未完成重组时标注 incomplete/unknown，不把“未识别 SIP”当成“网络无 SIP” |
| [sngrep #505](https://github.com/irontec/sngrep/issues/505) | 2025-04-01：用户使用 \`any\`、bond 和 slave interface 时看到重复包 | C；需注意维护者解释 | 维护者说明 \`any\` 是 libpcap 特殊接口，具体选择由 libpcap 决定，并建议显式选择 slave/bond。它不是简单的 sngrep parser bug。NetParse 应保留 sensor/interface/Section/方向 provenance，并提供重复观察候选，而不是无条件删包 |
| [sngrep #428](https://github.com/irontec/sngrep/issues/428) | 2023-02-07：多个 HEP Agent/代理观察同一 SIP 消息，呼叫视图出现重复 | C | 区分同一采集点重复报文、TCP 重传、多个观察点同内容报文；去重聚类不能丢失来源证据 |
| [sngrep #510](https://github.com/irontec/sngrep/issues/510) | 2025-06-19：SCTP 支持功能请求 | C | SCTP 可列入承载层能力路线，但实现 association/stream/chunk/PPID 等自己的语义；是否进入当前部署主线须由现场 PCAP 证实 |
| [sngrep #408](https://github.com/irontec/sngrep/issues/408) | 2022-07-16：用户报告重传/乱序时呼叫流程视图出现重复箭头 | C，且报告对应旧版本 | 原始报文、TCP retransmission、SIP transaction/dialog event 必须分开；不把旧 issue 当成当前版本缺陷或发生率证据 |
| [VoIPmonitor 单向音频排查](https://www.voipmonitor.org/doc/Sniffer_troubleshooting) | 文档列举 SPAN 只镜像一个方向、SIP/RTP 在不同接口或 VLAN、NAT/media relay 改写等因素 | B：厂商运维文档 | ONE-WAY-RTP 首先报告观察点/接口/方向的包数与 SDP 合同；单点只看到一个方向，不证明终端真实单向音频，也不证明网络丢包 |
| [heplify v2 README](https://github.com/sipcapture/heplify) 与 [2.1.2 Changelog](https://github.com/sipcapture/heplify/blob/master/CHANGELOG.md) | 2026-11-25 发布记录含 IPv4 分片修复；README 声明 TCP SIP reassembly、IP defrag、capture-layer dedup、Diameter TCP/SCTP、HEP fan-out、Prometheus metrics | B：上游实现/发布资料 | 将其列为采集/解码能力对照与可选集成候选；先对比输入输出、边界、版本、部署和数据安全，不重复造轮子 |
| [SIPp 3.8.0](https://github.com/SIPp/sipp/releases/tag/v3.8.0) | 可用脚本/场景重复生成 SIP 信令并驱动 RTP 测试 | B：上游发布资料 | 用于合成 REGISTER/呼叫/释放正反例和异常时序；不能替代现场 PCAP 验证 |
| [HOMER 11.0.391](https://github.com/sipcapture/homer/releases/tag/11.0.391) | HEP 采集/存储/查询与安全基线持续演进 | B：上游 release/安全修复 | 只作为 HEP 平台候选；部署前完成版本、安全、权限、查询限制、数据驻留和资源验证，不把它视为 NetParse parser |

### 2.1 对 sngrep #505 的解释限制

该 issue 的维护者回复指出，\`any\` 是 libpcap 提供的特殊 capture interface，sngrep 无法控制该接口选择哪些底层接口；建议将 capture interface 显式设为某个 slave 或 bond。该案例提醒我们：**看起来像 parser 重复的现象，可能来自抓包接口选择/采集语义。** 产品应先显示观察来源和接口，再判断重复关系，不能仅凭 payload/hash 删除。

### 2.2 heplify 能力和许可边界

heplify README 声明其具备分片处理、重复包抑制、SIP-over-TCP 重组、Diameter over TCP/SCTP、HEP collector/fan-out 和 Prometheus 采集指标；2.1.2 changelog 在 2026-11-25 记录了 IPv4 fragment 边界修复。它适合评估为采集/转发侧可选组件，不能直接替代离线 PCAP 中 NetParse 对呼叫阶段和证据链的分析。

heplify LICENSE 为 AGPL-3.0。任何二进制打包、源码修改、网络服务部署或分发决策都必须单独完成许可证与义务审查；本轮不引入该运行时依赖，也不拷贝其代码。

### 2.3 VoIP 运维论坛中的现场排查经验

| 来源 | 观察到的现象/排查方法 | 证据等级 | 产品设计落点 |
|---|---|---|---|
| [r/VOIP：One-way audio issue](https://www.reddit.com/r/VOIP/comments/14zhwrr/) | 2023-07：终端侧抓包能看到 RTP，但用户仍无声音；讨论涉及非对称路由、SIP/SDP 地址/端口、防火墙在抓包点之后丢弃报文 | C：单一现场讨论 | 明确“抓包点看见”不等于“应用收到/播放”；提示核对抓包钩子位于主机防火墙/协议栈的哪个位置 |
| [r/VOIP：intermittent one-way audio](https://www.reddit.com/r/VOIP/comments/1qc0iwq/) | 2026-01：路由器 WAN 侧可见 RTP 外发，PBX 未收到；回复建议在目的端先抓包，再按相邻网络边界逐跳定位 | C | 多观察点排查采用“最后一个看到报文的位置 / 第一个未看到的位置”；前提是方向、过滤器、时间和抓包完整性可比较 |
| [r/CiscoUC：One Way Audio Call](https://www.reddit.com/r/ciscoUC/comments/1bdbsdq/) | 2024-03：报告 SDP/200 OK 中媒体端口与对端实际看到的端口不一致，讨论 NAT、SIP ALG、Firewall/Load Balancer 改写；建议比较设备前后 SIP/SDP 与 RTP | C | 建立 SDP advertised tuple 与各观察点 observed RTP tuple 的差异证据；不能只在一个点判定根因。不同网络中 ALG 配置结果可能相反，不能输出“一律关闭 ALG”的硬编码建议 |
| [FreePBX Community：No progress tone / missing audio](https://community.freepbx.org/t/no-progress-tone-when-dialling-out/90111) | 2023-05：讨论围绕 NAT 公网地址、local network、RTP 端口范围、SIP ALG 和注册计时器等配置展开 | C | 建议必须联系部署配置/设备日志；相同表象不能只靠 PCAP 选择某一个配置根因 |
| [r/VOIP：hands-on troubleshooting](https://www.reddit.com/r/VOIP/comments/1wcmtgl/) | 2026-09：运维人员讨论同时使用 SBC/设备日志、RTCP 和 PCAP；日志用于时间/历史，抓包用于核验信令阶段和对外争议 | C | 设计上同时容纳 PCAP 证据和人工导入的设备日志/计数器；本轮不增加日志采集器，先定义时间/来源/关联边界 |
| [r/VOIP：How do you troubleshoot a SIP trunk?](https://www.reddit.com/r/VOIP/comments/owr7ah/) | 2021-08：入门排查顺序包括 registration、入/出呼叫、呼叫进度与释放、RTP/codec 协商和运营商日志 | C | 佐证面向普通运维人员的工作入口应按注册、呼叫建立、进度、媒体和释放排列，而不是要求用户先选专业协议解码器 |

这些论坛内容是个人经验和个案，不证明任何根因的发生率。它们共同强调两个产品约束：

1. **比较前后观察点，不要从单点“看见/没看见”直接推断端到端结果。** 必须检查 capture direction、interface、过滤器、snaplen、drop counter、时间戳和路径位置；没有可比较的观察范围时显示 NOT_COMPARABLE。
2. **建议应是可验证的下一步，而不是固定配置口号。** 例如“比较 SBC 前后的 SDP connection/media 地址端口与 RTP tuple”，比“关闭 SIP ALG”更稳健；是否调整 NAT/ALG/RTP port range 需要结合设备配置、拓扑和两侧证据。

## 3. 对现有架构的映射

公开问题转化为可测试要求，而不是未经验证地增加 active KB 规则：

1. **CaptureContext / Observation Quality**：记录 capture、sensor、PCAPNG Section、interface、LinkType、方向、过滤器、snaplen/wirelen、时间戳可用性和丢包计数来源。不同接口/采集点的报文可聚类，但每条原始证据和来源必须保留。
2. **L2/L3**：Ethernet/VLAN/QinQ、SLL/SLL2、IPv4/IPv6 fragment facts 与 truncation。未重组或不完整报文必须阻止错误进入应用层结论。
3. **Transport**：
   - UDP：以 datagram 为界，记录长度、checksum/fragment 相关事实；没有完整观测时不把无报文说成 loss。
   - TCP：先序列号重组为 byte stream，再由 SIP Content-Length 拆分多条 SIP message；显式处理 gap、overlap、retransmission、FIN/RST、tuple reuse 和资源上限。
   - SCTP：独立处理 association/stream/chunk/PPID/TSN；不把 SCTP 当成 UDP 或 TCP 的变体。缺少 I-DATA/fragment 支持时必须明确标注 unsupported/incomplete。
4. **SIP/SDP**：事务、Dialog、fork、REGISTER 生命周期和呼叫阶段分别建模；180/183/PRACK/200/ACK/CANCEL/487/BYE 不应混成简单的“请求/响应列表”；SDP revision、m-line/MID/BUNDLE、媒体方向和端点协商必须先于 RTP 归属。
5. **RTP/RTCP**：按 observation、MediaSection、方向、SSRC/PT/epoch 关联；序列 gap/jitter 候选不直接等价于端到端丢包或音质差；RTCP reporter 与 report target 不可混为一谈。
6. **跨观察点**：同一内容在多个 agent 出现时保留观测关系。没有可靠 ClockEvidence、设备/接口身份和拓扑证据时，不做跨点时延/抖动/丢包计算，也不把两侧缺报文直接判为网络丢包。
7. **资源与安全**：大文件、乱序/恶意长度、长时间 capture、重复数据和超长消息都要有确定性内存/时间/证据预览上限；超限时保留 header/session facts 并输出 incomplete，而不是静默丢弃或无界缓存。

## 4. 故障知识库治理

每条规则沿用统一模板：

- 协议/业务阶段和适用前提；
- 触发条件及最小阈值，阈值需要有标准、工具对照或样本依据；
- 必要证据（帧、字段、方向、观察点、Section/interface、时间戳完整度）；
- 反证与常见误报边界；
- Severity、Confidence、Completeness 分开；
- 事实类型 OBSERVED / DERIVED / HYPOTHESIS 分开；
- 最多 1–3 个普通运维人员能执行的下一步检查；
- 可重放的 positive / negative / unknown / truncated / malformed fixtures；
- 标准、上游工具版本、证据来源、验证成熟度。

成熟度继续为 DRAFT → SYNTHETIC_PASS → TOOL_CORROBORATED → FIELD_CONFIRMED → PRODUCTION_VERIFIED。公开 issue 不能升级规则成熟度。本轮没有将任何规则升为现场或生产级；当前规则数量与证据状态以 \`PROJECT_STATE.json\` 为准。

## 5. 建议的执行顺序（不改变当前主线）

| 顺序 | 工作包 | 目标与退出条件 |
|---|---|---|
| P0 | B3-2 MediaLeg completeness + RTP Findings | 补缺失时间戳、多 Section/interface、capture completeness、epoch/evidence cap；修正并回归 RTP 方向诊断；所有 finding 有正反例和误报边界 |
| P0 | B3-3 RTCP reporter/target | 将 SR/RR reporter、report target、MediaLeg 和 observation scope 正确关联；不将接收报告值等同于音质或网络单点根因 |
| P0 | B3-4 cross-observation candidate | 复用 CaptureContext/ClockEvidence；无可信时钟或拓扑时保持 candidate/NOT_COMPARABLE |
| P0 | B4 business lifecycle | 建立 REGISTER → INVITE/早期媒体 → PRACK/应答/ACK → re-INVITE/UPDATE/hold → BYE/释放的一次业务时间线 |
| P1 | D2.5-A UDP/TCP/SCTP Findings | 复用现有 TCP 事实；三种承载独立语义、统一 Finding contract；优先高价值采集/传输风险 |
| P1 | D2.5-B multi-protocol KB | 把 capture、network、transport、SIP/SDP、RTP/RTCP 证据组合成有限且可解释的排查建议 |
| Gate | D1-A / D1-C | 授权脱敏现场 PCAP 对拍和生产 decoder/部署许可 ADR；未通过前不宣称生产就绪 |

暂停无现场或社区依据的全面 DNS/DHCP/OSPF/HTTP 扩张；也不复刻完整 HOMER、VoIPmonitor 或 Wireshark。未来扩展协议按真实业务抓包与可验证需求排序。

## 6. 本轮可复核来源

- sngrep issue #466 / #499 / #505 / #428 / #510 / #408：见上表直接链接。
- [sngrep TODO](https://github.com/irontec/sngrep/blob/master/TODO)：TCP SIP framing、fragment order、内存、RTP direction 与 RTCP parser 的维护线索。
- [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261)：SIP stream framing 与 Content-Length；[RFC 3264](https://www.rfc-editor.org/rfc/rfc3264)：offer/answer direction rules；[RFC 8866](https://www.rfc-editor.org/rfc/rfc8866)：SDP direction attributes and defaults。
- [VoIPmonitor Sniffer Troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting)：单向媒体与采集/接口/NAT 诊断。
- [heplify README](https://github.com/sipcapture/heplify) / [CHANGELOG](https://github.com/sipcapture/heplify/blob/master/CHANGELOG.md) / [LICENSE](https://github.com/sipcapture/heplify/blob/master/LICENSE)：采集能力、版本修复和 AGPL-3.0 边界。
- [HOMER](https://github.com/sipcapture/homer) / [11.0.391 release](https://github.com/sipcapture/homer/releases/tag/11.0.391)：HEP 平台和安全维护。
- [SIPp](https://github.com/SIPp/sipp) / [3.8.0 release](https://github.com/SIPp/sipp/releases/tag/v3.8.0)：可重复信令/媒体场景生成。

**结论边界：** 本报告是工程需求信号与能力映射，不是统计意义上的市场规模或客户故障频率研究。后续以授权现场样本、多个独立来源、固定工具版本对拍和可复现回归进一步验证。


## 7. 本轮实现反馈（2026-12-13）

对单向 RTP Findings 增加 SDP 合同前提的修正已由 PR #126 合并（main SHA e7abb4f836727d9ac395e9a7e9d0f4f5a3cc2fb4）。此修正将论坛/工具中的“单向观察”经验约束为：必须先确认最终有效 SDP 是否允许双向 RTP，再对照当前 capture scope 实际可见的方向；合法 sendonly/recvonly 不应作为单向媒体故障提示。RFC 3264/8866 为方向属性解释依据。规则仍为 synthetic_regression_only。
