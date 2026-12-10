# 有线调度 IMS 通信运维需求与协议清单

**建立日期：2026-12-10**  
**状态：需求/协议初稿，等待完整现场 PCAP/PCAPNG 校准**  
**业务范围：有线调度终端从网络接入、IMS 注册、呼叫建立、媒体通话到释放的完整运维分析。**

> 本文是基于 IMS/SIP 标准、开源工具和公开运维问题建立的候选模型。它不是对用户现场配置、厂商私有接口或真实信令流程的断言。协议是否纳入首期，以用户提供的完整抓包和现场拓扑为最终依据。

## 1. 产品目标

把一次调度通话作为完整业务对象，关联不同协议层的证据，帮助运维人员快速回答：

- 终端是否完成网络接入和 IMS 注册？
- REGISTER 是否到达注册链路，挑战认证是否完成，服务路由是否建立？
- 呼叫请求是否发出、被谁接收/转发、在哪个环节获得响应或超时？
- 双方最终协商了什么媒体地址、端口、编码和收发方向？
- RTP 是否双向到达？是否存在明显丢包、乱序、抖动、长时间中断或单通？
- RTCP/RTCP-XR 是否报告质量问题？没有 RTCP 时，单靠 RTP 能确认什么、不能确认什么？
- BYE/CANCEL/响应是否正常完成？是否存在异常超时或会话刷新失败？
- 这些结论具体由哪些报文、字段、时间点和观察位置支持？

产品不是“多协议字段展示器”，而是**以调度业务流程为中心的通信故障定位工具**。普通运维用户先看结论和下一步检查，专业报文字段、标准引用和原始十六进制内容按需展开。

## 2. 协议候选分层

### 2.1 首期必须核验的端到端基础协议

| 分层 | 协议 | 在调度业务中的作用 | 处理要求 |
|---|---|---|---|
| 链路 | Ethernet、802.1Q VLAN | 识别链路类型、VLAN、MAC、帧长度和观察点 | 基础字段与截断/校验信息 |
| 网络 | IPv4、IPv6、ICMP/ICMPv6、ARP | 寻址、下一跳、不可达、路径和邻居解析 | 地址、方向、TTL/Hop Limit、分片/错误报文 |
| 传输 | UDP、TCP | SIP 与媒体承载的传输层；TCP 还涉及 SIP 消息分帧 | 五元组、长度、端口、重传/超时和 TCP 流；UDP 不可套用 TCP 结论 |
| 地址/服务发现 | DHCP、DNS（A/AAAA、NAPTR、SRV） | 终端地址配置、SIP 域名和服务器定位 | DHCP 租约链、DNS 事务及 SIP NAPTR/SRV 解析链 |
| 呼叫信令 | SIP | 注册、呼叫建立、应答、会话内控制和释放 | 事务、Dialog、头字段、响应码、重传、路由和时间线 |
| 媒体协商 | SDP | 协商媒体类型、地址、端口、编码、方向与 RTCP 属性 | 按每次 offer/answer 形成版本化媒体合同 |
| 媒体承载 | RTP | 实际语音/媒体包 | 按流/方向/SSRC 分析序列号、时间戳、Payload Type、到达间隔、丢包/乱序 |
| 媒体质量反馈 | RTCP | Sender/Receiver Report 和媒体交付质量反馈 | 解析丢包、抖动、收发计数、LSR/DLSR 等，并关联 RTP |
| 终端按键/电话事件 | RTP telephone-event（常见 RFC 4733） | DTMF 等带外电话事件 | 通过 SDP 动态 Payload Type 映射后再解释 |

**承载关系要点：**

- SIP 可通过 UDP、TCP 或安全传输承载；不能仅凭端口号推断真实承载。
- SIP over TCP 必须按 TCP 字节流重组并遵循 SIP 消息长度/分帧规则；一个 SIP 消息可能跨多个 TCP 报文，多个消息也可能出现在同一连接中。
- RTP/RTCP 在常见部署中使用 UDP，但实际端口通常由 SDP 协商；不要把 RTP 限定为固定端口或只抓 UDP/5060。
- SDP 描述媒体会话，不是媒体包本身。RTP 的动态 Payload Type 必须结合最终生效的 SDP `a=rtpmap`/`a=fmtp` 等信息解释。
- RTP/RTCP 可使用不同 UDP 端口，也可能通过 `rtcp-mux` 复用同一端口；以 SDP 和实际报文共同确认。
- SIP 的 401/407 挑战不应单独判定注册/呼叫失败；必须沿后续请求、CSeq、事务和最终响应继续跟踪。

### 2.2 按现场证据启用的安全与 IMS 核心网协议

| 协议/接口 | 可能所在位置 | 何时纳入 | 说明 |
|---|---|---|---|
| TLS / SIP over TLS | 终端—SBC/P-CSCF 或代理链路 | 抓包显示 TLS 承载 SIP | 没有解密材料或 TLS 终止点抓包时，只能分析握手/传输元数据，不能声称已解析 SIP 内容 |
| IPsec ESP / IMS Security Agreement | UE—P-CSCF 等 IMS 接入安全链路 | 现场使用 IMS-AKA/IPsec 安全协商且抓包可见 | ESP 可能隐藏上层内容；需有 SA/终止点证据，不能把 ESP 当普通 UDP/TCP |
| SRTP | 媒体链路 | SDP/实际 RTP 证据显示安全媒体 | 无密钥时分析包数、方向、时序和可见头部；不尝试宣称已解析语音负载 |
| RTCP-XR（RFC 3611） | 媒体质量反馈 | 现场发送 RTCP-XR 或网元输出相关报告 | 可补充丢包、时延、抖动缓冲等质量信息 |
| Diameter / Cx、Dx、Sh、Rx 等 | IMS 核心网及策略/QoS接口 | 提供了核心网侧抓包，且需要解释 HSS/AS/策略控制交互 | 通常不在单纯终端侧抓包中；需同时关注 TCP/SCTP 承载和 AVP 语义 |
| SCTP | IMS/运营商核心网或信令接口 | 实际抓包确认有 SCTP | 不预设终端注册/通话一定使用 SCTP |
| H.248/Megaco、MGCP | 媒体网关控制链路 | 通话经过 MGW/媒体网关且采集点覆盖控制面 | 与 SIP 终端信令分开建模 |
| ISUP / SIGTRAN（如 M3UA/SCTP） | IMS 与传统电路交换网络互通边界 | 实际存在 PSTN/SS7 网关互通且抓包可见 | 作为条件扩展，不进入所有终端呼叫的默认流程 |
| SIPREC（RFC 7866） | 录音/媒体复制链路 | 现场存在会话录制服务器 | 录音数据涉及隐私，默认不保存/播放媒体内容 |
| MCPTT 专用呼叫/媒体平面控制 | 任务关键/集群对讲系统 | 只有现场功能与协议证据证明采用 3GPP MCPTT 时 | 3GPP TS 24.379/24.380 可作参考，但不能把 MCPTT 直接等同于有线 IMS 调度 |

### 2.3 辅助运维证据

| 资料 | 用途 | 边界 |
|---|---|---|
| NTP 时间同步 | 多采集点时间偏移校准，解释时序差 | 需要设备时钟/校准证据，不能仅凭报文时间猜测偏移 |
| SNMP 计数器 | 接口丢包、错误、队列/CPU 等设备侧佐证 | 通过用户提供的设备日志/导出数据关联，不要求首期实现完整 SNMP 管理平台 |
| Syslog/设备日志 | IMS/SBC/交换机/防火墙事件和会话日志 | 作为可选证据源，和 PCAP 时间线对齐 |
| 配置/拓扑/地址映射 | SIP 路由、NAT、SBC、接口与媒体锚点 | 用户提供的配置/拓扑必须标记来源和时间，不从 IP 猜设备身份 |

## 3. 从终端上线到挂断的候选业务流程

下面是用于整理抓包的参考骨架。现场可能存在额外网元、重试、代理、AS 触发、早期媒体、会话刷新、媒体重新协商或厂商扩展；具体时序以实际抓包为准。

### A. 网络接入与服务发现

1. 终端使用静态地址或 DHCP 获取地址、网关、DNS 等参数（若现场使用 DHCP）。
2. ARP/IPv6 ND 解析下一跳；链路可能有 VLAN。
3. 终端按配置或 SIP URI 域名进行 DNS 查询；IMS/SIP 域名可能涉及 NAPTR、SRV、A/AAAA。
4. 建立到 SIP 下一跳的 UDP/TCP/TLS 传输；若有 IPsec 安全协商，应单独关联。

### B. IMS 注册

1. 终端发送 SIP REGISTER。
2. 网络可能返回 401/407 challenge，终端随后带认证信息重发 REGISTER；IMS-AKA、安全协商或厂商扩展取决于实际部署。
3. 继续核对 REGISTER/响应中的 Contact、Expires、Path、Service-Route、P-Associated-URI、Route/Record-Route 及相关 IMS 头字段（仅分析实际出现的字段）。
4. 成功响应通常需要结合最终 200 OK、注册绑定和后续刷新确认。单独一个 401 不能判注册失败。
5. 如抓包包含 P-CSCF/I-CSCF/S-CSCF/HSS/AS 侧信令，再分析 S-CSCF 与 AS 的 iFC 触发、Diameter Cx/Sh/Rx 等核心网交互；终端侧抓包不一定能看到完整内部流程。

### C. 呼叫建立

常见 SIP 方法/响应包括：

- INVITE：发起呼叫，可能携带 SDP offer。
- 100 Trying：网络处理中。
- 180 Ringing / 183 Session Progress：振铃或会话进展；183 可能包含 SDP 和早期媒体。
- PRACK / 200 OK：当临时响应要求 100rel 时确认可靠临时响应。
- 200 OK / ACK：最终应答和确认；还要考虑多个 To-tag、呼叫分叉和多条对话。
- 401/407 及认证后的新 INVITE：不能把认证挑战和后续事务混为一条简单报文链。
- CANCEL / 487：呼叫取消和请求终止。
- UPDATE / re-INVITE：通话期间可能刷新会话或重新协商媒体。

### D. SDP 媒体协商

每个 offer/answer 都必须保留版本，不能只读取第一次 INVITE 的 SDP。

关键字段包括：

- `c=`：媒体连接地址。
- `m=`：媒体类型、端口、传输配置、Payload Type 列表。
- `a=rtpmap` / `a=fmtp`：编码名称、时钟频率、编码参数。
- `a=sendrecv` / `sendonly` / `recvonly` / `inactive`：媒体方向。
- `a=ptime` / `maxptime`：包化时长。
- `a=rtcp` / `rtcp-mux`：RTCP 地址/端口或复用。
- `a=mid`、`a=ssrc` 等媒体标识（出现时）。
- `m=` 端口为 0、媒体被移除、hold、多个 media section、后续 re-INVITE/UPDATE 等情况。

分析结果应给出“最终生效的媒体协商表”：每个媒体流双方的地址/端口、方向、协议、编码、Payload Type、RTCP 方式和来源报文。

### E. 语音媒体与质量

1. 根据最终 SDP 映射 RTP 流，不凭固定端口猜 RTP。
2. 按方向、五元组、SSRC 和有效的 SDP media section 建立媒体流。
3. 检查 RTP 首包是否出现、双向是否都有流量、序列号缺口/重复/乱序、时间戳、到达间隔、突发中断和持续时长。
4. 关联 RTCP Sender/Receiver Report、RTCP-XR（如存在），分析发送/接收计数、累计/区间丢包、jitter、LSR/DLSR 等反馈。
5. 根据动态 Payload Type 映射编码；检查双方最终交集及后续媒体协商变化。
6. 如果只有单点抓包，丢包结论要考虑本机抓包丢包、SPAN/TAP 镜像质量、offload、采集方向和截断；不能直接判某台交换机/防火墙故障。
7. SRTP/加密媒体在无密钥时只报告可观测的网络元数据，不宣称已经还原语音内容。

### F. 通话中的控制、挂断与注册释放

- 可能出现 re-INVITE、UPDATE、INFO、REFER、NOTIFY、SUBSCRIBE、MESSAGE、DTMF telephone-event 等控制消息；是否用于调度功能由抓包确认。
- 会话计时器可能使用 Session-Expires、Min-SE，并以 re-INVITE/UPDATE 刷新（RFC 4028）。
- 正常挂断常见 BYE / 200 OK；未接通取消、失败、超时和网络复位具有不同信令路径。
- 终端注销可能通过 REGISTER Expires: 0 或其他流程发生；不应要求每次通话结束都一定注销。

## 4. 调度业务专属行为：列为待识别，不预设协议

“调度”可能包含普通点对点呼叫，也可能包含组呼、强插/强拆、监听、代答、保持、转接、广播、抢权/发言权控制、DTMF 控制、录音和优先级策略。它们不一定都由基础 SIP/SDP/RTP 定义，也可能由 AS、SBC、厂商私有 SIP 头、XML/JSON body 或单独的 floor-control 协议实现。

当前只建立待识别清单。拿到抓包后按以下顺序确认：

1. 是否存在 SUBSCRIBE/NOTIFY、REFER/Replaces、INFO/MESSAGE 等 SIP 扩展消息？
2. 是否存在额外 Content-Type、XML/JSON body、厂商私有头字段？
3. 是否出现独立组呼服务器/调度台/媒体混音节点？
4. 是否有独立 floor-control 或媒体平面控制消息？
5. 是否能通过 Call-ID、对话 tag、业务号码/组号、SDP 媒体映射和时间线证明各消息属于同一次调度业务？

不要因标准中定义了 MCPTT，就把固定有线调度系统直接按 MCPTT 实现；只有现场证据支持时再引入对应规范。

## 5. 首期故障排查范围候选

以下为待实际报文确认的排查方向，不是已经验证的固定故障场景：

- 注册链路：DNS/下一跳错误、无响应、challenge 后无有效重试、Contact/Expires/Service-Route 异常、注册刷新/注销失败。
- 呼叫信令：INVITE 未到下一节点、路由/AS 处理异常、响应超时、认证重试、PRACK/183 处理、CANCEL/487、ACK 丢失或对话不一致。
- SDP/媒体协商：媒体 IP/端口不一致、编码交集为空、动态 Payload Type 映射错误、方向属性冲突、媒体流被移除或中途重新协商。
- RTP 媒体：没有 RTP、单向 RTP、媒体地址不匹配、流中断、明显序列号缺口/重复/乱序、包化时长或节奏异常。
- RTCP 质量：接收端报告丢包/抖动、双方报告不对称、RTCP 缺失或 RTP 统计与 RTCP 报告不一致。
- 释放链路：BYE/200 未闭合、CANCEL/响应异常、Session Timer 刷新失败、只看到单向挂断或抓包时间窗不完整。
- 抓包质量：只捕获单方向、漏抓动态媒体端口、时间不同步、镜像过载、截断、加密内容不可见。

每个诊断必须显示“抓包观察事实 / 推导判断 / 待验证假设”三类标签，不能把线索包装成根因。

## 6. 标准依据（实现前固定版本）

- 3GPP TS 23.228：IMS 架构（Stage 2）。
- 3GPP TS 24.228：IMS SIP/SDP 信令流程（Stage 3）。
- 3GPP TS 24.229：IMS SIP/SDP 呼叫控制协议（Stage 3）。
- 3GPP TS 24.379 / 24.380：仅在确认是 MCPTT 相关功能时参考呼叫控制/媒体平面控制。
- RFC 3261：SIP；RFC 3262：100rel/PRACK；RFC 3263：SIP DNS 定位。
- RFC 8866：SDP（取代 RFC 4566）；RFC 3550：RTP/RTCP；RFC 4733：RTP telephone-event。
- RFC 4028：SIP Session Timer；RFC 5761：RTP/RTCP mux；RFC 3711：SRTP。
- RFC 3611：RTCP-XR；RFC 7866：SIPREC（如现场使用录音复制）。

标准版本不能简单选择“最新版”。需先识别现场 IMS/终端版本、Release、厂商兼容范围，再固定对应 3GPP TS 版本和相关 RFC errata。

## 7. 本轮完成与下一步门禁

本轮已完成候选协议清单、端到端业务流程骨架、市场/竞品研究和目标架构草案。**尚未根据用户现场 PCAP 确认实际协议集合，也尚未开发 SIP/SDP/RTP 解析代码。**

下一步：用户提供完整、获授权的注册—通话—挂断抓包及最少必要上下文；先做报文级流程复盘，输出实际协议清单、网元/观察点关系、SIP 呼叫时序、SDP offer/answer 对照、RTP/RTCP 流映射和待补证据，再冻结第一期实现范围。


## 8. 组呼/广播可能涉及的组播网络协议（条件纳入）

调度业务包含组呼/广播时，不能预设媒体一定是 SIP 单播会话或一条独立 RTP 流。实际系统可能采用单播媒体锚点，也可能采用 IP multicast RTP、多个组地址、多个媒体源或专用发言权控制。必须由现场 SDP、RTP 目的地址和拓扑确认。

| 协议/机制 | 作用 | 纳入条件 |
|---|---|---|
| IPv4 multicast / IPv6 multicast | 媒体组地址和多接收者分发 | SDP c= 或实际媒体包显示组播地址 |
| IGMPv2/v3 / MLDv1/v2 | IPv4/IPv6 组成员加入/离开 | 观察点覆盖终端网段和组播成员管理 |
| IGMP Snooping / VLAN multicast state | 二层交换机按端口转发组播 | 需要交换机侧配置/查询/日志或对应镜像证据 |
| PIM / multicast routing | 跨三层网络构建组播分发树 | 媒体需跨三层组播路由，且观察点覆盖相关路由设备 |
| UDP / RTP | 组播媒体载荷 | RTP 目的地址/SSRC/媒体源与 SDP 对得上 |

注意：
- 未看到 IGMP 报文，不等于终端没有加入组播；成员状态可能由更早的 IGMP/MLD 报文建立，且抓包位置可能不经过成员报告。
- 只在单个交换机端口抓包，无法直接证明上游组播树或其他接收端是否收到媒体。
- 组播诊断要记录 group address、source（如 SSM）、入组/离组时间、VLAN、观察端口和媒体流；不要仅按 UDP 五元组判断。
- 若实际是单播 RTP，不启用组播诊断路径。

## 9. 标准和官方参考链接

以下为协议/流程核验入口，版本应按现场设备和 IMS Release 选择：

- 3GPP TS 23.228 — IMS architecture: https://www.3gpp.org/dynareport/23228.htm
- 3GPP TS 24.228 — IMS SIP/SDP signalling flows: https://www.3gpp.org/dynareport/24228.htm
- 3GPP TS 24.229 — IMS SIP/SDP call control: https://www.3gpp.org/dynareport/24229.htm
- 3GPP TS 24.173 — IMS multimedia telephony service: https://www.3gpp.org/dynareport/24173.htm
- 3GPP TS 24.379 / TS 24.380 — MCPTT call control / media plane control, only if MCPTT is confirmed: https://www.3gpp.org/dynareport/24379.htm and https://www.3gpp.org/dynareport/24380.htm
- RFC 3261 SIP: https://www.rfc-editor.org/rfc/rfc3261
- RFC 3262 100rel/PRACK: https://www.rfc-editor.org/rfc/rfc3262
- RFC 3263 SIP DNS resolution: https://www.rfc-editor.org/rfc/rfc3263
- RFC 8866 SDP: https://www.rfc-editor.org/rfc/rfc8866
- RFC 3550 RTP/RTCP: https://www.rfc-editor.org/rfc/rfc3550
- RFC 4733 telephone-event: https://www.rfc-editor.org/rfc/rfc4733
- RFC 4028 SIP Session Timer: https://www.rfc-editor.org/rfc/rfc4028
- RFC 5761 RTP/RTCP mux: https://www.rfc-editor.org/rfc/rfc5761
- RFC 3711 SRTP: https://www.rfc-editor.org/rfc/rfc3711
- RFC 3611 RTCP-XR: https://www.rfc-editor.org/rfc/rfc3611
- RFC 7866 SIPREC: https://www.rfc-editor.org/rfc/rfc7866

3GPP release/version和相关 RFC errata 要在拿到现场设备/IMS 版本后再冻结；不要用新版本条文直接判定旧设备不合规。


## 10.1 本次用户 PCAP 的实际协议证据（2026-12-10）

详细帧级时序与限制见 [现场 PCAP 复盘报告](research/ims_dispatch_field_capture_analysis_2026-12-10.md)。样本确认 SLL2 双接口、SIP/UDP、REGISTER challenge/retry/200、reg SUBSCRIBE/NOTIFY、GroupAS 多 Dialog、SDP 两条 RTP/RTCP 媒体腿，以及 SCTP 上的 Diameter Cx/Sh。

本次 RTP 2,019 包，RTCP 6 个 SR/SDES compound；没有 RR/XR，因此不能推断接收端丢包、jitter 或 MOS。SCTP 80 包中识别 62 个 Diameter DATA chunk，确认 Base DWR/DWA、Cx UAR/SAR/LIR/MAR 和 Sh UDR/SNR。

辅助观察 DNS、NTP、SNMPv1/v2c、mDNS、NBNS、SSDP、TIPC、LLC；本样本未看到 DHCP、SIP/TCP、TLS/SIPS、IPsec、SRTP、RTCP-XR、IGMP/MLD 或 MCPTT。TCP 9999/8503 尚未鉴别应用协议，不按端口猜测。

本文件混合 Loopback ifindex 1（28,252 帧）与 Ethernet ifindex 4（17,573 帧）。CaptureObservation 必须保留 SLL2 interface、packet type、ARPHRD 与 direction。原始抓包含 SIP Digest 与明文 SNMP community，不得上传公共仓库。D1 独立 TShark parity 尚未完成。