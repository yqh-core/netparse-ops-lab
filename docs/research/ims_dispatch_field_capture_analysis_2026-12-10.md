# 有线调度 IMS 现场 PCAP 复盘与需求冻结依据
**分析日期：2026-12-10**  
**来源：用户本会话提供的 PCAP；仅在分析环境处理，未上传原始文件。**  
**状态：D0 现场证据复盘完成；下一工作包为 D1 成熟解码器对照 POC。**

> 本文帧数、消息数与协议事实来自本次离线逐帧解析。当前分析环境没有可用的 TShark，因此尚未完成 Wireshark/TShark 独立对拍；D1 必须完成这一门禁。本文不把人工解析结果表述为 TShark 已验证。

## 1. 结论摘要

抓包覆盖了调度 IMS 的主要生命周期：终端 REGISTER、401 Digest challenge、带认证信息的 REGISTER 重试、200 OK 注册成功；随后经过 IMS 核心网和 GroupAS 的 INVITE、100 Trying、180 Ringing、200 OK、ACK；通话期间有两条 SDP 协商的双向 RTP 媒体腿和 RTCP Sender Report/SDES；最后通过 BYE/200 OK 释放。

本样本同时包含 SCTP 承载的 Diameter Cx、Sh 和 Base watchdog 消息。由此确认：产品不能只围绕 TCP 或 SIP 构建，UDP 和 SCTP 都是实际业务链的一部分。

核心架构决策：以 DispatchCall 作为业务聚合对象；SIP transaction、SIP Dialog、RegistrationBinding、SDP revision、MediaSection、RTP/RTCP flow、SCTP association、Diameter transaction 分别建模，再通过带证据的关联边组合。SIP/UDP 按 datagram 处理；若以后发现 SIP/TCP，则复用 TCP stream reassembly 后再做 SIP framing。RTP/RTCP 端口来自 SDP 和实际流量，不依赖固定端口。

## 2. 抓包概况与封装

| 指标 | 本次观察 |
|---|---:|
| 大小 | 约 33.27 MB |
| 报文数 | 45,825 |
| 时间跨度 | 约 51.524 秒 |
| 格式 | classic PCAP 2.4，little-endian，microsecond timestamp |
| LinkType | 276，Linux cooked capture v2（SLL2） |

### 2.1 双接口混合抓包

| SLL2 interface index | 硬件类型 | 帧数 |
|---:|---|---:|
| 1 | ARPHRD_LOOPBACK | 28,252 |
| 4 | ARPHRD_ETHER | 17,573 |

SLL2 packet type：host 38,957、outgoing 6,725、broadcast 91、multicast 52。此文件把 Loopback 本机核心服务流量与物理网卡流量放在一起。部分 IMS 服务间转发走 Loopback；大量本机数据库/DNS/缓存连接不能算作终端到网络设备的业务路径。

**工程要求：** CapturePacket/FrameEvidence 保留 LinkType、interface index、packet type、ARPHRD、链路地址、时间戳、caplen/wirelen、capture point/role 和 direction。当前源码识别 SLL2 并跳过 20-byte header，但尚未完整投影接口和方向元数据。

### 2.2 协议计数

| 协议/封装 | 数量 |
|---|---:|
| IPv4 / IPv6 | 45,614 / 40 |
| ARP | 97 |
| TCP / UDP / ICMP / SCTP | 42,034 / 3,207 / 333 / 80 |
| TIPC EtherType 0x88CA | 48 |
| LLC / SLL2 protocol type 0x0004 | 26 |

这些是封装/传输统计，不等于业务会话数。同一个 SIP 消息可能经过不同代理 hop 被多次观察。

## 3. 注册流程

| 帧号 | 相对时间 | 观察 |
|---:|---:|---|
| 139 | +0.949s | UE-A 发出 REGISTER |
| 190 | +1.022s | 网络返回 401 Unauthorized challenge |
| 191 | +1.023s | UE-A 携带 Digest Authorization 重发 REGISTER，CSeq 增加 |
| 293 | +1.105s | UE-A 收到 200 OK，注册绑定 Expires=300 |

401 在这里是正常认证挑战，不是注册失败。必须把 challenge、认证重试和最终响应关联，不能见到 401 就判定注册失败。注册阶段还出现 Event: reg 的 SUBSCRIBE、NOTIFY 和响应，首期需要识别注册事件订阅。

抓包后段还出现另一个 UE identity 的 REGISTER（约 +41.957s，+42.117s 成功），以及 UE-A 在主呼叫后以另一个 identity REGISTER（约 +44.977s，+45.124s 成功）。一个 PCAP 可能包含多个终端/身份/账号；不能把 IP 地址直接等同于一个 subscriber 或一台物理终端。

## 4. 呼叫建立、GroupAS 与 SIP Dialog

| 帧号 | 相对时间 | 事件 |
|---:|---:|---|
| 22906 | +30.529s | UE-A 发起 INVITE |
| 22915 | +30.539s | 100 Trying |
| 22916 / 22918 | +30.539 / +30.549s | IMS 核心服务转发至 GroupAS |
| 22969 | +30.704s | 180 Ringing |
| 24740 | +33.777s | 一个下游 Dialog 返回 200 OK |
| 24912 | +33.827s | 下游 Dialog ACK |
| 25110 | +33.867s | GroupAS 对主呼叫返回 200 OK |
| 25216 | +33.907s | 主呼叫 ACK |

主业务关联到 3 组 SIP Call-ID/Dialog：一个主业务 Dialog 和两个 GroupAS 相关子 Dialog。它们有独立 Call-ID、tag、CSeq 与事务，不能粗暴合并为一个 Dialog，也不能只因 Call-ID 不同就认为业务彼此无关。

关联边应保留依据：Via hop、Route/Record-Route、From/To identity 与 tags、GroupAS 节点、ACK/BYE 对应事务、SDP 地址/端口，以及出现时的 History-Info、Replaces、P-Served-User、P-Asserted-Identity 等字段。每条边记录来源帧、依据和 confidence。

主呼叫观察到 INVITE、100、180、200、ACK、BYE、200 OK；未观察到 183、PRACK、CANCEL、487、UPDATE 或 re-INVITE。这些仍需要后续合成或其他授权样本覆盖。

BYE 阶段终端与 GroupAS 相关的两个 Dialog 分别释放并收到 200 OK，最终主呼叫关联约 +44.07s 闭合。不能仅用一个 BYE 代表多 Dialog 业务整体释放。

## 5. SDP 与 RTP/RTCP

初始音频 offer 指向 UE-A UDP 8024，候选 PT 包含 PT0 PCMU/8000、PT8 PCMA/8000、PT18 G729/8000、PT4 G723/8000、PT101 telephone-event/8000（events 0–15）；ptime=20ms。实际 RTP 只观察到 PT0，PT101 虽协商但未在本次 RTP 包中出现。

| 媒体腿 | RTP 两端 | RTCP 两端 |
|---|---|---|
| A | UE-A UDP 8024 ↔ GroupAS UDP 27252 | UE-A UDP 8025 ↔ GroupAS UDP 27253 |
| B | UE-A UDP 8026 ↔ GroupAS UDP 38032 | UE-A UDP 8027 ↔ GroupAS UDP 38033 |

本样本未观察到显式 a=rtcp 或 a=rtcp-mux，实际 RTCP 对应 RTP 端口加一。但这只是该样本的观察结果，不能固化为产品规则；解析器必须按每个 SDP revision 的每个 m-line，结合 a=rtcp、rtcp-mux 和实际包确认。

| 指标 | 本次观察 |
|---|---|
| RTP 数据包 | 2,019 |
| 四个方向流包数 | 505 / 505 / 505 / 504 |
| Payload Type | 全部为 0（PCMU） |
| UDP payload 长度 | 172 bytes（RTP header + 160-byte media payload） |
| RTP sequence | 各方向观察范围内连续，未见重复或缺口 |
| 到达间隔 | 中位数约 20.0ms，约 19.0–20.9ms |
| RTCP | 6 个 compound datagram，含 SR（PT=200）与 SDES（PT=202） |
| RR / RTCP-XR | 未观察到 |

这些结论仅描述当前采集点观察到的包序列和到达间隔，不证明端到端绝对无丢包。由于没有 RR/XR，不得输出接收端真实丢包率、接收端 jitter 或 MOS；SR/SDES 不能替代接收端反馈。

## 6. Diameter / SCTP

SCTP 共观察到 80 个报文，其中识别到 62 个 Diameter DATA chunk。按 Application-ID 与 Command-Code 识别到：

| 应用 | Application-ID | Command-Code | 数量 | 语义 |
|---|---:|---:|---:|---|
| Base Diameter | 0 | 280 | 22 | DWR/DWA |
| Cx | 16777216 | 300 | 12 | UAR/UAA |
| Cx | 16777216 | 301 | 6 | SAR/SAA |
| Cx | 16777216 | 302 | 4 | LIR/LIA |
| Cx | 16777216 | 303 | 6 | MAR/MAA |
| Sh | 16777217 | 306 | 6 | UDR/UDA |
| Sh | 16777217 | 308 | 6 | SNR/SNA |

AVP 中可见 HSS、GroupAS、I-CSCF、S-CSCF、XCAP 等功能节点角色。SCTP peer 使用了 3868 与非默认 listener port 组合，不能只依赖标准端口识别 Diameter。D1 至少验证 SCTP DATA chunk、association/stream metadata、Diameter header、Application-ID、Command-Code、请求/应答匹配和关键 AVP。

## 7. 辅助流量与安全

辅助观察：DNS 16（包含 E.164 NAPTR 与 S-CSCF A 记录，主要在 Loopback）、NTP 31、SNMP 45（SNMPv1/v2c，UDP 161/162）、mDNS 20、NBNS 6、SSDP 6。未观察到 DHCP DORA。另有 TIPC 48、LLC 26。TCP 9999/8503 有流量，但应用协议未鉴别，不得按端口猜协议。

本文件没有观察到 DHCP、SIP/TCP、TLS/SIPS、IPsec ESP、SRTP、RTCP-XR、IGMP/MLD 或 MCPTT；这只说明当前文件/时间窗/观察点未看到，不代表部署的其他时段绝不使用。

原始 PCAP 含 SIP Digest 认证材料及明文 SNMP community。原始文件不得上传公开 GitHub；公共文档不得记录完整 Call-ID、号码、真实 IP、认证头、community、原始 payload 或含身份 AVP。回归语料必须脱敏或合成；如 community 仍在使用，建议轮换。

本轮环境没有 TShark，因此上述手工统计没有独立 oracle 对照。D1 应用固定版本 TShark JSON/EK/PDML 逐项比较消息数、关键字段、SDP 映射、RTP/RTCP counts 和 Diameter command/app id，将差异区分为 value、position、coverage、representation。

## 8. 当前源码差距

检查活动源码 work/NetParse-Ops-Lab/netparse/pcap.py 和 decoder.py：

| 能力 | 当前基线 | 后续动作 |
|---|---|---|
| PCAP/PCAPNG/SLL2 | reader 支持；SLL2 基本 header/offset 已支持 | 复用；补 interface/direction/ARPHRD 元数据 |
| IPv4/IPv6/ARP/ICMP | 基础 decoder 已有 | 复用并增加现场回归样本 |
| TCP | 有字段、会话、重组、资源预算与分页 | 作为 SIP/TCP 共享底座，不重写 |
| UDP | 当前只解析 UDP header/ports | 新增 datagram application adapters |
| SCTP/Diameter | 无业务级解析 | 增加 SCTP association/chunk 与 Diameter adapter |
| SIP/SDP | 无 transaction/dialog/offer-answer 业务模型 | 首期主开发方向 |
| RTP/RTCP | 无 SDP-linked media flow / quality model | 紧随 SDP 映射实现 |
| TIPC/LLC | 有限识别/未深度解析 | 先保留 opaque evidence，按现场价值决定 |

## 9. 成熟项目取长补短

现有市场审计文档已登记 14 条来自 sngrep、Asterisk、Kamailio、HOMER 等项目的用户问题线索。GitHub stars 和 Issue 数量不能代替市场规模。

- Wireshark/TShark：作为 SIP/SDP/RTP/RTCP/SCTP/Diameter 结构化解码 oracle 和 adapter 候选；先核验输出一致性、性能、部署与许可，不默认捆绑外部二进制。
- sngrep：借鉴 PCAP 离线 SIP Dialog/ladder 导航；它不是媒体 QoS 全流程工具。上游 GPL-3.0。
- HOMER：借鉴 HEP 多来源采集、SIP/RTP/RTCP 关联、VQRTCP/SIPREC 和媒体 QoS workflow；它是长期观测/数据湖平台，不复制为重型监控系统。HOMER 11 当前 README 展示 DuckLake/Parquet 与可选 QoS collector，具体许可按组件核验。
- VoIPmonitor：借鉴 SIP/RTP/RTCP、Diameter/SCTP 与语音 QoS 指标；上游 sniffer GPL-2.0，且 GUI 有商业边界，不直接捆绑。
- SIPp：用于构造呼叫场景、负例和回归流量，不是生产 parser。上游 GPL-3.0。

NetParse 的差异化重点应是 DispatchCall 数据模型、跨 Dialog/媒体/控制面关联、证据归因和清楚易用的排障步骤。仓库当前没有 LICENSE 文件，第三方组件分发策略仍是开放决策。

## 10. 下一阶段实施工作包

### D0 — 现场证据复盘：完成

本报告已记录协议清点、注册/呼叫/释放时序、SDP offer/answer、RTP/RTCP 映射、Diameter Cx/Sh、采集接口盲区与数据安全边界。

### D1 — 成熟解码器与工作流对照 POC：下一唯一主工作包

1. 固定 TShark 版本，以脱敏/合成样本导出 JSON/EK/PDML，核对 SIP/SDP/RTP/RTCP/SCTP/Diameter 计数与关键字段。
2. 用 sngrep 验证 SIP ladder、认证挑战、GroupAS 多 Dialog 分叉和释放。
3. 用 HOMER/VoIPmonitor 对比 RTP/RTCP QoS workflow，核对 SR/RR/XR、多媒体腿展示和指标单位。
4. 记录工具版本、维护状态、许可证、部署、性能、隐私与 API 输出能力。
5. 输出 Decoder Adapter ADR；完成前不选生产引擎、不静态捆绑 GPL/AGPL 组件。

D1 验收：同一语料下 packet/protocol counts、SIP message/transaction/Dialog、SDP 最终媒体映射、RTP/RTCP counts、Diameter command/Application-ID 可重复；差异分类且可追溯；报告明确 comparator 是否可用。

### D2 — 统一业务数据契约

冻结最小实体：CaptureManifest、CaptureObservation、PacketFact、SipMessage、SipTransaction、SipDialog、RegistrationBinding、SdpRevision、MediaSection、MediaFlow、RtpStream、RtcpReport、SctpAssociation、DiameterMessage、DiameterTransaction、DispatchCall、Evidence、Finding。

每个事实保留 source frame、byte offset、raw/decoded value、observed/derived/hypothesis 类型、推导原因、confidence 和 caveats。跨协议关联边保存依据；证据不足时允许 UNKNOWN，不强行拼接。

### D3 — 最小协议适配实现

建议顺序：SLL2 CaptureObservation 与 UDP/SCTP facts → SIP/UDP + REGISTER/transaction/Dialog → SDP revision/m-line → SDP-linked RTP/RTCP → Diameter Cx/Sh 摘要。只有现场样本需要时才启用 SIP/TCP framing，复用现有 TCP 重组。

### D4 — 知识库与简洁 UI

普通运维首先看到注册、呼叫、媒体、释放四阶段状态，最重要风险、证据帧和下一步检查；SIP ladder、SDP 对照、协议字段和规范依据按需展开。初始诊断只覆盖真实抓包与已登记的问题，不实现完整 IMS 标准目录。

### D5 — 测试与交付

使用脱敏/合成 PCAP。覆盖 REGISTER challenge/retry、多 Dialog/fork、多次 SDP offer/answer、多个 m-line、RTP PT 映射、RTCP compound/SR/RR/XR、SCTP DATA chunk、Diameter request/answer、畸形长度、缺失媒体和错误捕获点。增加“相似但不同呼叫不可误合”负例。按 GitHub branch + PR、CI、Project Integrity/明文守卫和回读核验交付。

## 11. 需要用户补充的现场语义

1. ifindex 1/4 对应的实际接口名称、采集位置和拓扑；哪些 SIP 服务在本机 Loopback，哪些是独立网元。
2. UE-A 出现多个 subscriber identity 的账号/终端关系；不要发送密码、Digest secret 或密钥。
3. 本次业务是否包含组呼/广播、强插/强拆、监听、代答、抢权/发言权、DTMF 或录音；未在本样本出现的动作可另给授权样本。
4. TCP 9999/8503 对应的软件/设备名称或协议说明，避免按端口猜测。

**新会话接续：** 输入“按 GitHub 的项目计划和工作方法进行推进”，从 DISPATCH-IMS-02 / D1 继续；不要求重复项目背景，不上传原始 PCAP。