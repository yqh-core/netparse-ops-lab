# 有线调度 IMS 通信运维工具：市场问题与开源项目审计

**研究日期：2026-12-10**  
**状态：首轮研究证据已记录；现场协议与最终优先级待完整调度呼叫抓包校准。**

## 1. 研究决策问题

如何把一次有线调度终端的网络接入、IMS 注册、呼叫建立、早期媒体、双向语音、呼叫内控制和挂断，整合成一个简单、可追溯、可复核的通信运维工作流？

本产品机会不是再做一个 SIP 消息查看器，而是弥补不同工具之间的关联缺口：SIP Dialog/事务、SDP offer-answer 版本、RTP/RTCP 媒体流、UDP/TCP 承载、多个抓包观察点和业务阶段状态之间的关联与证据展示。

## 2. 真实用户问题登记

### SIP 信令与通话流程

| ID | 来源与日期 | 用户实际问题 | 对产品的启示 | 证据等级/边界 |
|---|---|---|---|---|
| IMS-MS-001 | [sngrep #408](https://github.com/irontec/sngrep/issues/408)，2022-07-16 | 用户报告 SIP Call Flow 窗口经常出现报文显示顺序错乱 | 呼叫时间线必须保留原始捕获时间、帧顺序和事务顺序；不能把 GUI 显示排序当作网络时序 | B：直接工具用户报告；问题可能涉及特定版本 |
| IMS-MS-002 | [Asterisk #449](https://github.com/asterisk/asterisk/issues/449)，2023-11-15，2026-02-26 更新 | 首次 INVITE 遭遇 407 后，认证重发的 INVITE 出现不同 SDP 媒体地址，之后又出现 183/100rel/PRACK | 要关联认证前后的 INVITE，并保留多版本 SDP；不能只解析首次 INVITE | B：包含完整部分信令样本；单一部署案例 |
| IMS-MS-003 | [Asterisk #794](https://github.com/asterisk/asterisk/issues/794)，2024-07-08，2026-07-09 更新 | 183 Session Progress 带 Require: 100rel，收到 PRACK 和 200 OK 后仍重复发相同 RSeq 的 183，最终可靠临时响应超时 | 需要 SIP transaction/dialog、RSeq/RAck/PRACK 匹配与重复响应诊断 | B：有较完整信令和时序样例；单一实现/环境 |
| IMS-MS-004 | [sngrep #503](https://github.com/irontec/sngrep/issues/503)，2024-11-26，2026-10-14 更新 | 用户希望直接在呼叫列表显示双方最终协商 codec，避免逐一打开每个 SIP Dialog 查看 SDP | 最终协商结果应直接汇总，考虑多次 offer/answer，不能仅显示最初 offer | B：明确用户工作流痛点；不代表编码字段本身缺失 |
| IMS-MS-005 | [Kamailio #5027](https://github.com/kamailio/kamailio/issues/5027)，2026-10-19，2026-11-28 更新 | IMS 对接测试发现 Diameter AVP、Cx/Rx、S-CSCF 注册/呼叫、QoS Flow-Status、SDP sendonly/recvonly、m-line port 0、IPsec 保护 BYE、IMS-AKA 等多个互操作问题 | 只有抓包覆盖 IMS 核心网时，才需把 Diameter、IPsec、SDP media direction/removal 等跨接口关联进来 | B：近期且详细，但报告明确属于测试/开发环境，不是生产事故统计 |

### RTP / RTCP 媒体质量

| ID | 来源与日期 | 用户实际问题 | 对产品的启示 | 证据等级/边界 |
|---|---|---|---|---|
| IMS-MS-006 | [sngrep #412](https://github.com/irontec/sngrep/issues/412)，2022-08-24 | 用户希望在通话视图看 RTP 包数、丢包、抖动及 RTCP Sender/Receiver Report，并能导出时间序列 | 每个媒体流需有可读统计与时间趋势；不止 SIP ladder | B：明确功能痛点 |
| IMS-MS-007 | [sngrep #285](https://github.com/irontec/sngrep/issues/285)，2019-11-15 | 设备通过 RTCP 报告接收体验，用户认为有价值但很难汇总解读 | 把 RTCP 质量报告翻译成简明业务提示，聚合到通话 | B-/C+：年代较早，仍可作为工作流线索 |
| IMS-MS-008 | [HOMER #413](https://github.com/sipcapture/homer/issues/413)，2020-08-31 | PBX 用户希望自动测试双向语音、监控丢包/抖动/延迟、SIP/RTP、注册状态和告警，同时不要过度消耗 PBX 资源 | 注册状态、通话控制和媒体双向质量应在同一业务视图呈现；资源开销是现场约束 | B：用户需求清晰；年代较早且以 PBX 场景为主 |
| IMS-MS-009 | [HOMER #702](https://github.com/sipcapture/homer/issues/702)，2025-10-31，2026-04-06 更新 | 用户询问没有 RTCP 时能否只用 RTP 统计 | 必须支持 RTP-only 的局部估算，并清楚说明不能替代接收端 RTCP 报告 | B：近期直接问题；需结合采集点解释统计边界 |
| IMS-MS-010 | [HOMER #516](https://github.com/sipcapture/homer/issues/516)，2022-01-13，2026-05-08 更新 | FreeSWITCH 上报 jitter 以 codec clock rate 为单位，用户希望界面直接转换为毫秒 | 指标显示必须结合 payload type / clock rate / codec context，不能直接照搬上游原始数字 | B：明确可读性/单位转换痛点 |
| IMS-MS-011 | [HOMER #268](https://github.com/sipcapture/homer/issues/268)，2018-02-06 | 多个 HEP 来源同时上报同一呼叫时，用户怀疑丢包统计不准确 | 多点/多来源关联要去重并区分每个方向、每个观察点的计数，不可把多个副本当作独立 RTP 丢包 | B-/C+：历史问题，但暴露统计模型风险 |

### SDP 多媒体与解析器安全

| ID | 来源与日期 | 用户实际问题 | 对产品的启示 | 证据等级/边界 |
|---|---|---|---|---|
| IMS-MS-012 | [Asterisk #1940](https://github.com/asterisk/asterisk/issues/1940)，2026-05-20，2026-12-02 更新 | SDP 有多个 m-line；第一个音频流静默、另一个媒体流有包，RTP timeout 仍被触发 | 每个 m-line/MID 要独立建模；不能假定一个 dialog 只有一个媒体流 | B：近期复现步骤和 SDP 样例完整；Asterisk 特定配置 |
| IMS-MS-013 | [sngrep #439](https://github.com/irontec/sngrep/issues/439)，2023-06-24 | 用户尝试捕获加密 SIPS 和 RTP/SAVP，HEP 采集路径未包含 RTP，保存 PCAP 又失败 | 必须区分“解密不可见”和“采集链路没有送来媒体包”；要有抓包覆盖/加密状态告警 | B：清楚说明采集链路缺失与加密问题 |
| IMS-MS-014 | [sngrep #533](https://github.com/irontec/sngrep/issues/533)，2026-01-20，2026-07-24 更新 | RTCP XR 解析器循环未对每个块长度做边界检查，攻击者控制 length 可导致越界读取 | RTCP XR 和嵌套协议解析要逐层验证 length/offset/计数，增加畸形包/fuzz/资源限制 | B：安全漏洞报告；不能把它写成普通运维需求 |

### 证据解释

- 本轮覆盖 SIP 事务和 PRACK、认证后 SDP 变化、RTP/RTCP 质量、动态 codec/时钟单位、多 media section、加密采集与畸形 RTCP 等方向。
- 案例来自多个项目和不同年份，不能用 issue 数量当市场规模，也不能据此确定所有项目都应首期实现。
- 优先级需要结合用户提供的一次完整调度呼叫 PCAP：实际出现什么协议、哪一步中断、哪些字段可关联，才形成第一版真实需求。

## 3. 成熟项目能力与整合取舍

| 项目 | 已有成熟能力/适合借鉴 | 本项目拟借鉴的部分 | 不直接照搬的原因 |
|---|---|---|---|
| [Wireshark/TShark](https://www.wireshark.org/) | SIP/SDP/RTP/RTCP/DNS 等 dissector，VoIP Calls、SIP Flows、RTP Stream Analysis、过滤和原始报文跳转 | 协议解码、字段、媒体流分析作为参考引擎/oracle；评估输出适配 | GPL 许可和外部程序部署边界；Expert Info/分析标记不是根因 |
| [sngrep](https://github.com/irontec/sngrep) | SIP Dialog 列表、Call Flow ladder、搜索、离线 PCAP 和实时抓包 | 借鉴呼叫流程图、按 Call-ID 导航、事务时序视图 | SIP 视图不是完整 RTP/RTCP 质量工作台；GPL-3.0；不能假设任意 TCP 分段 SIP message 都能直接被其 packet model 处理 |
| [HOMER / SIPCAPTURE](https://github.com/sipcapture/homer) | SIP/RTP/RTCP/DNS/日志捕获关联、HEP 接入、Call-ID 检索、长期存储、API 和多节点架构 | 借鉴跨协议关联键、观察点和通话查询模型 | AGPL-3.0；部署、存储和运维成本远高于轻量 PCAP 工具；借鉴模型而不复制整套平台 |
| [VoIPmonitor sniffer](https://github.com/voipmonitor/sniffer) | SIP、RTP/RTCP/RTCP-XR、codec、MOS/丢包/抖动与 VoIP 统计 | 借鉴 RTP/RTCP 指标解释和质量模型，核对单位、方向、SSRC、clock rate | Sniffer GPL-2.0；GUI 为商业软件；不能把商用产品功能当作可直接复用源码 |
| [Kamailio](https://github.com/kamailio/kamailio) / [Asterisk](https://github.com/asterisk/asterisk) | IMS/SIP server、代理、会话、媒体协商实现和真实互操作 issue | 用其 issue、配置和测试构造协议状态回归样例 | 是网络设备/服务器实现参照，不是 PCAP 解析产品，也不应引入成运行依赖 |
| [SIPp](https://github.com/SIPp/sipp) | SIP 流量和呼叫场景发生器 | 后续生成 REGISTER/INVITE/183/PRACK/200/ACK/BYE 等确定性回归流量 | 合成测试不能代替现场 PCAP；需先选择场景和协议符合性，不能用测试生成器当真实需求来源 |

### 许可证与集成原则

- 只审计源码和测试，不因 README 宣传直接选依赖。
- Wireshark/TShark、sngrep、HOMER、VoIPmonitor 的许可和外部程序调用/分发边界必须分别评估；不复制 dissector、不捆绑未审查二进制。
- 第一阶段优先把成熟解码器作为 Adapter/参考 oracle，再将输出映射到本项目稳定数据模型。
- 只有当现场任务存在成熟工具未解决的工作流缺口，才开发补充模块。

## 4. 标准到实现边界

| 标准 | 用途 | 计划边界 |
|---|---|---|
| 3GPP TS 23.228 | IMS 架构 Stage 2 | 用来识别 P-/I-/S-CSCF、HSS、AS 等角色；不从架构图推断现场全部设备存在 |
| 3GPP TS 24.228 | IMS SIP/SDP signalling flows Stage 3 | 用来理解完整呼叫/注册时序，版本按现场 Release 固定 |
| 3GPP TS 24.229 | IMS SIP/SDP call control Stage 3 | 验证 SIP 头字段、注册和呼叫行为，结合现场实现版本 |
| RFC 3261 / 3262 / 3263 | SIP、100rel/PRACK、SIP DNS resolution | 解析事务/对话/PRACK/DNS 定位 |
| RFC 8866 | SDP | 解析 offer/answer、session/media description、m-line 与属性 |
| RFC 3550 / 5761 | RTP/RTCP 与 RTP/RTCP mux | RTP 序列、时间戳、RTCP 报告与端口复用 |
| RFC 4733 | RTP telephone-event | DTMF/电话事件 payload 映射 |
| RFC 4028 | SIP Session Timer | re-INVITE/UPDATE 刷新和超时分析 |
| RFC 3611 | RTCP-XR | 扩展媒体质量报告（现场出现时） |
| RFC 3711 | SRTP | 安全媒体边界；无密钥时只看元数据 |
| RFC 7866 | SIPREC | 只有现场存在录音复制服务才纳入 |
| 3GPP TS 24.379 / 24.380 | MCPTT call control / media plane control | 仅在现场确认为 MCPTT 时，不预设等同于有线调度 |

标准的“最新版本”不能直接作为现场判定依据；必须先识别部署 Release、终端/核心网/网元版本，再固定相应版本和 errata。

## 5. 当前 NetParse 能力差距

按 main 2026-12-03 与活动源码盘点：
- 已有：PCAP/PCAPNG 输入、链路/IP/TCP/UDP 现有基础解码、多文件与采集点标签、TCP 会话/重组、资源限制、服务端分页、证据回溯基础。
- 代码中曾列出的 DNS/DHCP/SNMP/HTTP/FTP 等仅能被部分识别，不等于深度解析。
- SIP、SDP、RTP、RTCP 的事务/媒体业务模型尚未建立。
- 现有页面主要围绕 TCP findings、sessions 和 packet details 展示。
- 当前 TShark PDML adapter 是离线差分参考适配器，不是生产级 IMS/VoIP 解码服务。

所以第一项产品工作不是把 SIP/RTP 代码直接写进目录，而是基于现场完整 PCAP 建立准确的 flow inventory 和数据关联合同。

## 6. 初步问题—工具—缺口矩阵

| 真实用户问题 | 成熟能力 | 当前 NetParse | 候选缺口 |
|---|---|---|---|
| 注册/呼叫信令流程太多，难判断停在哪一步 | sngrep SIP ladder / Wireshark SIP Flows | 没有 SIP transaction/dialog 分析 | 将 SIP 事务和对话转为呼叫状态时间线，并回到报文 |
| 鉴权重发/183/PRACK/SDP 可能变更 | Wireshark dissecting + Asterisk/Kamailio 实现案例 | 无 SDP revision/PRACK 关系 | 关联请求/响应、RSeq/RAck、重复应答和每次 SDP offer/answer |
| 不知道双方实际协商的 codec/media 地址 | Wireshark SDP decode，sngrep codec 请求 | 无 SDP 深度解码 | 生成最终协商的 media section 表，支持后续重协商 |
| RTP 单通/无 RTP/质量差 | Wireshark RTP analysis、VoIPmonitor RTP/RTCP、HOMER 关联 | 只有 UDP 通用数据报基础 | SDP→RTP 流映射、按方向/SSRC统计、无 RTCP 的 caveat |
| RTCP 报告难读、单位难懂 | VoIPmonitor/HOMER | 无 RTCP/XR 深度解析 | 报告聚合、codec clock rate 转换、RR/XR 字段解释 |
| 多 m-line 或媒体改动导致超时/误判 | Asterisk 实际 issue，SDP 规范 | 无 SDP media section model | 每 m-line 独立状态，不用“一个呼叫一条 RTP”假设 |
| 加密/多观察点导致媒体看不见 | Wireshark/HOMER capture agents/HEP | 有通用采集点标签，无媒体可见性状态 | 标记 encrypted/not captured/one-sided/clock uncertain，避免归因 |

## 7. 研究后的第一步决策

**当前不选择生产解析引擎，也不开始泛化 SIP/RTP parser。**

先通过用户提供的一次完整、有授权的调度终端 PCAP/PCAPNG 完成 D0 流程识别，确定：
1. 真实出现的 L2/L3/L4 协议和承载方式；
2. SIP 是否存在，实际使用 UDP/TCP/TLS 哪一种；
3. SIP 注册、认证、路由与呼叫/释放的实际时序；
4. SDP 的每一轮 offer/answer、媒体 section 和最终地址/端口/编码/方向；
5. 实际 RTP/RTCP 流、SSRC、Payload Type、RTCP mux 与加密状态；
6. 是否存在 IMS 核心网 Diameter/IPsec/SCTP 或厂商调度私有扩展；
7. 抓包不足以证明的步骤和需要补采集的观察点。

然后选出现场真实出现且最能解决排障问题的最小 POC。优先研究 TShark SIP/SDP/RTP/RTCP 输出适配、sngrep ladder 交互、HOMER call correlation 与 VoIPmonitor quality calculation。没有现场证据支持的协议留在候选表，不进入首期代码。

## 8. 主要外部来源

- sngrep issues：#408、#412、#285、#503、#439、#533
- HOMER issues：#413、#702、#516、#268
- Asterisk issues：#449、#794、#1940
- Kamailio issue：#5027
- Wireshark VoIP user guide：VoIP Calls / SIP Flows / RTP Stream Analysis
- SIP/RTP/SDP/3GPP/RFC 标准清单见 docs/23_有线调度IMS通信运维需求与协议清单.md

以上研究用于发现具体用户工作流和工程风险；不把单个 issue 当作市场规模统计，也不把标准覆盖当作已验证需求。


## 9. 补充边界：IPv6 SDP、传输配置与组播

| ID | 来源 | 用户/工程问题 | 对工具的意义 | 证据边界 |
|---|---|---|---|---|
| IMS-MS-015 | [Asterisk #541](https://github.com/asterisk/asterisk/issues/541)，2024-01-17 | SDP 的 IPv6 o=/c= connection address 被输出成带方括号的地址，部分终端无法解析为 RTP 目的地址，导致媒体无法发送 | SDP IPv4/IPv6 地址必须按语法解析、格式和地址族核验；不能从 SIP signaling 成功推断 media address 可用 | 具体 Asterisk 版本回归报告 |
| IMS-MS-016 | [Asterisk #293](https://github.com/asterisk/asterisk/issues/293)，2023-09-02 | PJSIP 某个 TLS transport 配置加载失败后，其他 UDP/TCP transport 的 NAT/local_net 行为也受影响，媒体地址错误并出现无音频 | 比较 signaling transport、external signaling address、external media address 和实际 SDP c=；结合配置/日志核验 | 特定 transport 配置/版本报告 |
| TECH-MS-017 | [Cisco multicast troubleshooting guide](https://www.cisco.com/c/en/us/support/docs/ip/ip-multicast/13726-57.html)，2026-09-23 更新 | 官方网络运维流程将 IGMP、PIM、RPF 和组播路由状态作为组播故障排查要素 | 对组呼/广播场景，建立条件性 IGMP/MLD、VLAN IGMP Snooping、PIM/RPF 证据分支 | 厂商技术指南是技术参考，不是本项目用户需求样本 |

因此，调度业务中“组呼/广播”需先区分单播媒体和 IP 组播媒体；若组播，进一步核验 IGMP/MLD membership、VLAN snooping 和三层组播路由。没有现场 SDP/目的地址/网络证据前，不默认启用此功能，也不把组播协议列入每次点对点通话的必需协议。


## 10. 2026-12-10 成熟工具版本与接口再核验

本节用于校准 D1 adapter 选择；版本信息来自项目/官方发布与文档页，不代表已经在本项目环境中安装或做过性能测试。

| 工具 | 截至 2026-12-10 可核验事实 | D1 决策 |
|---|---|---|
| Wireshark/TShark | 当时官方新闻页列出 4.6.9 / 4.4.19（2026-09-23）及 5.0.0rc1 开发版（2026-11-11）；见第 11 节，随后 5.0.0 已于 2026-12-02 正式发布，4.6.10 / 4.4.20 于 2026-11-18 发布。TShark 手册支持 -T ek/fields/json/jsonraw/pdml；-j 控制输出协议父节点/子节点，-J 包含完整子树。 | 固定稳定版本做 oracle；PDML用于偏移/原始字段核对，JSON/EK用于结构化汇总。开发版不作为初期验收基准。 |
| sngrep | GitHub 官方 latest release 为 v1.10.0（2026-11-25）；在 1.9.0 的 SIP/Call-State/RTP matching 能力上，新增 negotiated audio codec 列、F6 Media Inspector、--media-only RTP inspection、RTPengine NG control session 展示、HEP3 TCP listener 和 CSV 导出；同时修复 full-size SIP payload OOB read 与 crafted NFLOG TLV infinite loop。 | 对标 Call List / Ladder、codec 快览、Media Inspector 和独立 RTP 流检查；将上游安全修复纳入 malformed SIP/TLV 边界测试；自身仍保留 TCP sequence-space reassembly 和 Content-Length framing。 |
| HOMER | HOMER 11 文档展示 HEP ingest、Ingest/Storage/Node/Coordinator 分层；DuckLake 为存储方案；VQRTCP collector 与 SIPREC support 可选开启。仓库声明 AGPL-3.0。 | 只借鉴 capture point/HEP、多来源关联和长期存储数据模型；其服务器、数据库和部署运维不是轻量本地 PCAP 工具的首期依赖。 |
| VoIPmonitor | 官网列出的 GNU/GPL Sniffer stable 为 2026.11.0（2026-11-06）；GUI 版本 2026.9.2（2026-09-24）。Sniffer 仓库声明 GPL-2.0，官网把 Web GUI 作为商业软件。支持 SIP/RTP/RTCP/RTCP-XR、Diameter、SCTP 与质量指标。 | 用作 RTCP/质量公式和 Diameter/SCTP 能力对照；不复制商业 GUI、不直接引入 GPL 源码/二进制。 |
| SIPp | 仍适合作为 SIP 事务/呼叫场景流量发生器。 | 用于以后生成确定性回归报文，不替代真实现场抓包。 |

### D1 oracle 命令合同

建议固定 TShark build / version 并保存命令与字段版本：

- 逐帧原始字段与 offset：tshark -n -r capture.pcap -T pdml（PDML XML）。
- JSON：tshark -n -r capture.pcap -T json -J "ip udp sctp sip sdp rtp rtcp diameter"（按实际启用 dissector 调整）。
- bulk NDJSON：tshark -n -r capture.pcap -T ek -J "ip udp sctp sip sdp rtp rtcp diameter"。
- 定向字段：-T fields -e frame.number -e frame.time_epoch -e sip.Call-ID -e sip.CSeq.seq -e rtp.ssrc -e rtp.seq 等；每个字段先通过 tshark -G fields 检查当前版本是否存在。

不同版本的字段名、解码偏好和 heuristic 可能变化；每次对拍必须保存 TShark 完整版本、命令、stdout 结构和 stderr。不得仅比较协议计数就声称 parity。

### 更新后的集成取舍

1. 当前代码分支新增 Python 标准库解码 POC，但没有引入外部运行依赖；当前没有声明 TShark parity，也没有把 POC 标成 production。
2. 继续把 TShark 作为 oracle / 可选本机 adapter 候选；sngrep 用于 SIP ladder 行为参照；VoIPmonitor/HOMER 用于媒体质量和多观察点模型参照。
3. 不复制 dissector 源码，不捆绑未审查二进制。根仓库尚无 LICENSE（K5），所有第三方组件再分发/链接决策必须先完成 owner license decision。
4. 在 D1 parity 结束前，保留当前 Python 解码器为 POC/参考字段提取；生产解码器选型仍未冻结。



## 11. 2026-12-10 晚间复核：稳定版本基线更新

此前第 10 节把 Wireshark 4.6.9/4.4.19 列为当时可见的稳定分支。2026-12-10 再次核验官方 News/Download 页面后，必须更新为：

- **Wireshark 5.0.0** 于 2026-12-02 正式发布，当前为最新主线稳定版；4.6.10 与 4.4.20 于 2026-11-18 发布，属于仍维护的稳定分支；5.0.0rc1 已不再是最新可用版本。
- TShark 手册仍明确支持 -T ek/fields/json/jsonraw/pdml。D1 选择 5.0.0 作为主 Oracle 版本；4.6.10 作为兼容分支抽测，Golden 文件必须显式记录版本、命令、dissector preference 和样本哈希。
- sngrep v1.10.0 于 2026-11-25 发布，GitHub official latest release API 在 2026-12-10 复核仍返回 v1.10.0。主要增量为 negotiated audio codec 列、F6 Media Inspector、--media-only RTP inspection、RTPengine NG control session 展示、HEP3 TCP listener、CSV 导出，以及 full-size SIP payload OOB / crafted NFLOG TLV infinite-loop 修复。来源：https://api.github.com/repos/irontec/sngrep/releases/latest 、https://github.com/irontec/sngrep/releases/tag/v1.10.0。
- VoIPmonitor Sniffer 2026.11.0（2026-11-06）更新了 HEP RTCP MOS-LQ 计算选项、REGISTER failure text、ignore RTP before connect，以及 RTCP 统计/分析输出字段；这些 release notes 是重要提醒：不要用“只要看到 SIP 2xx 就注册成功”或“只要抓到 RTP 就证明通话媒体工作正常”的简单规则代替状态机。
- HOMER 11 文档继续列示 HEP ingest、Ingest/Storage/Node/Coordinator、DuckLake、VQRTCP collector 和 SIPREC 支持；项目声明 AGPL-3.0，部署规模和许可证与轻量本地工具不同。

### 修订后的 D1 对照组合

| 用途 | 对照基线 | 结果用途 |
|---|---|---|
| Protocol dissector / field offset oracle | TShark 5.0.0 | SIP、SDP、RTP、RTCP、SCTP、Diameter 的逐帧字段/offset 对拍 |
| Backward branch sampling | TShark 4.6.10 | 判断 5.x 的版本差异是否影响字段/启发式 |
| SIP dialog list / ladder / media UX | sngrep 1.10.0 | Call-ID、fork/early Dialog、消息顺序、codec 摘要、Media Inspector 和 RTP-only 检查 |
| Capture-point / QoS / RTCP-XR | HOMER 11 / VoIPmonitor Sniffer 2026.11.0 | 统计口径、reporter/target SSRC、RR/XR、媒体状态和跨点证据 |

**实现决策没有变化**：不把 Wireshark/sngrep/HOMER/VoIPmonitor 变成强制运行依赖；TShark 先作为独立 oracle 和可选本机适配器。生产引擎选择仍未冻结。版本事实引用：Wireshark官方 News https://www.wireshark.org/news/ ，TShark manual https://www.wireshark.org/docs/man-pages/tshark.html ，sngrep releases https://github.com/irontec/sngrep/releases ，VoIPmonitor changelog https://www.voipmonitor.org/changelog-sniffer ，HOMER 11 docs https://sipcapture.github.io/homer/ 。


### 本仓库新增对拍脚本

work/NetParse-Ops-Lab/tools/ims_tshark_oracle.py 可在已授权的 Windows/Linux 分析机上，对固定版本 TShark 进行协议计数与选定非身份字段比较。默认版本 5.0.0；4.6.10 通过 --expected-version 参数兼容抽测。该脚本不替代完整 Wireshark dissector parity，也不把原始 capture、Call-ID、号码或认证头写入差异 summary。


## 12. 2026-12-10 最终工具/标准语义交叉核验

本次将开源项目能力对照从“功能清单”进一步落到其数据/状态模型：

- Wireshark 5.0.0 正式发布于 2026-12-02；VoIP Calls 窗口通过 signaling 检测通话，并列出关联 RTP streams。它适合作为 SIP 呼叫发现、RTP 关联及逐帧解码对照，不是根因判断器。官方新闻与用户手册：<https://www.wireshark.org/news/20261202.html>、<https://www.wireshark.org/docs/wsug_html_chunked/ChTelVoipCalls>。
- sngrep 1.9.0 于 2026-10-05 发布；更新含 recently finished calls 的 RTP matching、Call-ID filter、IPv6 fragment reassembly state guard、非标准 SIP method、Call State filter。借鉴 Call List/Ladder/过滤交互，不应把它当作 RTP 质量分析器。<https://github.com/irontec/sngrep/releases>。
- HOMER 11 Storage Layout 将 SIP 消息按 call / registration / default 分类，且 SIP response（例如 200 OK、180 Ringing）按 CSeq 中 method 路由；RTP、RTCP JSON、RTCP binary、DNS 和日志分开存储。这是一个重要架构证据：响应类别必须结合 CSeq method；业务记录与媒体流分别建模，再用可验证关联键关联。<https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md>。
- VoIPmonitor Sniffer 2026.11.0（2026-11-06）更新包括 RTCP JSON 质量统计、cumulative lost、extended highest sequence 与 reporter SSRC 输出，并提供基于 RTCP-JSON loss 的可选 MOS-LQ 计算配置。借鉴其指标口径但不默认生成 MOS；本产品仍须将 severity/confidence 和 capture-point limitation 一并展示。<https://www.voipmonitor.org/changelog-sniffer>。
- RFC 3262 指明可靠 provisional response 使用 RSeq，PRACK 使用 RAck；PRACK 自身是具有独立响应的正常 SIP request。不能把每个 180/183 都当成必须 PRACK。<https://www.rfc-editor.org/rfc/rfc3262>。
- RFC 3264 定义 SDP offer/answer 及 m-line；port 0 用于拒绝/移除 media stream，不能简单解释为 UDP 端口不可达。<https://www.rfc-editor.org/rfc/rfc3264>。
- RFC 9260 定义 SCTP DATA TSN、B/E fragment flags；接收端必须按这些标志重组 user message。I-DATA interleaving 需按相应扩展独立处理，不能误用 classic DATA parser。<https://www.rfc-editor.org/rfc/rfc9260>。

参考入口：Wireshark <https://www.wireshark.org/news/20261202.html>；sngrep <https://github.com/irontec/sngrep/releases>；HOMER <https://sipcapture.github.io/homer/>；VoIPmonitor <https://www.voipmonitor.org/changelog-sniffer>；RFCs 3262/3264/9260。
