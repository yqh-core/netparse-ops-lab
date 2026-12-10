# 27 · DISPATCH-IMS-02：成熟解码器对照 POC 与实施计划

**建立日期：2026-12-10**  
**当前状态：READY；下一唯一执行工作包。**  
**代码状态：尚未开始 SIP/SDP/RTP/RTCP/SCTP/Diameter 生产解析实现。**

## 1. 决策目标

以现场真实协议证据为基准，判断哪些成熟组件可作为结构化解码 oracle、哪些只适合流程/UI 参照，以及 NetParse 必须补足的跨协议业务关联能力。D1 的产出是可重复的 POC、字段/语义对照、Adapter ADR 和最小业务数据契约，不是立即增加大量 parser 文件。

**现有基线：** PROJECT_STATE.json 中已记录 TCP Golden 参考 TShark 4.6.6。D1 暂沿用 4.6.6 作为首个可重复对照版本；执行时记录可执行程序实际版本、构建信息、参数和操作系统。若需升级版本，必须作为显式比较，不覆盖原始基线。

## 2. 当前已知事实与缺口

| 项目 | D0 现场证据 | 当前源码/工具状态 | D1 需要验证 |
|---|---|---|---|
| PCAP / PCAPNG | classic PCAP；SLL2 LinkType 276；Loopback + Ethernet | 现有 reader 和 SLL2 基础识别 | interface index、packet type、ARPHRD、方向/offset 的事实保留 |
| SIP / UDP | REGISTER challenge/retry/200、SUBSCRIBE/NOTIFY、多个 Call-ID/Dialog、GroupAS | 没有业务级 SIP transaction/dialog parser | TShark message/transaction/Dialog 与 sngrep ladder 对照 |
| SDP | 两条 RTP 媒体腿；PT0、PT101、ptime 20ms | 没有 revision/m-line/offer-answer 模型 | SDP 多版本、方向、codec/PT、RTCP 映射对照 |
| RTP / RTCP | 2,019 RTP；6 个 SR/SDES；未见 RR/XR | 没有 SDP-linked media flow/质量模型 | RTP 方向/SSRC/PT/序列/时序、SR/RR/XR 口径对照 |
| SCTP | 80 个 SCTP 包；62 个 Diameter DATA chunk | 没有 Association/Chunk/Diameter 业务解析 | SCTP chunk 与 Diameter header/transaction 解析 |
| Diameter | Base DWR/DWA、Cx UAR/SAR/LIR/MAR、Sh UDR/SNR | 未实现 | App-ID、Command-Code、Request/Answer、关键 AVP |
| TCP | 现场有 TCP；尚未确认 SIP/TCP | 已有 TCP session/reassembly，生命周期收尾未完成 | 不重写 TCP；如合成样本使用 SIP/TCP，验证 framing 复用和 incomplete 边界 |
| 许可/分发 | 组件许可边界已登记 | 仓库尚无 LICENSE 文件；未选择生产引擎 | 逐组件确认许可、运行/分发边界和 Windows 部署成本 |

原始现场 PCAP 含 SIP Digest 材料与明文 SNMP community，**不得提交到公开 GitHub、PR、Issue、日志附件或 CI artifact**。原始文件只在获授权的本地环境处理；建立脱敏/合成测试语料时再次检查认证头、号码、IP、Call-ID、AVP 身份和 payload。

## 3. 候选工具职责与取舍

| 候选 | 借鉴/验证的能力 | 不应误用的边界 | D1 方式 |
|---|---|---|---|
| Wireshark / TShark | SIP/SDP/RTP/RTCP/SCTP/Diameter dissector、字段名、packet tree、frame 位置；VoIP Calls、SIP Flows、RTP Stream Analysis | 解码字段或 Expert Info 不等于根因；调用/捆绑许可要单独评估 | 固定版本 CLI，JSON/EK/PDML/fields 多视图对照 |
| sngrep | PCAP SIP call grouping、Dialog ladder、过滤和运维导航 | SIP ladder 工具，不是 RTP QoS 引擎；按 Call-ID 分组不能自动还原 GroupAS 的 DispatchCall；其 packet/message 假设不能代替 SIP/TCP stream parser | 使用脱敏 SIP PCAP，记录各 Dialog 的分组与显示顺序 |
| HOMER | 多观察点、HEP、SIP/RTP/RTCP/DNS 关联、QoS 报告及检索工作流 | 是服务端采集/存储/检索平台；部署栈与维护成本过重，不复制整套平台 | 设计/文档级 workflow 对照；不为 D1 引入完整数据库集群 |
| VoIPmonitor sniffer | RTP/RTCP/RTCP-XR 质量统计、单位、codec clock rate、Diameter/SCTP 覆盖线索 | sniffer 与 commercial GUI 许可不同；商用 GUI 功能不可视为可复用开源实现 | 对照官方文档/源码/测试和指标口径；无许可决议前不捆绑 |
| SIPp | REGISTER/INVITE/100/180/183/PRACK/200/ACK/BYE 与 RTP 生成场景 | 测试流量发生器，不是生产解析器，也不是真实现场需求证据 | 构造确定性正例/负例 PCAP 与协议状态测试 |
| Asterisk / Kamailio | 真实互操作问题、事务/路由/媒体协商配置与回归场景 | SIP 服务器实现，不是解析产品，不作为生产运行依赖 | Issue/测试案例转成 parser regression 与 KB source case |

## 4. D1 执行步骤

### D1.1 固定执行环境与工具证据

记录：
- OS、CPU、RAM、Python 版本、NetParse commit；
- TShark 的完整版本文本（暂定与现有 TCP Golden 一致的 4.6.6）；
- sngrep、SIPp 版本；HOMER/VoIPmonitor 只做必要的版本/许可/文档核验；
- 二进制 SHA-256（适用时）、启动参数、退出码、stdout/stderr、运行耗时和峰值内存；
- 每份输入的 SHA-256、格式、包数、LinkType、时间范围、脱敏等级。

Windows 环境优先使用原生安装程序和原生命令行；不依赖 WSL。TShark 可由 Wireshark 安装包提供。执行前先用 version 命令确认实际程序，不从 PATH 名称推断版本。

### D1.2 建立最小可重复语料

语料分三类：
1. **Synthetic baseline**：SIP/UDP 注册挑战、呼叫状态、早期媒体、PRACK、最终应答、BYE；多 Dialog/GroupAS；两条媒体腿；RTP PT 映射；RTCP SR/RR；SCTP 多 chunk；Diameter request/answer。
2. **Negative/edge fixtures**：401 无后续重试、重复 183/RSeq、缺 PRACK、无 SDP 的 183、INVITE 200 缺 ACK、CANCEL 与最终响应竞态、多 m-line、port 0、动态 PT、RTP 单向、无 RR、畸形 RTCP block、SCTP/Diameter 长度错误。
3. **Authorized redacted field evidence**：仅在本地离线使用经授权且脱敏的样本。公共仓库优先保存 synthetic PCAP、脱敏字段摘要、期望结果与输入 SHA，不保存原始现场数据。

同一逻辑流程要有相似但不同业务的负例，验证 DispatchCall 关联不会只按时间、IP 或 Call-ID 猜测。

### D1.3 TShark structured-output oracle

先保存原始版本和完整命令，再按同一个输入导出：

~~~powershell
tshark -v
tshark -r .\fixtures\dispatch_synthetic.pcapng -T json -Y "sip || sdp || rtp || rtcp || sctp || diameter" > .\out\dispatch.json
tshark -r .\fixtures\dispatch_synthetic.pcapng -T ek -Y "sip || sdp || rtp || rtcp || sctp || diameter" > .\out\dispatch.ek
tshark -r .\fixtures\dispatch_synthetic.pcapng -T pdml -Y "sip || sdp || rtp || rtcp || sctp || diameter" > .\out\dispatch.pdml
~~~

这些命令是候选运行样例，执行前须以实际版本的 help/字段注册表验证显示过滤器和输出选项。PDML 体积较大，只对小型 fixture 或筛选帧运行；大文件优先 fields/EK/JSON，控制输出和超时。

对照维度：
- 总包数、协议命中数、各业务消息数；
- SIP method/status、Call-ID/tag/CSeq/branch、Via/Route/Contact、Event/Expires；
- SDP 每个 revision/m-line 的 address/port/protocol/PT/rtpmap/fmtp/direction/ptime/rtcp 属性；
- RTP 每方向 packet count、SSRC、PT、序列范围、时序指标；
- RTCP packet type、SR/RR/XR block 和 reporter/source 语义；
- SCTP association/chunk 数、DATA TSN/stream/PPID；
- Diameter Application-ID、Command-Code、Request/Answer 与事务 ID；
- frame number、byte offset（若输出支持）、原始字段表示与错误/截断说明。

差异必须分类：
- VALUE：字段值不同；
- POSITION：byte offset/长度不同；
- COVERAGE：一方识别、另一方未识别；
- REPRESENTATION：字段树/列表/分段表达不同；
- SEMANTICS：两个结果均有字段，但状态/关联含义不一致；
- CAPTURE：输入本身缺少必要观察点/方向/时间窗。

不得只比较字符串相等；需要对字段类型、单位、列表、缺省值和适用条件归一化。

### D1.4 sngrep SIP ladder 对照

- 对同一脱敏 SIP 样本，用 sngrep 离线读取并保存分组/显示结果截图或结构化观察记录。
- 核对 REGISTER challenge/retry、INVITE 100/180/183、PRACK、多个 To-tag、多个 Call-ID、ACK/BYE。
- 记录 sngrep 将哪些报文归为一个 Call-ID 组，以及它不会做的跨 Call-ID DispatchCall 业务聚合。
- 对 SIP/TCP 分段、单段包含多个 SIP 消息的边界，不把 sngrep 的显示行为作为唯一 parser oracle；优先由 TShark 与明确的 stream fixture 验证。

### D1.5 HOMER / VoIPmonitor media workflow 对照

以样本字段和产品文档/可运行版本为依据，分别核验：
- SIP 与 RTP 关联需要哪些 key/HEP metadata/capture point；
- 每个 media leg/direction/SSRC 是否能单独查看；
- RTP-only 时 UI 如何表达统计边界；
- SR/RR/XR 是否区分 reporter SSRC 与 source SSRC；
- codec clock rate、jitter 单位、packet loss 和 MOS 的计算输入；
- 多观察点重复副本如何处理；
- 是否把 call signaling success 错当成 media success。

不为了借鉴工作流而部署长期存储集群。D1 主要目标是确认 NetParse 的小型 PCAP 场景需要哪些数据、视图和证据字段。

### D1.6 许可、隐私和部署决策

必须核验项目根许可证、子目录许可证、可执行程序再分发、动态链接/调用边界、第三方数据/测试样本许可证、Windows 平台和运维成本。D1 不对复杂许可证问题给出未经审查的法律结论；有疑问时保留为未决风险并避免复制/捆绑代码。

当前仓库公开但根目录尚无 LICENSE 文件；这是项目 owner 的独立决策。外部工具许可不能通过“只调用命令”一句话跳过检查。

## 5. D1 交付物

| 交付物 | 路径建议 | 必须包含 |
|---|---|---|
| 环境与版本记录 | docs/research/dispatch_d1_environment_2026-12-10.md | OS、工具版本、commit、命令、输入 SHA |
| TShark 字段/语义对照 | docs/research/dispatch_d1_tshark_parity_2026-12-10.md | counts、字段矩阵、差异分类、限制 |
| SIP ladder 对照 | docs/research/dispatch_d1_sip_ladder_2026-12-10.md | sngrep 版本、Dialog 切分、边界 |
| 媒体质量对照 | docs/research/dispatch_d1_media_qos_comparison_2026-12-10.md | RTP/RTCP 字段、单位、质量边界 |
| Adapter ADR | docs/04_决策记录.md 新增 ADR | TShark adapter 是否采用、接口、降级、依赖和许可 |
| 业务数据契约 | docs/28_有线调度业务事实与关联数据契约.md | CaptureObservation、SIP/SDP/Media/Diameter/DispatchCall/Evidence |
| 测试语料 | tests/fixtures/dispatch/ | synthetic/redacted only；README、SHA-256、expected facts |
| 会话交接 | docs/conversations/ | 本轮结果、精确 commit、未完成门禁、下次入口 |

## 6. D1 验收标准

D1 只有在以下条件全部满足后才能标记 ACCEPTED：

1. 固定版本 TShark 在选定语料上可重复运行，完整记录版本、参数、退出码和输入 SHA。
2. SIP/SDP/RTP/RTCP/SCTP/Diameter 的字段和消息统计具备明确的 oracle 比较结果；所有差异分类，没有未解释的关键状态机差异。
3. 认证重试、多个 Dialog/GroupAS、183/PRACK、多个 SDP revision/m-line、两条媒体腿、无 RR/XR、Diameter Cx/Sh 等现场实际观察均有确定性测试或可复核脱敏证据。
4. 无 RR/XR 的语料不会输出接收端 MOS/丢包/抖动结论；183 无 SDP/RTP 不会报告早期媒体成功。
5. sngrep 的可用范围与限制、HOMER/VoIPmonitor 的可借鉴工作流和许可边界已记录。
6. 没有原始现场 PCAP、认证头、真实号码/Call-ID、明文 SNMP community 或敏感 AVP 进入公共仓库/CI artifact。
7. 适配器、字段映射和数据契约形成 ADR；如仍有差异无法解释，则 D1 为 BLOCKED/PARTIAL，不提前进入 production parser。
8. GitHub PR 的最新精确 HEAD 通过 Parser CI、Project Integrity/明文守卫；合并后重新读取 main 和状态文件。

## 7. D1 后的开发顺序（依赖关系）

| 顺序 | 工作包 | 最小范围 | 退出条件 |
|---|---|---|---|
| D2 | 统一业务数据契约 | CaptureObservation、PacketEvidence、SipMessage/Transaction/Dialog、RegistrationBinding、SdpRevision/MediaSection、MediaFlow、RtpStream/RtcpReport、SctpAssociation、DiameterMessage/Transaction、DispatchCall、Evidence、Finding | schema 稳定、关联键可解释、frame 可回溯 |
| D3-A | SIP/UDP 注册与呼叫信令 | REGISTER challenge/retry、SUBSCRIBE/NOTIFY、INVITE provisional/final、PRACK/CANCEL/ACK/BYE、multi-dialog | 与 TShark/sngrep 对照，正负例通过 |
| D3-B | SDP offer/answer | 多 revision/m-line、codec/PT、direction、地址和 RTCP 属性 | 每条媒体合同有唯一 revision/帧证据 |
| D3-C | RTP/RTCP | SDP-linked 双向媒体腿、SSRC/PT、序列/时序、SR/RR/XR、telephone-event | 无反馈时输出边界提示；对照质量指标 |
| D3-D | SCTP/Diameter | Association/Chunk、Base/Cx/Sh header/command/transaction 和必要 AVP | 现场观察的命令可识别且正确匹配 |
| D4 | 知识库规则引擎与简洁 UI | candidate/validated 规则、严重程度/置信度/证据完整度、下一步检查 | finding 可复核、误报负例通过 |
| D5 | 多观察点、现场验收和发布 | CaptureObservation、去重、时钟偏差、拓扑/日志佐证、Windows 本地交付 | 故障包完成端到端可复现演示，资料完整 |

SIP/TCP 只有在现场样本或产品需求明确要求时启用，复用现有 TCP reassembly 并单独验收 SIP framing。UDP 与 TCP 的 transport 语义分开实现。组播、MCPTT、H.248/MGCP、ISUP/SIGTRAN、TLS/IPsec/SRTP 解密等继续按现场证据条件纳入。

## 8. 当前阻塞与恢复条件

- **D1 Oracle**：D0 环境没有可用 TShark。需在原生 Windows 或已安装 Wireshark/TShark 的环境确认 4.6.6 实际二进制和运行输出。
- **脱敏样本**：原始 PCAP 含认证材料和明文 community；使用者须在本地处理，绝不要求把密码/认证头发到聊天。
- **现场拓扑**：Loopback/物理网卡映射、多个 subscriber identity 与 GroupAS 节点语义仍需现场上下文确认。
- **许可证**：仓库根目录 LICENSE 未决；在此之前不捆绑第三方开源代码/二进制。
- **TCP 基础**：TCP-LIFECYCLE-01 的 cleanup、FIN/RST late data、tuple reuse、slow consumer 和 soak 尚未全部关闭；如 SIP/TCP 依赖这些语义，必须先补齐对应门禁。

## 9. 本轮执行状态

本次只建立了状态机/知识库规范和 D1 计划，不声称已运行 TShark、sngrep、HOMER 或 VoIPmonitor，也没有增加生产解析代码。下一主工作包保持 DISPATCH-IMS-02 / D1。后续每轮遵循 docs/13：读 main/state → 短分支 → 小批次提交 → CI → 回读 → 更新 PROJECT_STATE、docs/11 和会话纪要。
