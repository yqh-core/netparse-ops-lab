# 有线调度 IMS：合并后基线与 D1 执行计划

**日期：2026-12-10**  
**仓库：** `yqh-core/netparse-ops-lab`  
**当前 main：** `e94898f087950bc507730e3f1e73ec4db68daf53`  
**状态：** 多协议 POC 已进入 main；合成回归通过；真实现场对拍、成熟工具语义验收和生产适配器选型仍未完成。

> 本文是 2026-12-10 PR #30 合并后的当前执行基线。此前的 docs/32 和会话纪要保留当时快照，不覆盖本文件和 PROJECT_STATE.json 的当前状态。

## 1. 当前真实状态

### 已完成

- PR #30 `[IMS] Port wired dispatch decoder POC onto current architecture` 已于 2026-12-10 合并，代码进入 main。
- 合并提交：`e94898f087950bc507730e3f1e73ec4db68daf53`。
- PR #30 精确 HEAD：`968d8525cd980ff1ec6bfaf9143aabb9e981ae31`。
- PR HEAD Parser CI：run `48547575016` SUCCESS；Project Integrity：run `48547575059` SUCCESS。
- 合并后 main Parser CI：run `48548833393` SUCCESS；Project Integrity：run `48548833267` SUCCESS。
- PR HEAD 检查包含 Python 3.10–3.13、TShark 5.0.0 合成 IMS 字段对照、TCP 10/100 MiB、服务端分页/导出、same-run A/B、对抗区间及高基数测试。合并后 main 的推送检查再次通过 Python 测试、TShark 合成 oracle、TCP 基准与 Project Integrity。
- PR #23 和 #29 已作为重复实现线关闭，评论中记录由 PR #30 取代。PR #26 的总体架构/协议矩阵/知识库规范继续作为主线文档。

### 尚未完成（不可用 CI 绿灯代替）

- 原始现场 PCAP 的完整字段/值/帧号/偏移独立对拍尚未完成。
- TShark 合成 oracle 只验证合成样例；不能证明现场协议语义全部正确。
- SIP 完整事务、注册绑定、fork Dialog、早期媒体与释放状态仍需跨真实样本验收。
- SDP 多版本 offer/answer、每个 m-line/MID 的有效协商和媒体映射需要继续完善。
- RTP/RTCP 需要做每方向、SSRC、PT、reporter/target SSRC、报告窗口和 RTCP-XR 语义对照；不能仅凭 RTP 包间隔生成接收端 jitter/MOS。
- SCTP I-DATA / association 生命周期、Diameter 分组 AVP 与厂商扩展仍是边界项。
- 生产 decoder/engine 仍为 **NOT_SELECTED**；许可证、Windows/Linux 部署、性能、隐私与维护成本尚待 ADR。
- 知识库规则目录当前 JSON 实际为 **20 条：12 active、8 planned**。12 条 active 均为 synthetic regression only；field-confirmed = 0、production-verified = 0。旧状态中的“16 条、12 active、4 planned”已与代码不一致，以 `work/NetParse-Ops-Lab/netparse/knowledge/ims_rules_v1.json` 为准。

## 2. 产品架构复核结论

不另建独立 IMS 工具，也不推翻 TCP/PCAP 底座。采用：

**共享捕获与承载基础 + 可扩展业务 Profile + 成熟解码器适配 + 可追溯协议事实 + 显式关联 + 业务生命周期 + 诊断知识库 + 简洁 UI。**

| 层 | 负责什么 | 不负责什么 |
|---|---|---|
| Capture / L0 | PCAP/PCAPNG、多文件、哈希、时间范围、LinkType、接口、方向、截断和资源限制 | 不将“未捕获”判断成“网络未发送” |
| Link/Network / L1 | SLL2、Ethernet、VLAN、ARP/ND、IPv4/IPv6、ICMP、分片 | 不凭单点包确定整个网络根因 |
| Transport | UDP datagram、TCP stream、SCTP association | 不混用三种承载语义 |
| Decoder Adapter | 固定版本 TShark 起步，输出版本化协议字段、错误和证据位置 | 不在 dissector 内直接判故障根因 |
| Protocol Facts | SIP message/transaction/Dialog、Registration、SDP revision、RTP/RTCP、SCTP/Diameter 结构事实 | 不把推断冒充原始观察 |
| Correlation | 通过 key、方向、时间窗和帧证据建立关联边 | 不按同 IP、端口或时间接近自动合并 |
| Business Lifecycle | 投影注册、呼叫、媒体、控制和释放的业务阶段 | 不把单个 Call-ID 等同一次完整业务呼叫 |
| Diagnostics / KB | 版本化规则、支持证据、反证、风险和下一步检查 | 不修改解析事实、不自动变更设备配置 |
| Operator UI | 先给阶段、结论、风险、证据和建议，再按需展开 | 不要求普通运维读完整协议字段树 |

### 需要长期保持的技术合同

1. 外部帧号保持 PCAP/Wireshark **1-based**；证据包括 capture ID、观察点、时间、方向、帧和可用的 byte offset。
2. Linux SLL2 kernel ifindex 与 PCAPNG interface_id 是不同编号空间；保留 Loopback、Ethernet、packet type、ARPHRD 和方向。
3. UDP 按 datagram 分析；没有通用 TCP ACK/重传语义。
4. TCP 必须先做有界字节流重组，再解析 SIP/TCP framing；缺口、冲突、截断、超限要标记 incomplete。
5. SCTP 按 association/stream/chunk 与 DATA/I-DATA 语义处理；不完整用户消息不得被当成完整 Diameter 事务。
6. 解析事实、关联结论、业务阶段、诊断规则分层。缺少证据时使用 UNKNOWN / UNLINKED / INCOMPLETE。
7. 每条 Finding 同时呈现 severity、confidence、capture completeness 和 evidence class（OBSERVED / DERIVED / HYPOTHESIS）。
8. 新增功能必须保护现有 TCP API/报告兼容，并量测报告体积、延迟、内存和分页成本。

`work/NetParse-Ops-Lab/netparse/communications.py` 继续作为兼容 facade。按责任边界逐步拆分 SIP transactions、Dialog/fork、RegistrationBinding、SDP timeline、media mapping、SCTP/Diameter、DispatchCall lifecycle 和 diagnostics；每个小模块/责任一个 PR。不要进行约 4,000 行入口的整体重写。

## 3. 完整业务分析顺序

| 阶段 | 协议与关键事件 | 系统应该回答的问题 |
|---|---|---|
| 0. 抓包质量 | PCAP/PCAPNG、时间范围、方向、观察点、LinkType、截断、过滤、多点时钟偏差 | 证据覆盖是否足够，哪些结论受限？ |
| 1. 网络接入 | SLL2/Ethernet/VLAN、ARP/ND、IPv4/IPv6、ICMP；DHCP 仅在观察到时分析 | 终端到网关/服务器的可见路径是否有异常线索？ |
| 2. 服务发现 | DNS A/AAAA/NAPTR/SRV、NTP | SIP 服务地址解析和时间线是否可信？ |
| 3. 承载 | UDP datagram、TCP connection/stream、SCTP association | 方向、握手、消息完整性和承载状态怎样？ |
| 4. 注册 | REGISTER → 401/407 challenge → 带认证重试 → 最终响应；Contact、Expires、refresh、deregister | 注册绑定是否建立、续期、过期或被移除？401/407 是否只是正常挑战？ |
| 5. 呼叫请求 | INVITE、100 Trying、代理/路由、事务重传和 fork | 请求到达了哪个观察点，哪些分支得到响应？ |
| 6. 进展/振铃 | 180 Ringing、183 Session Progress；满足 100rel 时才检查 RSeq/PRACK/RAck | 是普通振铃、早期媒体，还是可靠临时响应未闭合？ |
| 7. 最终应答 | 200 OK（必须按 CSeq method 归属）、ACK；区分 2xx 与非 2xx ACK；区分 CANCEL 的 200 与原 INVITE 的 487 | 哪个 Dialog 被接听，ACK 是否对应正确事务？ |
| 8. 媒体协商 | SDP Offer/Answer、每版 o= session version、m-line/MID、PT/codec、地址/端口、方向、RTCP/rtcp-mux | 当前生效的媒体合同是什么？是否有拒绝或 hold？ |
| 9. 媒体传输 | RTP 双向流、SSRC、PT、序列号、时间戳、telephone-event；RTCP SR/RR/SDES/反馈/XR | 每条媒体腿是否可见？哪些质量指标有接收端报告支持？ |
| 10. 通话内控制 | re-INVITE、UPDATE、hold/resume、INFO、REFER、NOTIFY、Session Timer、DTMF | 通话中协商变化是否影响媒体和状态？ |
| 11. 释放 | 每个 Dialog 的 BYE/对应 2xx；CANCEL/487；抓包结束边界 | 哪些分支已释放，哪些因证据缺失而未知？ |

**协议状态不能只按响应码判断。** 200 必须关联 CSeq method；180 不证明物理终端已经响铃；183 不一定有 SDP 或可用早期媒体；PRACK 的 200 不是接听；单点 RTP sequence gap 是采集点观察到的缺口候选，不等于网络真实丢包。

## 4. 协议故障范围：按首期收益排序

| 协议/域 | 首批排查主题 | 必须防止的误判 |
|---|---|---|
| Capture / SLL2 | 单向/截断/过滤、混合接口、Loopback 与 Ethernet、镜像重复 | 没抓到响应不等于对端没发 |
| ARP / IP / ICMP | 邻居请求无响应、不可达、TTL/路由线索、分片丢失 | 需要观察范围、方向与相邻点证据 |
| DNS / NTP | RCODE、NAPTR/SRV/A/AAAA、解析时延、时钟偏差 | 只对实际观察或明确选用的流程给结论 |
| UDP | 有事务语义的应用请求无匹配响应、方向/长度异常 | UDP 本身没有通用 ACK/重传 |
| TCP | SYN 无回应、重传/重复 ACK 候选、零窗口、RST/FIN、重组缺口、SIP framing 不完整 | 区分网络事件、抓包丢失、离线 EOF 和卸载影响 |
| SIP 注册 | challenge 重试失败、无最终响应、Contact/Expires/刷新异常、reg SUBSCRIBE/NOTIFY | 401/407 本身通常不是故障 |
| SIP 呼叫 | INVITE 无响应、临时响应后无结果、PRACK/RAck 不匹配、2xx 缺 ACK、fork 关系混乱、BYE 未闭合 | 所有事务按 branch/CSeq/方向/Dialog 关联 |
| SDP | Offer 无 Answer、m-line 不匹配、codec/PT 不兼容、地址/端口错误、hold/端口 0、后续 revision 未生效 | 动态 PT 必须在有效 SDP revision 中解释 |
| RTP | 无匹配媒体流、单向可见、建立后中断、序列异常、SSRC/PT/tuple 变化 | 区分采集缺包和网络真实丢包 |
| RTCP | SR/RR 方向不明、reporter/target SSRC 错配、报告窗口不足、XR 不可见 | 没有 RR/XR 不计算接收端 loss/jitter/MOS |
| SCTP / Diameter | association 变化、DATA/I-DATA 缺片/冲突、请求应答不匹配、必要 AVP 缺失 | 不解析不完整用户消息；敏感 AVP 默认不回显 |

DHCP、SIP/TCP、TLS/SIPS、IPsec、SRTP、RTCP-XR、IGMP/MLD/PIM、H.248/MGCP、ISUP/SIGTRAN、SIPREC、MCPTT 等仍按实际部署抓包和故障案例触发，不为了协议清单扩张首期。

## 5. 市场与成熟工具对标：复用工作流，不复制重平台

| 成熟项目 | 可以借鉴 | 本项目的边界 |
|---|---|---|
| Wireshark/TShark | 大量成熟 dissector、字段树、frame/offset、JSON/fields/PDML 等对拍方式 | 先做固定版本 oracle/adapter；生产引擎待许可证、性能、隐私与部署 ADR |
| sngrep | SIP call list、ladder、Dialog 浏览、Media Inspector、RTP 检查 | 借鉴交互，不复制 GPL 代码或未经许可捆绑二进制 |
| HOMER 11 | 多观察点 HEP、SIP/注册分域、按 CSeq method 解释响应、媒体/RTCP 数据域 | 借鉴关联和证据模型；不引入其完整数据湖/集群架构到轻量本地工具 |
| VoIPmonitor Sniffer | SIP/RTP/RTCP/RTCP-XR、media leg、reporter SSRC 和质量报告窗口 | 借鉴媒体方向和指标语义；Sniffer 与商业 GUI 授权需分别审查 |
| SIPp | 可重复 REGISTER、认证、183/PRACK、多 Dialog、RTP/SRTP 场景 | 用于生成正反例和回归，不把合成测试当真实现场需求 |
| Asterisk / Kamailio | 实际 SIP 状态机、互操作和部署配置案例 | 作为行为参照/测试端，不当作 PCAP 解析依赖 |

### 公开社区线索及其工程转化

- [sngrep #466](https://github.com/irontec/sngrep/issues/466)：用户报告一个 TCP stream 中串接多条 SIP 消息（如 SUBSCRIBE 与 REGISTER），不能按一个 TCP segment/packet 仅解析一条 SIP 消息。转化为 TCP 重组后多消息 framing、Content-Length、残缺消息回归。
- [sngrep #499](https://github.com/irontec/sngrep/issues/499)：用户报告 IP 分片首片尚无 UDP/TCP 头，按端口过滤无法识别后续分片。转化为网络层重组/分片状态和 transport 分类测试。
- [sngrep #510](https://github.com/irontec/sngrep/issues/510)：社区请求 SCTP 支持。该 issue 是一个功能需求线索，不代表 SCTP 是所有调度现场的普遍需求；本现场 PCAP 已观察到 SCTP，因此按现场证据保留相关分析。
- sngrep 1.10.0 已发布 Media Inspector、媒体流检查、协商 codec 展示等功能；HOMER 11.0.390 于 2026-12-09 发布；SIPp 3.8.0 于 2026-10-13 发布，具备多 Dialog 和媒体测试改进。版本时间是研究快照，未来复核时要重新读取上游 release 和 issue。
- 社区 issue 是用户问题证据，不是问题发生率或市场份额。Stars、功能数量和标准条目都不能独立证明需求。

## 6. 知识库治理与风险呈现

机器规则与用户解释分离。每条规则必须带：稳定 ID/version、业务阶段、协议/方向、触发前提、可复现条件、支持帧/字段、反证或缺失证据、解释、1–3 个下一步检查、预期结果、误报边界、标准/上游来源、测试用例和验证状态。

### 三个独立维度

- **Severity（业务影响）**：P0 紧急、P1 高、P2 中、P3 提示；描述可能的业务影响，不代表根因已确定。
- **Confidence（证据置信度）**：HIGH / MEDIUM / LOW；反映当前帧、关联与采集点对结论的支持程度。
- **Capture completeness（抓包完整度）**：FULL / ONE_SIDE / PARTIAL / UNKNOWN；限制分析范围，不等于网络质量评分。

证据类型固定为 OBSERVED（直接观察）、DERIVED（可复算推导）、HYPOTHESIS（待验证假设）。高 Severity + 低 Confidence 应写“需优先核查”，不能写“已定位根因”。

规则验证状态严格升级：

`RESEARCH_ONLY → SYNTHETIC_REGRESSION → FIELD_CONFIRMED → PRODUCTION_VERIFIED`

每条启用规则至少测试：正常正例、故障正例、重要反例、单向/截断/缺帧、重传/乱序和多 Dialog/多媒体腿边界。现场验证需要授权脱敏样本、明确采集点与人工核对；生产验证需要跨版本、反例和实际运维闭环。

当前目录是 20 条（12 active / 8 planned），12 active 都还是 synthetic-only。优先补齐当前 12 条规则的测试覆盖与解释，不先无限扩充目录。

## 7. 产品界面约束

首期只保留三屏：

1. **抓包概况**：文件、时间、接口、观察点、完整度、发现的协议及分析限制。
2. **业务/通话列表**：注册状态、呼叫阶段、媒体状态、风险等级、置信度。
3. **通话详情**：SIP ladder、SDP revision/m-line、RTP/RTCP 每方向、故障结论和证据帧。

第一屏结论使用日常运维语言；协议字段、标准条文和原始十六进制按需展开。每条 Finding 可以直接跳到原始帧及采集点。默认只给最重要的 1–3 个下一步检查，不堆满屏协议术语。

## 8. 分阶段执行计划

| 阶段 | 工作内容 | 退出条件 |
|---|---|---|
| D1-A 现场与 oracle 对拍 | 在授权本地环境使用脱敏副本；固定 TShark 版本，对协议/帧/字段/值/offset 做分类差异对照 | 明确一致、覆盖差异、位置差异、表示差异和采集点差异；不留未归因差异 |
| D1-B 成熟工具语义对照 | 对照 sngrep 的事务/Dialog/fork/ladder/media；HOMER 的多点/注册/CSeq；VoIPmonitor 的媒体腿、RTCP reporter/target 与质量窗口；SIPp 构造场景 | 输出可复现对照表和最小整合缺口，不只罗列功能 |
| D1-C 解码器适配 ADR | 核验 TShark 固定版本、字段覆盖、许可证/分发、Windows/Linux 安装、调用超时/取消、资源、隐私与回退 | 生产 decoder 选择有证据、有版本、有部署方式；未过门禁则保留 NOT_SELECTED |
| D2 数据合同冻结 | 固定 FrameEvidence、ProtocolFact、CorrelationEdge、RegistrationBinding、SIP transaction/Dialog、SDP revision/media section、RTP/RTCP、DispatchCall、Finding | Schema 有版本、未知/不完整状态明确、旧 TCP JSON/API 兼容 |
| D3 协议域逐步完善 | SIP transaction → 注册/Dialog/fork → SDP timeline → RTP/RTCP 每方向 → SCTP/Diameter → DispatchCall lifecycle | 每个责任域独立 PR，Golden、oracle、正反例和性能门禁通过 |
| D4 知识规则与 UI | 逐条完成规则正反例、证据跳转、风险/置信度/完整度分离、三屏操作流程 | 不把 synthetic-only 标为现场确认；普通运维可从结论直接找到证据 |
| D5 条件协议扩展 | 仅按现场样本和实际工单引入 DHCP、SIP/TCP、TLS、SRTP、组播、H.248、ISUP、MCPTT 等 | 每项有真实问题、上游/标准佐证和明确整合缺口 |

### 当前唯一主工作包

**DISPATCH-IMS-D1：真实现场字段对拍 + 成熟工具语义对照 + Decoder Adapter ADR。**

在 D1 结束前，不以“协议覆盖率”为由继续大规模扩写解析器。先把当前 POC 的现场差异和外部工具差异弄清楚，再选择一个最小且可验证的代码增量。

## 9. 隐私、安全与现场样本要求

原始现场 PCAP 包含 SIP Digest 认证材料和明文 SNMP community。仅在授权本地环境处理原件；公开仓库、CI artifacts、普通日志和会话纪要中不得包含原 PCAP、认证值、真实号码、敏感 AVP、音频或可还原身份的标识。对拍保存必要的脱敏字段、帧号/offset、版本和汇总差异即可。

D1 不需要用户重复上传同一份抓包。只有需要新场景或当前样本证据范围不足时，才按 `docs/25_有线调度完整通话抓包交接模板.md` 请求补充样本与观察点说明。

## 10. 新会话接续

触发语保持不变：

**“按 GitHub 的项目计划和工作方法进行推进。”**

执行时必须先读最新 `PROJECT_STATE.json`、本文件、docs/11、最新会话纪要、main、PR 和 Actions；以当时最新 SHA 为准。每轮把结果、差异、测试、风险、未完成项和下一项唯一主任务同步到 GitHub。禁止 WSL；不使用 TinyFish；不把旧 run、旧 SHA 或规划文字说成当前验证结果。
