# 有线调度通信运维：GitHub 上游问题与工具能力信号（2026-12-12）

**用途：** 为 NetParse Ops Lab 的协议分析边界、产品优先级和验收语料提供公开工程信号。  
**范围：** 直接核验上游 GitHub Releases、Issues、Pull Requests 和维护文档；补充既有 Reddit/工具文档研究。  
**限制：** issue 数量、点赞数或单个维护者报告不构成市场规模、故障发生率或普遍根因统计。证据等级只说明材料对工程决策的支撑程度。

## 1. 本轮结论

1. NetParse 不应替代 Wireshark/TShark、sngrep、HOMER、VoIPmonitor 或 SIPp。差异化应放在：多观察点证据边界、协议对象正确关联、面向运维人员的故障阶段解释、风险/置信度/完整度分离，以及可回到原始帧的下一步检查。
2. 成熟开源项目仍有工程边界和用户工作流缺口。例如 sngrep 存在 nested VLAN/QinQ 解析问题报告，同时用户也明确提出过 Call List 导出需求；这类信号适合转成回归测试或轻量工作台能力，而不是盲目增加解析器功能。
3. HOMER 11.0.391 是安全发布，不应把旧 11.0.367 基线视为可直接部署版本。必须在隔离环境验证 SQL 权限、FlightSQL、HEP ingest、查询上限、内存、隐私和现有仪表板兼容性。
4. SIPp 是可重复呼叫/媒体场景生成器，不是离线抓包解析器；应用它构造注册、fork、多 Dialog、SIP/TCP、RTP/RTCP 和异常场景，为 NetParse 建立可复现正反例。
5. 对单向 RTP、媒体中断等问题，首要输出应是观察点/接口/方向/时间覆盖和实际帧证据，不应仅凭一份 PCAP 未见报文就判断网络丢包或终端故障。

## 2. 上游工具版本与职责核验

| 工具 | 核验版本 / 日期 | 适合复用的职责 | 对 NetParse 的决策 |
|---|---|---|---|
| Wireshark / TShark | 5.0.0，2026-12-02 发布 | 协议字段、Expert Info、Frame/Offset 对照 | CI 继续固定 5.0.0；新版本必须单独跑 Golden 和差异审查 |
| sngrep | 1.10.0，2026-11-25 发布 | SIP Call List、ladder、协商 codec、Media Inspector、RTP-only inspection、HEP3 TCP | 借鉴列表→ladder→媒体下钻；不照搬其终端 UI，也不把它当作完整多观察点因果分析器 |
| HOMER | 11.0.391，2026-12-11 发布 | HEP ingest、SIP/媒体事件存储与查询、监控工作台 | 作为可选观测后端；11.0.391 安全升级必须先隔离验证 |
| heplify | 2.1.2，2026-11-25 发布 | HEP agent / capture forwarding | 定位为采集转发组件，不替代 PCAP decoder |
| SIPp | 3.8.0，2026-10-13 发布 | UAC/UAS 场景、事务/多 Dialog、媒体和 PCAP 回放测试 | 用于 synthetic/lab 场景生产与回归；不作为解析器或现场证据来源 |
| VoIPmonitor | 在线排障文档 | RTP/RTCP 质量视图及媒体故障排查 | 借鉴媒体诊断线索；生产部署复杂度不作为 NetParse 默认依赖 |

### 版本与安全要点

- HOMER 11.0.391 的发布说明将其标为 security release。默认 raw SQL 权限收紧为 admin；FlightSQL proxy token 改为受限 SQL；单次查询默认最多 1,000,000 行；systemd unit 设置 MemoryMax=90%；并修复 HEP/HTTP ingest、SIPREC、登录/会话/API token/WebSocket 等安全边界。非管理员 SQL、Grafana/FlightSQL query 和 dashboard 行为可能改变，升级要做兼容性检查。
- sngrep 1.10.0 的发布说明包括 Media Inspector、协商 codec、SIP-free RTP inspection 和 HEP3 TCP listener，同时修复 full-size SIP payload 越界读取、crafted NFLOG TLV 无限循环等问题。升级版本不代表所有解析边界已无缺陷。
- heplify 与 HOMER 的职责不同：前者负责采集/转发，后者负责接收、存储和查询。HEP 链路不等于原始 PCAP 字节级取证。
- SIPp 3.8.0 增加/改进多 Dialog、SIP over WebSocket、Digest/SRTP、RTP stream/PCAP playback 和场景能力；其价值是构造可重复的对话，不是给真实现场 PCAP 自动下结论。

## 3. GitHub 用户问题与维护信号

证据分级：**A** = 多个独立来源互相佐证或有现场样本；**B** = 具体可复现问题并有工具/标准佐证；**C** = 单个 issue/PR/社区自述或功能请求，只能作为待验证需求信号。

| 公开信号 | 观察到的具体问题/需求 | 证据等级 | 对本项目的落点 |
|---|---|---|---|
| sngrep PR #564：nested VLAN / QinQ | 报告称双层 802.1Q 标签的 PCAP 可能被跳过或解析损坏，修复方向是循环跳过多层 VLAN tag | C | 在 Ethernet/VLAN/QinQ golden 中增加双标签、不同 TPID 顺序、截断和负例；以 TShark 5.0.0 对照，不能只因 sngrep 有缺口就认定 NetParse 已正确 |
| sngrep issue #265 → PR #585 | 用户希望导出 Call List 可见列（而非整份 SIP 报文）；后续实现 CSV 导出、列顺序、筛选/选中项、CSV escaping 和表格公式防护 | C | 说明运维人员有“呼叫清单→筛选→交付”需求。NetParse 先确保 JSON 证据报告；CSV 作为轻量后续功能，必须对导出字段脱敏并防 spreadsheet formula injection |
| HOMER security audit PR #1150–#1157 / release 11.0.391 | 覆盖 SQL 注入/权限、超大查询、登录锁定、HEP ingest/body bounds、SIPREC、token/session 与 WebSocket 安全 | B（上游安全公告/修复） | 将 HOMER 升级与接入列为部署门槛；隔离环境检查权限、查询兼容、资源限制和凭证/数据驻留；不默认内嵌或开放 raw SQL |
| SIPp PR #1294（Rust port RTP round-trip probe） | 提议以 RTP payload 回环标记探测真实路径 RTT，动机包括 SSRC 被改写、RTCP 缺失或不可靠 | C | 作为实验室测试能力候选；不从普通单向 PCAP 推导 RTT，也不把主动探测值等同于被动抓包证据 |
| VoIPmonitor Sniffer Troubleshooting | 单向音频排查列出 SPAN 仅镜像一个方向、SIP/RTP 处于不同接口/VLAN、NAT/媒体端口改写等采集和路径因素 | B | 对 ONE-WAY-RTP 先显示每观察点每方向包数、Section/interface、VLAN、NAT/SDP 地址端口线索与采集完整度；结论保持 hypothesis，提示补另一侧镜像或设备日志 |
| 社区媒体 relay idle-timeout 个案（既有 MARKET-02 记录） | SIP Dialog 仍存活，但 relay 在媒体静默后清除某方向 RTP stream | C | 仅保留 DRAFT 候选，检查 hold/mute/inactive SDP、comfort noise、RTCP 和 relay 日志；未复现不启用 active rule |

### 3.1 sngrep packet-parser 安全边界与 malformed-capture 回归线索（2026-12-12）

| 上游信号 | 可复现技术问题 / 修复 | 证据等级 | 对 NetParse 的工程落点 |
|---|---|---|---|
| [sngrep issue #589](https://github.com/irontec/sngrep/issues/589) → [PR #591](https://github.com/irontec/sngrep/pull/591) | SIP parser 在 payload 长度恰好达到固定 buffer 上限时，长度检查允许整个 buffer 被填满而无 NUL terminator，后续 C-string 处理越界读取；PR 将 buffer 扩大 1 byte 并在 ASan 下复测边界样本 | B（具体静态分析问题 + ASan 复现/修复记录） | 在 SIP datagram/TCP stream framing 测试中覆盖最大允许长度、恰好上限、超限与 NUL/边界处理；拒绝依赖隐式 C-string 终止假设 |
| [sngrep issue #589](https://github.com/irontec/sngrep/issues/589) → [PR #592](https://github.com/irontec/sngrep/pull/592) | crafted NFLOG TLV 长度小于最小头长时，解析循环的 offset 不前进而无限循环；异常长度还可能越过 capture boundary；PR 对最小长度与 caplen 范围作拒绝，并以 ASan 验证 | B（具体 parser progress/bounds 缺陷 + ASan 复测） | 对可变长度链路层/协议 TLV 加入 progress invariant：每次循环必须前进或失败；所有 offset/length 做 overflow-safe caplen bound；资源限制时输出明确 incomplete，不无限循环 |

该信号是 parser 安全与恶意/畸形抓包鲁棒性的工程证据，不代表故障发生率或市场规模。NetParse 只吸收回归方法和边界策略，不直接复制 sngrep 实现；持续以固定 TShark oracle、独立正反例和 Project Integrity 验证。

## 4. 需求 → 成熟工具 → 项目差距

| 运维任务 | 成熟工具覆盖 | NetParse 应做的最小增量 |
|---|---|---|
| 查明抓包是不是完整 | Wireshark/TShark 可看帧、接口和专家信息；VoIPmonitor 有采集侧排障材料 | 显示 Capture Quality、Section/interface、方向覆盖、截断/drop/filter/时钟未知；“未看到”不直接等于“网络丢失” |
| 找到某次呼叫并查看阶段 | sngrep Call List + ladder | 一次业务入口；REGISTER、INVITE、100/180/183/PRACK、final、ACK、CANCEL/487、BYE 阶段化，并保留原始帧 |
| 判断 SIP 和媒体是否一致 | sngrep Media Inspector、VoIPmonitor RTP/RTCP、HOMER HEP | 分离 Dialog、SDP revision/m-line、media leg、direction、SSRC/PT/codec epoch；SIP 存活不代表 RTP 持续或终端已播放 |
| 跨观察点关联 | HOMER 可汇总 HEP 数据，但 HEP/时间戳不自动证明路径 | 以两端帧证据、capture scope、路径说明和 ClockEvidence 逐级给 candidate/confirmed；缺关键证据时保持 candidate / NOT_COMPARABLE |
| 复现注册/通话/媒体问题 | SIPp 生成呼叫场景；TShark 作独立 oracle | 固定 seed/输入 SHA/预期事实/禁止推断事项的 synthetic fixtures；区分正例、反例和未知样本 |
| 交付运维结果 | sngrep CSV、HOMER dashboard/report | 默认显示业务阶段、异常、Severity、Confidence、Completeness 和 1–3 个检查动作；原始字段/帧证据可下钻，结构化 JSON 先于 CSV |

## 5. 对故障知识库的治理

- 本轮公开问题不改变现有 20 条规则（12 active / 8 planned）的成熟度；active 规则仍为 synthetic-only，field-confirmed 与 production-verified 均为 0。
- QinQ 解析、单向 RTP 与媒体 relay idle-timeout 应进入回归/待验证候选，不以 issue 的数量推导发生率。
- ONE-WAY-RTP 首屏必须把业务影响与证据强度分开：Severity 可高，但单观察点、方向未知、时钟未知时 Confidence/Completeness 必须下降。
- “PCAP 中看到 RTP”最多证明该采集点可见报文；不能证明操作系统应用已读取/解码，不能证明扬声器播放。
- “另一个观察点没有看到报文”只能描述未观察到；必须有两侧镜像/接口/过滤/采集 drop 和设备计数器证据，才能逐步排除采集问题。
- 新规则成熟度继续按 DRAFT → SYNTHETIC_PASS → TOOL_CORROBORATED → FIELD_CONFIRMED → PRODUCTION_VERIFIED 提升；未经授权脱敏现场数据验证，不升级到现场/生产级。

## 6. 与当前开发主线的关系及优先顺序（2026-12-12 合并状态校正）

### 当前代码门禁与交付事实

- D2.4.3-B2-A（PR #96）已合并：evidence-bound SIP Dialog/fork candidate builder，唯一 initial INVITE root，UDP/TCP contributing-frame provenance，默认关闭 batch flag。
- D2.4.3-B2-B（PR #99）已合并：独立、默认关闭、双语 Dialog/fork UI，哈希身份、双方 observation scope、candidate state、原始帧下钻，NOT_COMPARABLE。PR #99 exact-head Parser CI `48946257436` 和 Project Integrity `48946209967` 均成功；main post-merge Parser CI `48946857666` 与 Project Integrity `48946857668` 均成功。
- B2 不重写 SIP lifecycle，也没有做 SDP/RTP/RTCP 跨观察点关联。

### 收敛后的架构顺序

1. **Capture Quality 与 L2/L3**：LinkType、VLAN/QinQ、IPv4/IPv6/ICMP、fragment facts 与 capture/Section/interface scope，先判断抓包可证明范围。
2. **D2.4.3-B2-A/B（已合并）**：Dialog/fork candidate links + operator view；保留 precise identity/fork branches、两侧证据、candidate/NOT_COMPARABLE 限制。
3. **B2-B UI regression hardening（当前短小收尾项）**：为非空 Dialog candidate edge 补 fork 分支分离、双方 bounded frame jump、HTML escaping、truncation、双语、empty/many 和 100 条上限正例回归；不改 parser。
4. **D2.4.3-B3（下一业务能力包）**：SDP revision/m-line/MID 和 RTP/RTCP media-leg 逐方向关联；覆盖 183 early media、fork、delayed offer、re-INVITE/UPDATE、hold/resume、codec/PT changes、NAT/SBC/media relay 和观察方向不完整。
5. **D2.4.3-B4**：简化 REGISTER→呼叫建立→早期媒体→应答→媒体变更→释放阶段视图。
6. **D2.5-A（future baseline）**：仅在 Dialog/SDP/media 对象与跨观察点 evidence contracts 稳定后，统一输出 UDP/TCP/SCTP transport Findings；复用 TCP 事实，不重写 TCP；UDP gap/未观察不等于 loss；SCTP unsupported 边界保持显式。
7. **D2.5-B**：整合经正反例和工具对照的 transport、SIP、SDP、RTP/RTCP Findings 到跨协议诊断和知识库。
8. DHCP/DNS/NTP、multicast、H.248/MGCP、ISUP/SIGTRAN、TLS/SRTP/MCPTT 按真实抓包需求再扩展。

**顺序依据：** `docs/53` 要求 Dialog/fork、SDP revision/m-line、RTP/RTCP media-leg 等对象及 evidence contracts 稳定后再启动 D2.5-A。旧研究文本将 D2.5-A 排在 B2/B3 前面，现已修正，不再作为执行安排。

**市场证据限制：** GitHub issue/PR/release feature 是定性工程信号，不代表市场份额、故障发生率或默认根因。优先把可重复问题转为正反例/未知 fixture，并对照 Wireshark/TShark、sngrep、VoIPmonitor、HOMER/heplify 和 SIPp 的明确职责。任何 finding 都必须回到 observation/Section/interface/frame 证据。

## 7. 来源与直接核验链接（访问日期：2026-12-12）

- Wireshark 5.0.0 release: https://www.wireshark.org/news/20261202.html
- HOMER 11.0.391 security release: https://github.com/sipcapture/homer/releases/tag/11.0.391
- HOMER security audit PRs: https://github.com/sipcapture/homer/pull/1150 ; https://github.com/sipcapture/homer/pull/1151 ; https://github.com/sipcapture/homer/pull/1152 ; https://github.com/sipcapture/homer/pull/1154 ; https://github.com/sipcapture/homer/pull/1157
- sngrep 1.10.0: https://github.com/irontec/sngrep/releases/tag/v1.10.0
- sngrep nested VLAN / QinQ report: https://github.com/irontec/sngrep/pull/564
- sngrep Call List CSV feature request and implementation: https://github.com/irontec/sngrep/issues/265 ; https://github.com/irontec/sngrep/pull/585
- SIPp 3.8.0: https://github.com/SIPp/sipp/releases/tag/v3.8.0
- SIPp RTP round-trip probe proposal: https://github.com/SIPp/sipp/pull/1294
- heplify 2.1.2: https://github.com/sipcapture/heplify/releases/tag/2.1.2
- VoIPmonitor capture troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
- Existing project research: [2026-12-12 dispatch market refresh](dispatch_market_signal_refresh_2026-12-12.md); [2026-12-11 tool/failure evidence](wired_dispatch_ops_tool_and_failure_evidence_2026-12-11.md); [D2 capture/link/transport coverage](d2_capture_link_and_transport_tool_coverage_2026-12-11.md).

**本报告不证明市场份额、客户数量或故障频率。** 后续优先用授权现场 PCAP/设备计数器、可重复实验室语料和多个独立社区/工具来源验证，而不是按单一 issue 增加功能。
