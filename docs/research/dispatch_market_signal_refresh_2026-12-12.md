# 有线调度通信运维工具：开源工具与现场问题信号复核（2026-12-12）

**工作包：** MARKET-02 / DISPATCH-IMS  
**性质：** 最新上游版本与社区问题信号复核；不代表统计性市场调研，不自动形成现场根因或生产功能承诺。  
**证据规则：** A = 多个独立现场案例并有技术/工具佐证；B = 一个细节充分案例并有独立技术/工具佐证；C = 单一社区帖子、产品能力或待验证假设。

## 1. 本轮结论

本轮外部证据进一步支持项目已采用的方向：不要把目标做成一个协议字段大全，而要围绕“呼叫阶段 + 信令/媒体双时间线 + 观察点覆盖 + 下一步检查”整合成熟工具。最值得补强的缺口不是多解析几个端口，而是解释 SIP 仍然正常、媒体已经停止；解释为什么一个抓包点没有看到 RTP；以及区分“抓包可见”与“终端应用真正收到/播放”。

本轮只形成需求与升级门槛，不自动选择生产解码器，也不将任何社区帖子的根因复制成默认规则。

## 2. 上游工具版本与职责复核

| 工具 | 上游版本/日期 | 本项目职责 | 决策 |
|---|---|---|---|
| Wireshark / TShark | 5.0.0，2026-12-02 发布；5.0.1 在官方路线图中暂定 2026-12-16 | 字段、值、偏移、专家信息和 Golden oracle | CI 继续固定 5.0.0。5.0.1 正式发布后另开升级验证，不在发布日期前切换 |
| HOMER | 11.0.391，2026-12-11 发布 | HEP 接入、信令/媒体观测汇总与查询对照 | **安全升级门槛**：仓库先前记录的测试基线 11.0.367 已落后。任何对外/现场部署前，必须在隔离环境验证 11.0.391，并重跑 HEP ingest/query、权限、数据兼容、资源和隐私门禁；不能沿用旧版本直接部署 |
| heplify | 2.1.2，2026-11-25 发布 | 采集/HEP 转发 | 先固定现有基线，与 HOMER 11.0.391 做端到端兼容验证；不因 HOMER 升级就盲目更换 |
| sngrep | 1.10.0，2026-11-25 发布 | SIP Call List、呼叫流程快速浏览、媒体下钻参考 | 借鉴“呼叫列表→ladder→媒体详情”的渐进式视图；不把完整终端 UI 照搬进 NetParse |
| SIPp | 3.8.0，2026-10-13 发布 | SIP UAC/UAS 测试流量和可重复呼叫场景 | 作为场景生成/重放工具，不作为抓包解析器；利用多 Dialog、事务脚本和媒体场景扩展自动化回归 |
| VoIPmonitor | 在线运维文档持续维护 | RTP 单向媒体、镜像方向、NAT、端口/接口关联排查参考 | 补强媒体双向统计和采集点检查；不将其复杂部署作为 NetParse 的默认依赖 |

### 版本治理要求

1. 解析器 oracle、HEP 平台、采集器和场景生成器分别固定版本，记录二进制/容器摘要与测试语料 SHA。
2. 上游有新版本不等于立即升级。必须比较字段语义、输出差异、许可证、安全公告、资源占用和部署配置。
3. HOMER 11.0.391 的安全修复涉及 HEP/HTTP ingest、登录/会话、SIPREC 接收和 raw SQL 权限边界；必须先读该版本的迁移说明和新默认权限，再做隔离环境升级。生产候选不能停留在 11.0.367。
4. HOMER 是独立 HEP 查询/观测组件，不替代原始 PCAP frame/offset parser；SIPp 生成场景，不能当作现场故障证据。
5. 本项目现阶段仍未选定生产 decoder。不要把 sngrep、HOMER 或 VoIPmonitor 的 license / 部署 / 数据驻留风险藏在“开源可用”这句话里。

## 3. 近期真实问题信号

### 3.1 SIP Dialog 仍建立，但 RTP relay 因 idle timeout 被清理

2026-08-12 的 r/VOIP 帖子描述：呼叫初始时双向媒体正常；终端在 hold/mute 或静默阶段短时间不发 RTP；媒体 relay 把该方向当作空闲流清理，SIP 信令仍保持已建立。帖子称通过调整 relay idle timeout 并增加日志解决。

- 证据等级：C（单个社区自述，尚无独立现场复核）。
- 值得进入测试 backlog 的原因：它验证了“只看 SIP 状态”与“只看 RTP 是否曾出现”都不足以解释持续媒体状态。
- 建议诊断流程：
  1. 先确认当前 SIP Dialog 是否仍成立，有没有 BYE、re-INVITE、UPDATE、hold/resume 或其他媒体协商变化；
  2. 按 SDP revision / m-line / media-leg / direction / SSRC 观察最后 RTP 时间、连续静默区间、恢复情况和 RTCP 报告；
  3. 若抓包看不到 relay 内部清理动作，要求核对 SBC/RTPengine 的 stream timeout、media relay 日志和计时器；不能仅凭 RTP gap 宣称 timeout 根因。
- 候选知识条目（待去重）：MEDIA-RELAY-IDLE-TIMEOUT。在没有可复现的合成/实验室样本前保持 DRAFT / HYPOTHESIS，不新增 active 规则。

### 3.2 单方向 RTP 可能是镜像配置或采集范围不完整

VoIPmonitor 的公开 troubleshooting 说明把 one-way audio 的一种常见采集问题归结为 SPAN 只镜像一个方向，建议核对 ingress/egress；同时列出 SIP 与 RTP 落在不同接口/VLAN、NAT 地址映射和设备改写媒体端口等可能性。

- 证据等级：B（成熟工具文档描述了具体可操作的采集失真机制；还需与独立现场样本建立更多关联）。
- 工具侧应该先展示“当前观察点每方向看到多少包、接口和方向元数据是否存在、是否丢包/截断”，再给网络根因假设。
- 多点分析必须对比主叫、被叫、SBC/媒体锚点的可见性；一处没看到数据，只能说明此处未观察到。
- 候选故障解释：ONE_SIDE_RTP_CAPTURE / SPAN_DIRECTION_INCOMPLETE，先映射到现有 CAP-001、RTP-001，避免重复造规则。

### 3.3 PCAP 里有 RTP 不等于终端已经播放声音

社区案例描述在 softphone 侧抓包仍能看到 RTP，但用户听不到声音；可能原因包括抓包发生在主机协议栈较早位置、主机防火墙或应用接收路径丢弃、SDP/端口映射不一致等。

- 证据等级：C（较早的社区案例，适合作为反例和边界提示）。
- NetParse 的可证明等级应按证据分层：PCAP_CAPTURE_VISIBLE、HOST_STACK_RECEIVED、APPLICATION_READ_OR_DECODED、ENDPOINT_PLAYBACK_CONFIRMED。普通 PCAP 只能直接证明第一层。
- 不得仅因为 Wireshark 能播放 RTP payload，就说通话终端一定能听到声音。

### 3.4 用户需要可练习、可对照的 SIP/RTP 样本

2026-03-11 的 r/VOIP 帖子明确请求可用于练习的 SIP/RTP PCAP，场景包括呼叫建立、抖动、单向音频和注册失败。

- 证据等级：C（单个学习请求，不代表市场规模）。
- 对产品的低成本启示：建立脱敏/合成的教学样本库，每个样本配“故障现象—关键帧—证据说明—常见误判—下一步检查”。公开仓库只保存合成抓包和脱敏索引，不上传客户抓包或音频。

## 4. 需求—工具—差距映射

| 运维问题 | 成熟工具已有能力 | NetParse 应补足的整合缺口 |
|---|---|---|
| 呼叫信令阶段看不懂 | TShark SIP fields、sngrep ladder、SIPp 场景 | 自动识别 REGISTER/INVITE/180/183/PRACK/200/ACK/CANCEL/BYE 的事务和 Dialog，不把单个状态码当业务结论 |
| SIP 正常但媒体中断 | VoIPmonitor RTP/RTCP 统计、HOMER HEP 查询 | SIP Dialog 与 RTP media-leg 并排；显示 last-seen、方向、静默区间、SDP revision 和 RTCP 证据 |
| 单向音频 | VoIPmonitor 指南、两端抓包、交换机 SPAN 检查 | 首屏输出 capture completeness 和每方向可见性，区分镜像不完整与真实转发异常 |
| 多观察点对不上时间 | 多份 PCAP + 设备 NTP/PTP 记录 | CaptureContext/ClockEvidence、独立时间线、候选关联；无有效时钟证据不显示跨点时延 |
| 复现偶发呼叫问题 | SIPp 自动化场景 | 将正例/反例/边界场景变成固定回归 PCAP，保留输入 SHA 和版本 |
| 普通人员不知道下一步查哪里 | 专业工具以字段/统计为主 | 每个发现只给 1–3 个下一步检查，并指出需要的相邻观察点/设备日志 |

## 5. 对现有知识库的增补建议

当前机器状态记录：20 条规则，12 条 active、8 条 planned；active 验证仍为 synthetic_regression_only，现场确认 0，生产验证 0。本轮社区案例不改变任何规则成熟度。

只补充三个待去重候选主题，不立即设为 active：
1. 媒体 relay idle timeout 与 SIP Dialog 仍存活；
2. SPAN ingress/egress 单方向镜像导致媒体可见性偏差；
3. PCAP 可见 RTP、但主机应用/终端播放未经证明。

每条候选必须补：可复现正例、重要反例（例如合法 hold/mute、comfort noise、inactive SDP）、触发条件、反证、观察点覆盖、SBC 日志需求、severity/confidence/completeness 分离。未能证明根因时输出“待核查”，而不是“设备故障”。

## 6. 当前架构不变项与本轮调整

- 维持“一套抓包/证据底座 + 独立协议解析器 + 跨协议流程关联 + 知识库/风险诊断 + 简化运维工作台”。
- 维持两条分析入口：单协议详细分析、跨协议业务全过程分析。
- SIP、SDP、RTP/RTCP、UDP、TCP、SCTP 使用独立对象和各协议特有语义；不把 TCP stream 当 UDP packet，也不把 SIP 事务当 Dialog。
- SIP 阶段必须按 CSeq method、Via branch、tags、fork/B2BUA 关系识别；183/PRACK/early media 单独处理。
- RTP 按 SDP revision、m-line/MID、media leg、direction、SSRC、PT 分段；RTCP reporter 与 report target 分开。
- 抓包缺失、过滤、镜像方向未知、时钟未知时，先降低结论置信度/完整度，不制造根因。
- 普通运维视图先给阶段、现象、证据、风险和 1–3 个下一步动作；专家字段按需展开。

## 7. 下一阶段执行顺序（2026-12-12 合并状态校正）

1. **D2.4.3-B2-A/B（已合并）**：B2-A 提供 Dialog/fork candidate backend；B2-B 提供默认关闭的双语 operator panel，双方观察点、scope 和证据帧可下钻，身份只显示 fingerprint，跨点时间 NOT_COMPARABLE。
2. **B2-B UI regression hardening（当前短小收尾项）**：为非空 Dialog candidate edge 增加 fork 分支分离、双侧有界 frame jump、HTML escaping、truncation、双语、empty/many 和 100 条上限正例回归；该项不改 parser。
3. **D2.4.3-B3（下一业务能力包）**：SDP offer/answer revision、每条 m-line/MID 与逐方向 RTP/RTCP media-leg 关系。重点覆盖 183 early media、fork、delayed offer、re-INVITE/UPDATE、hold/resume、codec/PT 变化、NAT/SBC/media relay 与抓包方向不完整。
4. **D2.4.3-B4**：将 REGISTER、INVITE/early media、应答、媒体变更和释放呈现为普通人员可读的分阶段呼叫视图，支持专家帧下钻。
5. **D2.5-A（future design baseline）**：Dialog/SDP/media 对象和证据合同稳定后，再归一化 UDP/TCP/SCTP Finding。复用既有 TCP decoder/session/triage；不重写 TCP，不给 UDP 加泛化无响应语义，不将不支持的 SCTP I-DATA 当成完整重组。
6. **D2.5-B**：将已通过正反例和工具核验的 transport/SIP/SDP/RTP/RTCP Findings 连接为跨协议诊断与 KB 规则。
7. DHCP/DNS/NTP、组播、H.248/MGCP、ISUP/SIGTRAN、TLS/SRTP/MCPTT 等根据现场抓包和独立问题证据后续排序，不先做协议大全。

**顺序依据：** `docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md` 的前置条件明确要求 D2.4.3 Dialog/fork、SDP revision/m-line、RTP/RTCP media-leg 业务对象和跨观察点证据合同稳定后再执行 D2.5-A。旧版本市场刷新曾把 D2.5-A 提前，现已根据实际合并进度与依赖关系纠正。当前 main 与 `PROJECT_STATE.json` 的唯一下一小型质量工作包是 B2-B UI regression hardening；完成后进入 B3。

**风险边界：** 单观察点未看到 RTP 不等于远端未发送/网络丢包；PCAP 可见 RTP 不证明终端应用播放。Severity、Confidence、Completeness 分开。无 ClockEvidence 时不计算跨点 delay/jitter/loss；所有 candidate 保留原始帧 provenance。

## 8. 资料来源（访问日期：2026-12-12）

- [Wireshark 5.0.0 官方发布说明（2026-12-02）](https://www.wireshark.org/news/20261202.html)
- [Wireshark 官方发布路线图](https://wiki.wireshark.org/Development/Roadmap)（5.0.1 暂定 2026-12-16；尚未据此升级）
- [HOMER 11.0.391 官方发布页（2026-12-11）](https://github.com/sipcapture/homer/releases/tag/11.0.391)
- [HOMER 11 文档与架构](https://sipcapture.github.io/homer/)
- [heplify 2.1.2 官方发布页](https://github.com/sipcapture/heplify/releases/tag/2.1.2)
- [sngrep 1.10.0 官方发布页](https://github.com/irontec/sngrep/releases/tag/v1.10.0)
- [SIPp 3.8.0 官方发布页](https://github.com/SIPp/sipp/releases/tag/v3.8.0)
- [VoIPmonitor Sniffer Troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting)
- [r/VOIP：SBC RTP idle-timeout 导致静默后单向媒体中断（2026-08-12）](https://www.reddit.com/r/u_techtalkstreak_/comments/1vmd5by/spent_two_days_chasing_intermittent_oneway_audio/)
- [r/VOIP：请求 SIP/RTP 练习 PCAP（2026-03-11）](https://www.reddit.com/r/VOIP/comments/1rqjmdz/practicing_analyzing_packet_captures/)
- [r/VOIP：PCAP 可见 RTP 但 softphone 无声音的历史案例（2023-07-14）](https://www.reddit.com/r/VOIP/comments/14zhwrr/)

社区帖均按个人经验线索处理，不作为市场规模或根因统计。工程决策以可复现语料、标准、成熟工具对照和现场证据为准。


## 6. 2026-12-12 官方 Release 再核验补充

- HOMER 官方 GitHub Release `11.0.391` 已直接核验，published at `2026-12-11T01:17:26Z`。Release notes 将其标记为 security release：`coordinator.raw_sql` 默认仅管理员；FlightSQL proxy token 执行受限 SQL；默认查询最多 1,000,000 行；systemd unit 设置 `MemoryMax=90%`；HEP/protobuf 截断包拒绝、HTTP/WS/解压 body size bounded、SIPREC session bounds、登录失败限速、sessions/API tokens/OAuth/WebSocket Origin hardening。隔离升级前必须检查 dashboard/automation 对非管理员 SQL、Grafana query、FlightSQL auth、内存上限的依赖。
  Source: <https://github.com/sipcapture/homer/releases/tag/11.0.391>
- sngrep 官方 release `v1.10.0`（2026-11-25）包括 negotiated codec、Media Inspector、SIP-free RTP inspection、HEP3 TCP listener；同时修复 SIP full-size payload OOB read 和 crafted NFLOG TLV infinite loop。Source: <https://github.com/irontec/sngrep/releases/tag/v1.10.0>
- heplify 官方 release `2.1.2`（2026-11-25）本次 release notes 主要为构建/发布维护，当前定位仍是 HEP agent/forwarder；不得把它说成原始 PCAP 解码器。Source: <https://github.com/sipcapture/heplify/releases/tag/2.1.2>
- Wireshark official 5.0.0 release on 2026-12-02; 5.0.1 remains tentative for 2026-12-16. CI stays pinned to 5.0.0 until a stable release and the full oracle regression complete. Sources: <https://www.wireshark.org/news/20261202.html> and <https://wiki.wireshark.org/Development/Roadmap>.
- VoIPmonitor troubleshooting source: one-way RTP may be caused by one-direction SPAN mirroring, differing interfaces/VLANs, NAT or media-port rewriting. This is a diagnostic candidate and not a field-frequency statistic. Source: <https://www.voipmonitor.org/doc/Sniffer_troubleshooting>.
