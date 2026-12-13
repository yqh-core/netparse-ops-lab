# 有线调度通信运维工具职责与故障信号研究（2026-12-13）

> 这是面向产品规划的公开资料抽样与工具职责研究，不是现场 PCAP 统计，也不是各类故障的发生率排名。公开 issue / TODO / lab 场景只作为问题线索，进入产品前必须转为可复现 fixture 并通过证据审查。

## 1. 成熟工具职责对照

| 工具/项目 | 已核验职责和价值 | 本项目应借鉴 | 不应误用 |
|---|---|---|---|
| Wireshark / TShark | 通用协议解析、字段过滤、frame/field/value 定位和可自动化解码输出；项目已固定 TShark 5.0.0 做 oracle | 字段 schema、offset、帧证据、golden 对拍；专家下钻 | 不复制整套 GUI；无 oracle 字段明示 unavailable |
| sngrep | SIP 会话列表、按 Call-ID 导航、呼叫 ladder 和 live/PCAP 分析 | “一个呼叫一条信令流程”的导航方式；transaction/Dialog 分层 | 不以 SIP 列表替代媒体链路和采集质量；上游 TODO 不代表缺陷发生率 |
| VoIPmonitor | SIP/RTP/RTCP 分析和媒体问题工作流；官方文档强调 SPAN 方向、双向可见性、采集 drop 和 SDP/RTP endpoint mapping | 先核验采集点/方向/接口/丢包，再检查 SDP 与 RTP tuple；把 capture quality 放诊断首屏 | 单侧抓包不能证明远端未发；不能把未观察到直接写成网络丢包 |
| HOMER / HEP | HOMER 是 SIP/RTC 监控与 HEP 数据平台；HEP agent 可汇聚多个采集点的数据 | 后续多采集点接入/索引/检索可评估 HEP 适配 | HOMER 是数据平台，不是 raw PCAP 全协议 parser；不要把它当作当前 parser 的替代 |
| heplify | HEP agent；可采集并转发 SIP/相关媒体/网络信号，具备过滤、TCP SIP reassembly、统计、multi-destination 等能力 | 作为外部采集器/数据接入可选项；适合解决采集部署，不替代本地 PCAP 解析 | 引入前审查平台支持、协议范围、许可证、隐私、可靠性和部署成本 |
| SIPp | SIP 场景/负载生成工具，适合确定性注册、呼叫、失败响应和重协商场景 | 构造标准化 SIP lifecycle fixtures | 不把压力测试结果等同生产行为 |
| Scapy | 可编程构造/解析网络报文，适合畸形、截断、边界与协议组合测试 | 构造 UDP/TCP/SCTP/链路层边界样本，与 TShark oracle 交叉验证 | 不要用自造样本代替真实抓包语料 |
| SIP troubleshooting lab（社区样本） | 公开的实验室故障场景与排障过程样本 | 将症状→证据→分析→原因→修复转成 regression/RCA 模板 | 样本不是代表性统计，不用于市场规模或故障概率结论 |

## 2. 公开故障信号归类

### 2.1 采集质量优先于媒体根因

VoIPmonitor 官方 troubleshooting 文档明确把单向音频/单向媒体与镜像方向、SPAN 配置、采集接口、drop 计数、SDP/RTP 端点映射联系起来。对本项目的产品含义是：用户看到“仅一侧存在 RTP”时，第一层检查应是抓包是否双向、采集接口/方向是否正确、过滤和丢包是否完整，而不是立即判定远端或网络不发送媒体。

### 2.2 SIP 信令必须按 transaction / Dialog / fork 拆分

sngrep 的呼叫 ladder 体现了用户实际排障时需要快速识别注册、INVITE 进展、响应和释放阶段；RFC 3261 对 transaction、Dialog、REGISTER、INVITE、ACK、CANCEL、BYE 有独立语义。产品不能把所有 200 response 视为同一阶段，也不能用 Call-ID 单字段把多个 fork/B2BUA leg 合并。

### 2.3 RTP / RTCP 不能把“数值字段”直接当用户体验

RFC 3550 规定 RTP 时间戳来自媒体采样时钟，跨不同 media stream 不可直接比较；RTCP SR 关联 RTP 时间与参考时钟，RR 的 LSR/DLSR 有专门语义。RR 中 jitter 用 RTP timestamp clock units 表示；RTT 的 A−LSR−DLSR 算法依赖发送端接收报告时的 A。产品不能从两个 PCAP raw timestamp 直接生成单向 delay，也不能把单个 RTCP report 推成 MOS。

### 2.4 承载层要保留各自语义

TCP 按 RFC 9293 处理连接、序列号、ACK、窗口和重传；UDP 是无连接数据报，通用 UDP 不能套用 TCP ACK/重传状态机；SCTP 按 RFC 9260 是 association、chunk、stream 和多宿主语义，含消息分片/合并、TSN/SACK 与 multihoming。三者可以输出同一 Finding envelope，但协议内部事实必须分别保存。

## 3. 对 NetParse 的直接改进项

1. 统一首屏顺序：采集质量 → 业务阶段 → 协议事实 → Findings/风险 → 下一步 1–3 个检查。
2. 双入口共用一份解析与证据合同：完整业务生命周期与单协议精细分析不许产生第二套解析器或 KB。
3. B3-4 先实现 RTCP 双侧 candidate + 时钟可比性门禁；identity candidate 与 time comparability 分离。
4. D2.5-A 先统一 Finding 结构，再按 TCP、UDP、SCTP 分别适配。TCP 已有分析和性能门禁必须保留；UDP 不套 TCP 状态机；SCTP 不展平成 byte stream。
5. B4 将 REGISTER binding、INVITE transaction、Dialog/fork、SDP revision、MediaLeg 和 BYE/release 串成一条可读时间线。
6. D2.5-B 才把多个协议事实组合成跨协议故障知识；每条规则都要有反证、unknown、capture limitation 和 1–3 个操作检查。
7. 成熟工具先作为 oracle、fixture generator、采集/查询接口使用；任何生产依赖前单独审查许可证与部署约束。

## 4. 来源（官方优先）

- Wireshark RTP stream analysis: https://wiki.wireshark.org/RTP_statistics
- sngrep source/wiki: https://github.com/irontec/sngrep ; https://github.com/irontec/sngrep/wiki
- sngrep upstream TODO (待改进信号，不作缺陷频率统计): https://github.com/irontec/sngrep/blob/master/TODO
- VoIPmonitor troubleshooting: https://www.voipmonitor.org/doc/
- HOMER: https://github.com/sipcapture/homer
- heplify: https://github.com/sipcapture/heplify
- SIPp: https://github.com/SIPp/sipp
- Scapy: https://scapy.readthedocs.io/en/latest/
- Community SIP troubleshooting lab sample: https://github.com/scubelabs/sip-troubleshooting-lab
- SIP core: https://datatracker.ietf.org/doc/rfc3261/
- SDP offer/answer: https://datatracker.ietf.org/doc/rfc3264/
- RTP/RTCP: https://datatracker.ietf.org/doc/rfc3550/
- TCP: https://www.rfc-editor.org/rfc/rfc9293.html
- UDP: https://datatracker.ietf.org/doc/rfc768/
- SCTP: https://www.rfc-editor.org/rfc/rfc9260.html

## 5. 研究局限

- 公开 issue、TODO、论坛和 lab 只能说明某问题值得测试，不能说明它在有线调度现场出现的频率。
- 不含客户原始抓包、身份、认证数据、SNMP community 或媒体内容。
- 上游版本/许可证/功能在正式集成前必须再次检查；本研究不构成把第三方代码复制进本仓库的许可。
