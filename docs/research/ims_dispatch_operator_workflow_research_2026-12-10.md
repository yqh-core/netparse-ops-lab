# 有线调度通信运维：面向现场排障的工作流补充研究

**研究日期：2026-12-10**  
**用途：** 在既有 L0–L7 架构和 IMS POC 基础上，补充由公开厂商排障手册与实时运维指南验证的“采集质量优先、信令与媒体分层、证据边界明确”的操作流程。  
**性质：** 公开资料的工作流提炼，不是市场份额调查，也不是对本项目现场抓包的再次验证。

## 1. 结论

排障流程不应从“解析 SIP”直接开始。应先确认**抓包观察点是否真的看到了目标流量、是否双向、是否保留 VLAN/接口信息、是否存在 RX drop 和截断**。官方 VoIPmonitor 运维手册将“接口是否收到流量”列为传感器调优前的第一步，并检查接口错误/丢包、混杂模式、镜像双向和 VLAN 保留；其单向音频排查明确要求分别统计 RTP 方向。该顺序应该进入 NetParse 的首屏数据质量诊断，而不是只留在文档里。

对一次呼叫，工具需要按下列顺序工作：

1. **确认观察范围**：采集接口、LinkType、方向、时间窗、snaplen、丢包/截断、多点时钟偏移、过滤条件。
2. **还原 SIP 事务与 Dialog**：识别 INVITE、100、180、183、可靠临时响应/PRACK（仅在相应条件成立时）、最终响应、ACK、CANCEL/487、BYE；每条响应按 CSeq method、branch、tags、方向和事务归属。
3. **确定当前 SDP 媒体合同**：逐版 offer/answer，逐个 m-line/MID，保留 PT/codec/clock rate、地址/端口、方向、RTCP 方式；不要只取首个 audio m-line，也不要只看最初 INVITE。
4. **验证实际 RTP**：按媒体腿和方向，对比当前 SDP 所声明的 endpoint 与采集点实际 tuple，并结合 SSRC、PT、时间窗口及 NAT/SBC/媒体锚点线索。未能可靠关联的流保留为 candidate/unlinked。
5. **解释媒体质量**：区分 RTP 序列缺口候选、到达间隔统计、可关联的 RTCP RR/XR 报告。缺少 RR/XR 时，不编造接收端丢包、jitter 或 MOS。
6. **给出运维下一步**：只显示 1–3 个最有价值的检查动作，说明预期结果和当前抓包不能证明的事项。

## 2. 新增的可执行故障模式

| 症状 | 必须先查的证据 | 可提示的候选 | 禁止的直接结论 |
|---|---|---|---|
| 抓包里没有 INVITE | 当前采集点、接口方向、过滤条件、镜像配置、是否在正确时间窗 | 流量未到观察点、采集点选错、SPAN 缺少方向、上游链路问题 | 终端没有发起呼叫 |
| SIP 有、RTP 只有一个方向 | 两个方向的接口可见性、VLAN、实际 RTP source/destination、每方向计数 | 镜像仅配置 ingress/egress 一侧、非对称路由、NAT/SBC 映射、真实单向媒体 | 直接认定终端或防火墙故障 |
| SDP 地址/端口与 RTP tuple 不一致 | 当前生效 SDP revision/m-line、媒体腿、各采集点 tuple、NAT/relay 拓扑 | NAT、SBC/媒体服务器重写、协商版本过期、媒体错误关联 | 不经拓扑核对就断定端口配置错误 |
| RTP 被关联到错误通话 | Call-ID/Dialog/fork、当前 SDP、SSRC、时间窗、tuple 复用 | PBX/媒体节点端口复用、弱关联键、多观察点混淆 | 只按五元组或时间接近强行合并 |
| RTP 可见但媒体无声/失真 | PT 与当前 SDP 映射、codec、方向、RTCP 报告、采集点 | PT/codec 不匹配、媒体方向问题、应用/socket 层另有问题 | 抓包看到 RTP 就断言终端已播放 |
| 呼叫显示接通但没有 RTP | INVITE 2xx 对应 ACK、当前 SDP 协商、媒体窗口、RTP 是否在当前观察点可见 | 媒体地址/端口不可达、采集缺失、媒体未建立或已中断 | 单点 PCAP 直接确定端到端无媒体 |
| REGISTER 2xx 但业务仍失败 | CSeq method、response text、Contact/Expires、后续刷新/订阅事件 | 厂商/服务端在 2xx 文本或业务字段中携带失败线索 | 把所有 2xx 一律判作注册成功 |
| CANCEL 收到 200 | CSeq method 与原 INVITE 的后续响应 | CANCEL 事务已响应；原 INVITE 可能另有最终响应（例如 487） | 把 200 CANCEL 当成通话接听 |

## 3. SIP/媒体阶段的进一步约束

- **100 Trying** 是 INVITE 事务进展，不是振铃或接通证据。
- **180 Ringing** 表示网络侧振铃进展；抓包不能证明物理终端真的响铃。
- **183 Session Progress** 可能带 SDP，也可能不带；带 SDP 仍需验证 PRACK/协商条件和 RTP 实际流量，不能把 183 直接等同可用早期媒体。
- **200 OK** 一律按 CSeq method 解释。INVITE 的 2xx、REGISTER 的 2xx、CANCEL 的 2xx、BYE 的 2xx 不可混为一个“通话成功”事件。
- 只有相应条件存在时才检查 RSeq/RAck/PRACK；不是所有 18x 都需要 PRACK。
- 每一版 SDP、每一个 m-line/MID 均需独立分析。多媒体场景里，某条媒体行无包而另一条有包时，不应把一个媒体流的 timeout 扩展到整个呼叫。
- RTP 在媒体协商之前或连接确认之前出现，需单独标注 early media/预连接流量；不得不加区分地计入“已接通媒体”。上游工具的近期版本更新也专门加入了忽略 connect 前 RTP 的选项。
- RTP sequence gap 是当前观察点的候选缺口，不等于路径真实丢包；RTP 无重传不意味着单点抓包就可得端到端丢包率。
- RTCP 报告需要区分 reporter SSRC 和报告目标 source SSRC，保留统计窗口、方向、单位。只有实际捕获且正确关联 RR/XR 时才输出对应接收端指标。

## 4. 成熟工具公开排障工作流的取舍

### VoIPmonitor 官方 Sniffer Troubleshooting

其官方手册按症状组织排障，优先检查接口流量、接口 RX errors/drops、promiscuous mode、服务日志和过滤规则；针对 SPAN/Mirror，明确检查 ingress 与 egress 是否都被镜像以及 VLAN tag 是否保留。其 RTP 排障包括：按方向统计 RTP；检查 SIP/RTP 是否处于不同接口/VLAN；比较 SDP 所宣告端口与实际 RTP 端口；识别 NAT 地址映射和 PBX 媒体端口复用；检查 snaplen 截断。

**本项目采用：**
- CaptureObservation 中记录接口、方向、VLAN、采集点角色、过滤/截断提示和已知丢包指标；
- 报告开头先显示“当前抓包是否有资格支持该结论”；
- 媒体关联同时显示 SDP endpoint、实际 observed tuple、采集点、匹配证据和 NAT/SBC 假设；
- 先逐方向显示 RTP 数量和时间覆盖，再做通话关联。

**本项目不照搬：** VoIPmonitor 的服务配置命令、数据库/CDR 或传感器集群实现；其产品特定参数不是通用网络标准。严格要求 RTP 源/目的都匹配 SDP 时可能破坏 NAT 场景的匹配，故 NetParse 必须允许解释性的 NAT/relay 关联分支，不可将“tuple 不完全相同”自动报错。

### LiveKit 官方 SIP troubleshooting

LiveKit 指南把“是否收到 INVITE”作为第一步，再跟踪 INVITE → 100 Trying → 180/183 → 200 → ACK；通过 INVITE/200 中的 SDP m=audio 与 rtpmap 检查 codec；分别查看 RTP in/out；并按 no audio、one-way audio、bad audio quality、media timeout 等症状分层。

**本项目采用：** 将上述路径做成业务时间线与两方向媒体面板；把 codec/PT 映射、媒体方向、RTP 时间序列与信令状态关联起来。

**本项目不照搬：** LiveKit 文档中面向其产品默认端口、超时和健康阈值的具体数字。此类阈值随部署、codec、采集点和产品配置变化，只有经过有线调度现场基线验证后才能成为规则阈值。

### VoIPmonitor Sniffer 2026.11.0 changelog

该版本记录了几个对本项目状态机很有价值的修正/新增：可依据 2xx response text 标记 REGISTER 失败；可忽略连接建立前 RTP；RTCP 导出包含 cumulative lost、extended highest sequence number 与 reporter SSRC；response time 需要匹配的 INVITE/response；progress time 只由 INVITE 的 2xx 更新，避免将 CANCEL 的 200 误判为接通；并修复了部分 fork/out-of-order INVITE/response/BYE 分支闭合问题。

**转化为本项目回归：**
- REGISTER 正常 challenge/retry/2xx 与 2xx response-text 业务失败提示；
- CANCEL 200 + INVITE 487 不得生成 answered；
- 非 INVITE 方法的 200 不得改写 invite progress/answer time；
- 多 To-tag/fork、乱序响应、缺失 BYE 和多媒体腿的生命周期；
- RTCP reporter/target SSRC、单位与统计窗口。

## 5. 本轮建议的实现顺序

继续保持唯一主工作包 **DISPATCH-IMS-D1**，不以本补充研究为由扩大协议范围：

1. 完成 PR #36 当前 exact-head 所有门禁（Python 3.10–3.13、strict TShark synthetic oracle、Project Integrity、TCP benchmark）；通过后才合并，并核验 main post-merge checks。
2. 完成 D1-A：在授权、受控环境使用脱敏现场副本，对固定 TShark 版本做 protocol/frame/field/value/offset 对拍；不能上传原始 PCAP。
3. 完成 D1-B：对照 sngrep 的 ladder/Dialog/fork/Media Inspector，HOMER 的多 sensor/数据域，VoIPmonitor 的媒体腿/RTCP/症状排障，SIPp 的确定性场景。输出“成熟工具已有/人工仍需做/本项目最小缺口”。
4. 完成 D1-C：Decoder Adapter 的 license、分发、Windows/Linux 安装、资源隔离、超时/取消、隐私和回退 ADR；证据不足继续 NOT_SELECTED。
5. D2/D3 只冻结/拆分当前真实缺口：SIP transaction/registration/Dialog、SDP revision/m-line、RTP/RTCP media leg、SCTP/Diameter，再聚合 DispatchCall。每次一个责任、一个 PR、完整 parity。
6. D4 逐条验证现有 12 条 active KB，不追求规则条数；完成正例、反例、缺包/单向/截断、误关联和低完整度用例后再升级状态。
7. D5 保持三个简洁视图：抓包概况、业务/通话列表、通话详情；每条 finding 只给 1–3 个下一步检查，高级协议字段再展开。

## 6. 证据来源与边界

- VoIPmonitor Sniffer Troubleshooting（官方症状型手册）：https://www.voipmonitor.org/doc/Sniffer_troubleshooting
- VoIPmonitor Sniffer Changelog（2026.11.0，2026-11-06）：https://www.voipmonitor.org/changelog-sniffer
- LiveKit SIP troubleshooting / PCAP workflow：https://docs.livekit.io/reference/telephony/troubleshooting/
- 本研究引用的是公开运维流程和软件版本记录；LiveKit 的阈值/端口和 VoIPmonitor 的配置参数均属各自产品环境，未作为 NetParse 的通用规则。
- 公开 issue、厂商文档和 changelog 只能说明具体工作流/问题案例，不能推断发生率、市场份额或所有 IMS 调度网络的真实拓扑。
