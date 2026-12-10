# 有线调度 IMS 通信运维：市场问题与成熟工具更新审计

**研究日期：2026-12-10｜覆盖：sngrep、HOMER 11、VoIPmonitor Sniffer、Asterisk issue、RTPengine**

本报告用于校准业务流程、媒体关联与首批故障知识规则，不代表市场规模统计。

## 1. 核心判断

现场问题并不只发生在 SIP 信令。可能出现呼叫已 200 OK 但无声音、一条媒体腿有包另一条没有、SDP 宣告地址与 NAT 后观察 tuple 不同、多条 m-line 中某条空闲而另一条活动，或 RTP 已到主机抓包点但应用是否读取仍未知。

因此产品不能把 SIP 200 或“UDP 上有 RTP”直接当成业务成功。必须分别建模 SIP 事务/对话、SDP 每个媒体 section、RTP 每方向/SSRC、RTCP reporter/report target、采集点与承载连接。

## 2. 可复核的近期用户/工程证据

### Asterisk #1940：多媒体 section 不可合并成单一 RTP 状态
报告日期 2026-05-20；Issue 页面显示 Done，并关联 #2143 修复活动。案例是 SDP 同时有 audio/video m-line，首个 audio m-line 无入向 (S)RTP，但 video m-line 有包，旧逻辑仍触发 RTP timeout。启示：每个 m-line/MID 独立记录协商状态与媒体活跃性；该案例已有修复，仍应作为 parser regression。
来源：https://github.com/asterisk/asterisk/issues/1940

### Asterisk #1847：NAT 可能改变 RTP 实际源端口
报告日期 2026-03-31；本轮查看时仍 Open。场景涉及 PJSIP endpoint 未显式指定 transport、RTP socket wildcard bind 和 DNAT/MASQUERADE，源端口可能被改写，产生单向音频。启示：并列呈现 SDP 宣告 endpoint、各观察点 RTP tuple、方向和时间；没有相邻观察点/translation map 时只输出 NAT/SBC/media-relay 候选，不直接归责设备。
来源：https://github.com/asterisk/asterisk/issues/1847

### Asterisk #2065：抓包看见 RTP 不等于应用已消费 RTP
报告日期 2026-08-05；本轮查看时 Closed / feedback-required。报告者描述 RTP 到达主机接口和 SDP 应答中的目的地址/端口，但应用侧 RTP engine 未读取。启示：PCAP 证明的是观察点可见；单靠 PCAP 不能证明进程读取、解码或播放。下一步可能需要 host socket counters、进程日志和 RTP engine 状态。
来源：https://github.com/asterisk/asterisk/issues/2065

### VoIPmonitor Sniffer 2026.11.0（2026-11-06）
公开 changelog 包含：根据 2xx 响应文本判定 REGISTER failure；忽略呼叫连接前 RTP；RTCP 数据输出 cumulative lost、extended highest sequence number、reporter SSRC；并在指定 HEP RTCP JSON 输入条件下计算 RTCP-XR MOS-LQ。2026 年前几轮也调整 RTP media legs、方向统计、NAT/SSRC 与呼叫分支闭合。
启示：任意 2xx 不能直接等于注册成功；RTCP 报告要保留 reporter/target/方向；MOS 必须明确算法和数据源。
来源：https://www.voipmonitor.org/changelog-sniffer

### sngrep：借鉴梯形图，但不复制已知限制
公开 TODO 记录 ordered-only TCP segmentation、PSH framing 假设、长期内存增长、RTP direction matching 和 RTCP interpretation 限制。2026 年 trunk commits 出现 media inspector/dashboard 与 RTP stream statistics 活动，但 trunk commit 不等于已发布稳定能力。
启示：学习 Call List/Ladder/Media Inspector；本项目继续使用有界 TCP reassembly、SIP Content-Length framing、来源帧集和 incomplete evidence。
来源：https://github.com/irontec/sngrep/blob/master/TODO
trunk 活动：https://github.com/irontec/sngrep/commits

### HOMER 11：业务数据按事务类型分层
HOMER 11 Storage Layout 将 SIP 分为 call messages、REGISTER、other SIP、SIPREC；response 按 CSeq method 路由。RTP、RTCP binary、RTCP JSON、DNS、VQRTCP-XR 另行保存。
启示：REGISTER 独立于 INVITE call state；180/200 必须按 CSeq method 分配 transaction；RTP、RTCP、QoS 是不同事实对象。借鉴数据分离，不复制重型长期存储和多节点查询体系。
来源：https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md

### RTPengine：媒体中继是拓扑边界，不是解析器
RTPengine 是 media proxy，支持 SDP rewriting、NAT、IPv4/IPv6 bridging、RTP/RTCP mux/demux、SRTP、ICE 和 transcoding。启示：拓扑模型应允许 media relay 重新映射 SDP endpoint 与实际 RTP tuple；RTPengine 作为参考，不作为本项目 parser runtime dependency。
来源：https://github.com/sipwise/rtpengine

## 3. 研究后的产品决策

| 发现 | 产品要求 | 优先级 |
|---|---|---|
| SIP response 按 CSeq method 区分 | response→transaction 不能只看 status code | P0/P1 |
| REGISTER 与 INVITE 生命周期不同 | RegistrationBinding 独立，含 Expires/refresh/unregister | P1 |
| 多 m-line 可有不同媒体状态 | 每个 MID/m-line 独立 RTP presence、direction、SSRC | P1 |
| NAT/media relay 可改写 tuple | 保存 SDP endpoint 与观察点真实 tuple；不无证据归因 | P1 |
| RTP 到 host capture 不证明应用消费 | 明确“网络可见”与“应用已读取”证据差别 | P1 |
| RTCP reporter 与 report target 不同 | 独立保留 reporter、target、方向、时间窗、单位 | P1 |
| fork/re-INVITE 改变业务分支 | Dialog tags、branch、方向与 media leg 保持角色和代次 | P1 |
| 成熟工具覆盖大量单项能力 | 先对拍、集成，避免重复造轮子 | 持续 |

## 4. 证据限制

这些是可公开复核的 issue、文档、release notes 和源码/工作流线索，不是故障频率统计或市场份额。Asterisk issue 是特定版本/配置；#1940 已有关联修复，#1847 是具体 NAT/transport 场景；VoIPmonitor changelog 不代表全部部署默认启用；sngrep TODO 未必覆盖最新 trunk 的全部能力。产品规则必须再经合成正/负/边界样本、TShark oracle 和授权脱敏现场 PCAP 验证。

## 5. 实施次序

1. 完成 PR #23 exact-head 测试、TShark synthetic oracle、Project Integrity 和 TCP 规模/分页/A-B 基准。
2. 用授权脱敏现场样本做字段/offset/frame parity，完成 sngrep/HOMER/VoIPmonitor workflow/metric 差距归因。
3. SIP lifecycle → time-scoped SDP/m-line mapping → RTP/RTCP directional quality → 现场已观察 SCTP/Diameter → versioned KB → 简洁双语运维工作台。
4. 不以协议数量代替业务闭环，不上传原始现场 PCAP 或认证信息。


## 6. 2026-12-10 最新上游活动复核（第二轮）

本节是对当天可公开看到的版本记录、仓库活动和工具文档的增量核验，不代表市场份额或故障频率统计。

### sngrep 1.10.0（官方最新正式 release，2026-11-25）

本次通过 GitHub 官方 Releases API 的 latest endpoint 复核：irontec/sngrep 最新正式 tag 为 v1.10.0，published_at 为 2026-11-25T08:04:13Z；此前 1.9.0 已被替代。官方 release notes 明确列出：
- SIP call list 增加 negotiated audio codec 列；
- F6 Media Inspector screen；
- --media-only：无需 SIP 关联即可检查 RTP stream；
- RTPengine NG control protocol sessions 展示；
- HEP3 TCP listener；
- Call List CSV export、鼠标交互与主题设置；
- 修复 full-size SIP payload 的 off-by-one 越界读取，以及 crafted NFLOG TLV 引发的无限循环。

来源：GitHub Releases API（latest，2026-12-10 复核）https://api.github.com/repos/irontec/sngrep/releases/latest；发布说明 https://github.com/irontec/sngrep/releases/tag/v1.10.0。

上游 TODO 仍列有有序 TCP segmentation、PSH framing 假设、长时间运行内存占用、RTP direction matching 与 RTCP interpretation 等改进项；这些 TODO 不等于全部 1.10.0 已发布行为，需与 release notes 分开阅读。来源：https://github.com/irontec/sngrep/blob/master/TODO。

**取舍：** 对标基线升级为 sngrep 1.10.0。UI 优先借鉴其 Call List、SIP ladder、Media Inspector、协商 codec 摘要、RTP-only 检查与 RTPengine session 视图；同时将其安全修复转化为我们 parser 的畸形 SIP payload / NFLOG-like TLV 长度与循环边界回归要求。不得照搬其上游已知 TCP framing 限制；NetParse 继续保留 sequence-space reassembly、SIP Content-Length framing、incomplete evidence 和有界资源预算。

### VoIPmonitor Sniffer 2026.11.0 / 2026.09 / 2026.04

截至 2026-11-06 的 2026.11.0 changelog 明确记录：
- 根据 2xx response text 识别 REGISTER failure；
- 可忽略通话接通前的 RTP；
- RTCP 准备数据包含 cumulative lost、extended highest sequence number 和 reporter SSRC；
- 特定 HEP RTCP-JSON 条件下，在缺少 MOS chunk 时以 RTCP-JSON packet loss 计算 RTCP-XR MOS-LQ。

2026.09 增加 RTP media legs / leg views 和扩展 per-stream statistics；2026.04 记录 reordered-packet 统计和按 SSRC 分离的 RTCP 统计队列。来源：https://www.voipmonitor.org/changelog-sniffer

**取舍：** REGISTER 状态不能只按 status class，需检查 response text/部署语义；接通前媒体与接通后媒体应独立标注；RTCP 指标必须保存 reporter SSRC、统计窗口、单位和来源。MOS 只在报告输入、方向关联及公式经过验证后才展示，不能从 RTP header 猜测。

### HOMER 11 当前存储/解码职责

HOMER 11 文档确认 SIP call、REGISTER、other SIP 分开，响应按 CSeq method 归类；RTP、RTCP binary、RTCP JSON、DNS、logs 分开存储，并提供 TShark decoder integration 导航。来源：https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md 、https://sipcapture.github.io/homer/

**取舍：** NetParse 采用逻辑分层而非复制其长期数据湖：注册、SIP transaction/Dialog、SDP revision、RTP flow、RTCP report、Diameter transaction 是独立对象；界面再以一通业务把它们串起来。保留本地优先和轻部署目标。

## 7. sngrep v1.10.0 对当前产品的增量要求

| 上游已发布能力 | 对标后的本地要求 | 不应误解 |
|---|---|---|
| Negotiated audio codec column | Call/Media 摘要显示最终协商 codec、PT、clock rate，并关联 SDP revision 与 m-line/MID | 首个 INVITE offer 不等于最终协商结果 |
| F6 Media Inspector | 每个方向/SSRC 提供媒体流速览，可跳转原始帧 | UI inspector 不等于完整 RTCP-XR QoS |
| --media-only RTP inspection | 对未关联 SIP 的 RTP 候选流提供独立检查，并明确未能关联到 Call-ID/SDP | 未关联不代表无业务关系，也不能凭端口认定 RTP |
| RTPengine NG control sessions | 可选拓扑证据源，为 SDP endpoint 与实测 RTP tuple 映射提供辅助线索 | 不假设所有 IMS 环境都有 RTPengine，也不把控制会话视为媒体转发证据 |
| HEP3 TCP listener | 后续考虑 HEP 导入作为独立 capture adapter，需保留来源、采集点和去重事实 | 不把 HEP 当作原始 PCAP，不默认引入采集服务器 |
| SIP payload OOB / NFLOG TLV loop fixes | 增加最大报文长度、header count、TLV length、递归深度、循环进展和 fuzz/timeout 测试 | 上游修复不代表本项目已自动安全 |

## 8. 本轮新增的工程决策

1. TCP-only PCAP 不应为 IMS 解码分配全量 packet-index 字典，也不应对全部 packet 做 SCTP 排序；只有观测到 SIP/TLS candidate 或 SCTP packet 时才进入相应昂贵路径。
2. A/B 基准应将既有 TCP 核心报告、生命周期 session metadata、IMS/capabilities/limitations additive surface 分别归账；不能把合理新增能力误报为 TCP 语义差异，也不能把未解释字节隐藏掉。
3. 每次提交仍以同一 PCAP SHA、同一 runner、至少两次交替顺序的 baseline/head 测量；报告 median RSS/elapsed、报告字节增量及每项增量的归因。
4. 未通过的 RSS 门禁保持失败，不因解释 metadata 而放宽；快路径修改需有 TCP-only 和 non-standard SIP TCP port 回归，确保没有为了性能丢失有效协议发现。


## 9. 2026-12-10 上游语义复核补充（第二轮）

本轮直接核对 VoIPmonitor 2026.11.0 changelog、HOMER 11 当前 README/VQRTCP 说明，以及 sngrep 1.10.0 的上游发行集成记录。以下仍是工作流与能力边界审查，不代表 NetParse 已集成这些组件。

### 9.1 VoIPmonitor Sniffer 2026.11.0：RTCP report 输入边界更明确

官方 2026.11.0（2026-11-06）changelog 记录：
- `hep_rtcp_mos_calc`：当 HEP3 的 RTCP-JSON packet-loss report 存在而 MOS chunk 缺失时，可从该 RTCP-JSON packet loss 计算并存入 CDR 的 RTCP-XR MOS-LQ。
- `sip-register-fail-text`：根据 REGISTER 的 2xx response text 标记注册失败，提醒实现不能只看 HTTP/SIP status class 或“2xx 就代表业务成功”。
- `ignore_rtp_before_connect`：可在通话连接前忽略 RTP，以区分 early media 与 connected media 的统计窗口。
- AI call analysis 的 RTCP 准备数据新增 cumulative lost、extended highest sequence number 与 reporter SSRC。

来源：https://www.voipmonitor.org/changelog-sniffer.php

**NetParse 决策：**
1. REGISTER 的 2xx 仍须保留 response phrase/text 和相关业务语义证据；不能把“收到 200”直接提升为终端已成功注册/可呼叫，具体判断按部署证据和响应头/正文规则进行。
2. 媒体统计必须区分 early media、最终应答后的 connected media，以及每个 fork/media leg 的独立窗口。
3. RTCP report 结构至少保留 reporter SSRC、report-target/source SSRC、累计丢失、extended highest sequence、统计窗口、单位、输入来源及方向。
4. 上游 MOS-LQ 计算依赖 HEP RTCP-JSON 中的 packet-loss 数据输入；这不是“只凭 RTP sequence gap 就能算 MOS”。没有合法、可关联的接收端报告时，NetParse 继续不生成 receiver MOS/loss/jitter 推断。

### 9.2 HOMER 11：VQRTCPXR 是独立可选的控制/报告输入，不是 PCAP 解码

HOMER 11 当前 README 将 VQRTCP SIP QoS collector 作为可选模块；它监听专用 SIP listener，接收 `application/vq-rtcpxr` 报告，存入 `vqrtcpxr_stats` 并在 transaction QoS UI 显示。README 明确该功能默认关闭，需要 writer/DuckLake 模块；SIPREC 同样是独立可选功能。HOMER 11 仓库 README 标注 AGPL-3.0。

来源：
- https://github.com/sipcapture/homer/blob/homer11/README.md
- https://github.com/sipcapture/homer/blob/homer11/docs/VQRTCP.md

**NetParse 决策：**
- 离线 PCAP 解析只负责捕获点真实观察到的 SIP/SDP/RTP/RTCP 事实；VQRTCPXR/HEP 是另一条可选遥测/报告输入通道，不能伪装为原始 PCAP 里的 RTCP 包。
- 未来如要接入这类报告，应单独建 `ExternalQoSReport` / `TelemetryObservation` 数据类型，保存来源设备、报告时窗、Call-ID/关联依据、reporter/target SSRC、方向和原始报告证据；只有关联强度足够时才加入同一 DispatchCall，且必须标明其不是 PCAP 直证。
- 不复制或捆绑 HOMER 代码/二进制；AGPL-3.0 与部署/数据治理要求须单独审查。

### 9.3 sngrep 1.10.0：Media Inspector 与畸形输入防护应成为对标项

本轮复核的上游 1.10.0 集成记录确认：
- 新增 Media Inspector dashboard，可检查 RTP streams 并显示 RTPengine NG control-protocol session；
- HEP3 支持 TCP send/listen，并校验 HEP packet/chunk lengths；
- 修复 full-size SIP payload 的 off-by-one 越界读取和 crafted NFLOG TLV 导致的无限循环；
- negotiated audio codec 列与 CSV export 也已列入其用户界面能力。

来源：https://patchwork.yoctoproject.org/project/oe/patch/20261127070038.2221538-1-khem.raj%40oss.qualcomm.com/

**NetParse 决策：**
- 将 Media Inspector 的“每方向/每 SSRC 快速概览 → 跳转相关帧”作为 UI 对标；不要把其 RTPengine control session 当作实际媒体转发事实。
- HEP3 TCP 只作为未来独立输入适配器候选；必须保留 HEP source/sensor/时间窗与 PCAP capture point 的区别，且需要跨源去重合同。
- 把上游暴露的长度校验/循环安全问题转化为自身测试原则：SIP header/body 长度、TLV/chunk 长度、解析循环进展、最大报文尺寸和 fuzz/timeout 必须有确定上限。

### 9.4 市场与实现边界的最终纠偏

| 输入/证据 | 能证明什么 | 不能替代什么 |
|---|---|---|
| PCAP 中 RTP/RTCP | 当前 capture point 与时间窗实际看到的媒体包/报告 | 不能证明应用已读取/播放，也不能补出没有捕获的反向报告 |
| RTCP RR / XR | 报告者针对指定 source SSRC 的接收端统计（须核对方向、窗口与关联） | 不能将 reporter SSRC 当作 report target；不能跨 SSRC/媒体腿拼指标 |
| HEP RTCP-JSON / VQRTCPXR | 外部 sensor/SBC/media gateway 提供的统计或 QoS 报告 | 不是原始 PCAP 帧；必须标记独立来源和关联置信度 |
| RTPengine NG control data | 中继控制面会话/媒体映射的辅助证据 | 不是 RTP payload 被转发/接收的直接证据 |
| SIP 2xx response text | 部署可能定义的业务拒绝/注册失败提示 | 不能只凭 status class 或 response phrase 推断所有厂商语义 |

**产品优先级不变：**先完成当前 exact-head Python/TShark/Project Integrity/TCP benchmark；之后完成授权脱敏现场 PCAP 的字段/帧/PDML offset parity；成熟工具差异对拍后再决定是否引入额外 HEP/VQRTCPXR/telemetry adapter。不要为了追求“协议全”把 HOMER 监控平台、VoIPmonitor 商业 CDR 或 RTPengine 控制接口整套搬进轻量离线排障工具。


## 10. 2026-12-10 GitHub 用户问题增补：TCP framing、IP fragmentation 与 SCTP

本节补充可公开复核的上游 issue。Issue 是具体用户/维护者讨论，不是故障频率统计；状态按本轮读取记录，不代表该 issue 已由 NetParse 复现。

### 10.1 sngrep #466 — 一个 TCP stream 中出现多条 SIP message

- 来源：https://github.com/irontec/sngrep/issues/466
- 创建：2023-12-07；本轮读取时状态：OPEN（页面最后更新时间 2023-12-11）。
- 用户报告同一 TCP stream/packet 中连续承载 SUBSCRIBE 与 REGISTER，sngrep 只把第一条记录进呼叫/注册视图；VPN 截断情况下也可能留下未完成 message。
- 对 NetParse 的工程要求：SIP/TCP 必须基于 TCP sequence-space 重组后的连续字节流，按 SIP framing/Content-Length 逐条抽取 message；同一 stream 可有多条 SIP message；缺口、冲突、截断、长度越界时标记 incomplete，不假定一个 TCP segment 对应一条 SIP message，也不依赖 PSH 作为完整消息边界。
- 验收：合成样例至少覆盖同一 segment 多消息、跨 segment 单消息、跨 segment 多消息、乱序补齐、重叠冲突、缺口和截断；每条消息回溯来源 frame 集合。

### 10.2 sngrep #499 — IP fragments 导致传输层端口无法及时识别

- 来源：https://github.com/irontec/sngrep/issues/499
- 创建：2024-10-15；本轮读取时状态：OPEN（页面最后更新时间 2024-11-05）。
- 用户报告 IPv4 分片的首片/后续片在没有完整重组时，后续片本身可能没有 UDP/TCP 端口字段，应用层工具因此无法正确归入目标流。
- 对 NetParse 的工程要求：把 IP fragmentation 与传输层五元组识别分开；未完成重组的片段必须保留 fragment ID/offset/MF/来源帧与 incomplete 状态，不能因为当前 fragment 没端口就丢弃；完整重组后再进行 UDP/TCP 解码。当前现场样本是否需要此能力，以分片实际出现和可复现样本为准。

### 10.3 sngrep #510 — SCTP support request

- 来源：https://github.com/irontec/sngrep/issues/510
- 创建：2025-06-19；本轮读取时状态：OPEN（页面最后更新时间 2025-08-06）。
- 用户请求 sngrep 增加 SCTP 支持。它不是 SCTP 市场规模证据，但与本项目现场 PCAP 已观察到 SCTP/Diameter 的事实相互补充。
- 对 NetParse 的工程要求：SCTP 独立维护 association/stream/TSN 与 DATA/I-DATA 完整性；只有完整的用户消息才交给 Diameter framing/transaction；不复用 TCP 重传或流状态语义。

### 10.4 上游发行节奏补充

- sngrep 官方 v1.10.0 于 2026-11-25 发布，增加 negotiated codec 列、Media Inspector、RTP-only inspection 和 HEP3 TCP listener，并修复特定 SIP payload 越界读取与 NFLOG TLV 无限循环。来源：https://github.com/irontec/sngrep/releases/tag/v1.10.0
- HOMER 11 最新 Release 页面本轮读取显示 11.0.390，发布时间 2026-12-09T23:36:01Z；此前 11.0.389 / 11.0.388 于 2026-12-07 发布。来源：https://github.com/sipcapture/homer/releases
- 发行活跃只能作为维护状态线索；不替代源码、测试、部署方式、许可证和本项目对拍。HOMER AGPL-3.0、sngrep GPL-3.0-or-later 等许可边界仍需单独审查。

### 10.5 本轮整合决定

1. 将 sngrep #466 的 framing 问题转为 SIP/TCP 回归样例，不把 sngrep 现有行为当成正确 oracle。
2. 将 #499 转为 IP reassembly/capture-completeness 的候选工作包；若没有当前现场分片样本，不阻塞 SIP/SDP/RTP 主线。
3. 将 #510 与本次已观察 SCTP 证据交叉验证，继续保留 SCTP/Diameter 辅助分支。
4. 上述三个 issue 不直接产生生产依赖，也不意味着复制 sngrep 功能；只用于提取真实故障问题与回归边界。
