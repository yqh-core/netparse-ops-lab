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

### sngrep 1.9.0 与 2026 年 trunk 活动

- 公开 Releases 页面列出 1.9.0；该版本包括 SIP non-standard method、RTP matching/Call State filtering 等变更。来源：https://github.com/irontec/sngrep/releases
- 2026-10-16 前后的 master 活动新增 media inspector dashboard、RTP stream media inspection、协商 audio codec 展示；2026-11-04 活动继续加入 RTPengine NG control sessions 的媒体会话展示。来源：https://github.com/irontec/sngrep/commits
- 上游 TODO 仍公开标注其 TCP 分段只在有序片段条件下处理、PSH framing 假设、长时间运行内存占用、RTP 方向匹配和 RTCP interpretation 的改进空间。来源：https://github.com/irontec/sngrep/blob/master/TODO

**取舍：** UI 可以借鉴 Call List、SIP ladder、媒体 inspector 和 codec 速览；不可把 master 最新提交当作 1.9.0 已发布能力，也不能照搬其 TODO 所列的 TCP framing 假设。本项目必须保留 sequence-space reassembly、Content-Length framing、incomplete evidence 和有界资源预算。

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

## 7. 本轮新增的工程决策

1. TCP-only PCAP 不应为 IMS 解码分配全量 packet-index 字典，也不应对全部 packet 做 SCTP 排序；只有观测到 SIP/TLS candidate 或 SCTP packet 时才进入相应昂贵路径。
2. A/B 基准应将既有 TCP 核心报告、生命周期 session metadata、IMS/capabilities/limitations additive surface 分别归账；不能把合理新增能力误报为 TCP 语义差异，也不能把未解释字节隐藏掉。
3. 每次提交仍以同一 PCAP SHA、同一 runner、至少两次交替顺序的 baseline/head 测量；报告 median RSS/elapsed、报告字节增量及每项增量的归因。
4. 未通过的 RSS 门禁保持失败，不因解释 metadata 而放宽；快路径修改需有 TCP-only 和 non-standard SIP TCP port 回归，确保没有为了性能丢失有效协议发现。
