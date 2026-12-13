# 有线调度通信运维：开源社区与真实排障信号复核（2026-12-14）

> 本文用于校准产品优先级和工具整合边界。GitHub issue、维护者 TODO、厂商运维文档和基准测试是定性工程证据，不代表市场份额、客户数量或真实现场故障发生率。没有现场证据时，不把公开案例升级为目标部署的根因结论。

## 1. 本轮结论

本轮外部证据进一步支持一个产品顺序：**先确认抓包和观察点是否可信，再分析链路/承载层，再关联 SIP/SDP/媒体业务阶段，最后给普通运维人员简短可执行的检查建议。**

不应把“抓包未看到”直接等同于“设备没有发送”，也不应把采集器处理延迟、HEP 接收丢包或分析器过载误报为网络本身丢包。NetParse 的竞争重点应是 evidence → phase → finding → next check 的可追溯闭环，而不是复制某一成熟工具的全部功能。

## 2. 本轮抽样到的公开信号

| 来源与时间 | 公开材料反映的问题/能力 | 证据等级 | 对产品的影响 |
|---|---|---|---|
| [VoIPmonitor Sniffer troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting)，持续维护的运维文档 | 排障先确认数据是否到达采集接口，再检查 SPAN/TAP 双向、VLAN、snaplen、接口 RX drop、bond/物理接口、offload、包顺序和处理缓冲/队列 | B：厂商运维流程 | L0 必须先展示接口/方向/Section、截断和 drop-counter 来源；媒体异常诊断不能先假定网络有丢包 |
| [HOMER HEP ingest performance test](https://github.com/sipcapture/homer/blob/master/docs/HEP_INGEST_MPPS.md) | 文档中的压测观察到 UDP HEP 在接收缓冲/突发负载条件下丢包；TCP HEP 可避免同样的 UDP 丢包表现，但仍存在吞吐和处理瓶颈 | B：可复核的上游基准 | 必须区分原始网络采集、HEP 传输、后端摄取/存储和 UI 查询四段，不能把平台入库缺口归因于现场链路 |
| [sngrep issue #466](https://github.com/irontec/sngrep/issues/466)，2023-12-07 | 用户报告 TCP 流中连续承载多个 SIP 消息时，呼叫视图曾漏掉同一数据内容中的后续消息 | C：单个用户报告 | 保留 TCP byte-stream → SIP Content-Length framing 的回归用例；消息边界不能按 TCP segment、PSH 或 packet boundary 推断 |
| [sngrep TODO](https://github.com/irontec/sngrep/blob/master/TODO) 与 [当前源代码](https://github.com/irontec/sngrep/blob/master/src) | TODO 中仍有分片顺序/内存、TCP 重组边界、RTP 方向、RTCP 展示等关注点；当前源代码已有多条 SIP 消息校验/切分路径 | C：维护线索；不是当前版本缺陷证明 | 不把历史 issue 直接写成竞品现状缺陷；应将多消息、乱序、截断等情况作为自身回归样本，并固定被对照版本 |
| [VoIPmonitor issue #117](https://github.com/voipmonitor/sniffer/issues/117)，2025-01-29 | 用户称高负载 SBC 场景下分析出的通话质量/录音很差，但真实通话听感正常，怀疑传感器处理不及时或漏处理报文 | C：单个用户报告 | 增加“采集/处理健康度”与“媒体网络质量”的分离；在处理滞后或丢包证据不足时不输出确定的网络质量根因 |
| [VoIPmonitor issue #123](https://github.com/voipmonitor/sniffer/issues/123)，2025-04-21 | A/B leg 关联受到 B-leg 100 Trying 先于对应 INVITE 到达的乱序影响 | C：单个用户报告 | 呼叫关联依赖事务、Dialog、身份和有效期证据；不能依赖“第一条到达的包”或简单时间排序 |
| [sngrep v1.10.0](https://github.com/irontec/sngrep/releases/tag/v1.10.0)，2026-11-25 | 增加媒体检查器、SIP-free RTP 检查、协商 codec 显示、TCP HEP3 listen 等能力 | B：正式发布说明 | 将其作为快速呼叫导航/媒体查看的对照，不复制全套终端 UI 或把它作为唯一解析真值 |
| [SIPp v3.8.0](https://github.com/SIPp/sipp/releases/tag/v3.8.0)，2026-10-13 | 正式发布包含大量修复和性能变化，适合构造可重复 SIP/媒体交互场景 | B：正式发布说明 | 继续把 SIPp 定位为正反/竞态/负载场景发生器，不当作解析器或生产故障诊断器 |
| [HOMER v11.0.391](https://github.com/sipcapture/homer/releases/tag/11.0.391)，2026-12-11 | 安全版本修复 HEP/HTTP ingest、登录、SIPREC receiver 和 raw SQL 等问题，并改变默认权限策略 | B：正式安全发布 | 历史验证的 11.0.367 仅作历史基线；任何现场/公网部署前必须隔离升级验证权限、兼容性、HEP ingest、查询限制、资源和隐私 |

### 2.1 证据解释边界

- 上表的 issue 和 TODO 是问题线索，不是故障频率统计，也不说明当前最新 release 必然仍有同样缺陷。
- VoIPmonitor 运维文档和 HOMER 基准说明采集/传输/存储环节本身会影响观测可信度；它们不能替代具体现场设备计数器或双端抓包。
- SIPp 发布说明证明它适合产生重复场景，不证明某种故障在市场中的普遍程度。
- 不用 GitHub stars、forks、issue 数或单个论坛帖推算市场规模。

## 3. 工具职责与整合决策

| 工具 | 本项目中的定位 | 本轮决策 |
|---|---|---|
| Wireshark/TShark | 字段、值、偏移 oracle；专家复核和显示过滤器 | 保持固定版本对拍；升级需重新跑 golden，不把完整字段树放到默认首屏 |
| sngrep | SIP 呼叫列表/梯形图、快速事务导航、媒体查看对照 | 只作为工作流参照与独立对照；自身业务关联保留证据定位和不确定状态 |
| VoIPmonitor Sniffer | 媒体运维检查顺序、采集链路和质量指标对照 | 采用其 L0 检查原则；不复制其 GUI，不将单点候选直接写成网络根因 |
| HOMER / HEP | 多观察点 HEP 摄取、存储、搜索/查询平台 | 保持可选互操作边界；NetParse 本地 PCAP 分析不依赖 HOMER 才能工作；升级前完成 11.0.391 安全验证 |
| heplify | HEP 采集/转发组件 | 可选现场数据入口；不是离线 PCAP 解析器，部署和 AGPL-3.0 义务需独立审查 |
| SIPp | REGISTER、INVITE、183/PRACK、ACK、BYE、SDP/RTP 的合成场景发生器 | 继续作为可复现测试发生器；生成结果不能替代现场抓包 |

本轮不新增 Zeek、Suricata、Arkime、PcapPlusPlus 或 GoPacket 运行依赖。它们保留在候选研究清单中；只有出现独立现场需求、当前代码能力缺口和明确的许可/部署收益时，才启动新的接入评估。任何 GPL/AGPL 组件的打包、修改或网络服务部署均先做许可证和分发义务评估。

## 4. 转化为 NetParse 的可验证要求

1. **采集质量先行**：显示 PCAP/PCAPNG、Section/interface、sensor、方向、捕获时间、时间戳可用性、caplen/wirelen、snaplen、截断和 drop-counter provenance。未记录的计数必须是 UNKNOWN/NOT_RECORDED，不补零。
2. **观察点分层**：区分采集接口收到的包、HEP 传输、后端 ingest/storage、查询/展示。任一层出现缺口，报告都应指出证据来自哪一层。
3. **多点关联保守**：保留 capture/Section/interface/sensor/time scope；无可信时钟、观察点身份和双侧证据时，不输出 confirmed 相关关系。
4. **承载语义分开**：UDP datagram 不套用 TCP ACK/重传；TCP 以 connection generation/sequence-space/byte-stream 处理；SCTP 以 association/chunk/TSN/stream 处理。
5. **业务关联支持乱序**：REGISTER、SIP transaction、Dialog/fork、SDP revision、MediaLeg 和 release 依据协议身份/状态/有效期建立，不依赖简单的首包时间顺序。
6. **结论标清证据性质**：直接报文为 OBSERVED；协议状态推导为 DERIVED；待主机/设备/第二观察点验证的根因为 HYPOTHESIS。缺少证据写 NOT_OBSERVED_IN_CAPTURE，不写“未发送”。
7. **默认结果要短**：普通用户看业务阶段、现象、影响、证据可信度和最多 1–3 项下一步检查；字段、偏移和原始字节留在专家下钻。

## 5. 本轮优先级调整

本轮不改变当前代码工作包顺序。A2 UDP 必须先通过精确 head 验收；之后 A3 SCTP 与 A4 共用 Findings 投影；再做 B4 REGISTER-to-release 和 D2.5-B 常见故障知识库。外部研究支持把 L0 采集可信度和观测链路诊断设为每个业务工作流的首屏上下文，而不是另建独立、复杂的采集产品。

### 可复核来源

- VoIPmonitor Sniffer troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
- HOMER HEP ingest performance: https://github.com/sipcapture/homer/blob/master/docs/HEP_INGEST_MPPS.md
- sngrep issue #466: https://github.com/irontec/sngrep/issues/466
- sngrep TODO: https://github.com/irontec/sngrep/blob/master/TODO
- VoIPmonitor issue #117: https://github.com/voipmonitor/sniffer/issues/117
- VoIPmonitor issue #123: https://github.com/voipmonitor/sniffer/issues/123
- sngrep v1.10.0: https://github.com/irontec/sngrep/releases/tag/v1.10.0
- SIPp v3.8.0: https://github.com/SIPp/sipp/releases/tag/v3.8.0
- HOMER v11.0.391: https://github.com/sipcapture/homer/releases/tag/11.0.391
