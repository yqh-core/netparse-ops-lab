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


## 6. 2026-12-14 增量：SCTP 接收缺口与采集/摄取链路证据

本节补充 A3 SCTP Finding 语义和 A4 工作包的外部依据。以下来源用于定义“能观察到什么”，不作为现场根因或市场规模统计。

| 来源 | 可复核事实 | 转化为产品约束 |
|---|---|---|
| [RFC 9260 §3.3.4 / §6.7](https://www.rfc-editor.org/rfc/rfc9260.html) | SACK 的 Cumulative TSN Ack 表示连续收到的最后一个 TSN；Gap Ack Blocks 说明其后哪些 TSN 已收到，接收端在缺口未填补时可继续报告 gap | SACK gap 是接收端报告的 TSN 序列缺口证据。工具可以提示“观察到 gap”，但不能只凭一个 SACK 确认网络哪一段丢包；需联合反向报文、重传、观察点和采集完整度 |
| [Zeek CaptureLoss](https://docs.zeek.org/en/master/scripts/policy/misc/capture-loss.zeek.html) | CaptureLoss 根据 ACK 跨越序列缺口生成测量丢失线索；文档明确指出原因既可能在抓包主机/NIC，也可能在主机之外，SPAN 端口也可能过载 | 将 capture loss 与 on-wire loss 分开呈现；主机/NIC/SPAN 计数器属于 L0 证据，不能混写成端到端链路根因 |
| [VoIPmonitor Sniffer troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting) | 运维顺序先确认报文到达采集接口，再检查 SPAN 双向、VLAN、RX drop、ring buffer、bond/物理接口、offload 和报文顺序 | L0 首先回答“采集点有没有收到包、收到哪个方向、接口是否丢包”；采集点没有看到流量时先检查镜像/链路，不要先调解析器 |
| [HOMER 11 HEP ingest benchmark](https://github.com/sipcapture/homer/blob/homer11/docs/HEP_INGEST_MPPS.md)（基准日期 2026-05-19） | 上游在 Linux 6.8 loopback、22 逻辑核、调优 UDP receive buffer 的特定压测中报告 UDP HEP 单发送端与多发送端 drop 差异；TCP HEP 借助 backpressure 避免同类 UDP 丢包，但仍受 worker/decoder/writer 竞争限制 | 不能将该实验数值当成现场容量指标。它说明 HEP ingest 是独立于现场网络的测量链路，NetParse 必须分开记录采集、HEP 接收、后端处理/存储和查询展示状态 |
| [sngrep issue #466](https://github.com/irontec/sngrep/issues/466) 与 [上游 TODO](https://github.com/irontec/sngrep/blob/master/TODO) | TCP byte-stream 可能承载多个 SIP message；分片/乱序和长期缓存是实现边界，PSH/segment 不应被误用为 SIP framing | 保留 TCP stream → SIP Content-Length framing 正反例；不得将 PSH 或单个 TCP segment 作为消息边界 |

### 6.1 研究结论与不做事项

1. 采集端、HEP 传输、存储和 UI 查询是四个不同观察/故障域。没有对应层的来源证据，不得从“报告未显示”推断“网络没发送”。
2. SCTP SACK gap、TCP sequence gap、Zeek capture-loss 事件均应区分“接收序列出现缺口”与“已定位到某条物理链路丢包”。
3. HOMER 压测只说明该测试环境下的实现瓶颈和传输差异，不用于确定现场设备、链路或服务器容量。
4. 本次不新增 Zeek/HOMER/sngrep 运行依赖；继续以固定版本 TShark 作字段/偏移 oracle，以 SIPp 生成合成场景，许可证和部署风险未完成审查前不打包第三方实现。


## 7. 2026-12-14 B4 注册—呼叫—释放市场/标准证据补充

| 来源 | 公开证据 | 对产品设计的约束 | 证据边界 |
|---|---|---|---|
| [RFC 3261 §10 Registration](https://www.rfc-editor.org/rfc/rfc3261.html) | REGISTER 管理的是 AoR 的 Contact bindings；binding 属于 soft state；Expires header 与 Contact expires 可以提供期望时长，Registrar 决定实际授予时长；Expires=0 请求删除 binding，Contact:* + Expires:0 请求清空 AoR bindings | 区分 requested expiry 与 granted expiry；一个 AoR 可有多个 Contact；刷新、移除与过期是不同事件；抓包窗口结束不能推断 binding 已过期 | 标准语义，不证明某一具体 IMS 厂商实现/现场配置 |
| [Asterisk PJSIP Troubleshooting Guide](https://docs.asterisk.org/Configuration/Channel-Drivers/SIP/Configuring-res_pjsip/Asterisk-PJSIP-Troubleshooting-Guide/)（上游文档当前可访问） | 真实运维步骤检查 AoR 是否有 Contact、Registrar 模块状态、max_contacts 配置、Contact 上限、remove_existing，以及入站身份匹配；缺配置可导致 403 | KB 可设计“无绑定/Contact 上限/Registrar 未运行/身份匹配”检查分支，但必须标记为 Asterisk-specific 示例；其他厂商需要厂商日志/配置证据 | 厂商运维证据；配置选项不能泛化为所有 IMS/SBC |
| [SIPp 官方项目与场景文档](https://sipp.sourceforge.net/) · [Digest/AKA authentication](https://github.com/SIPp/sipp/blob/master/docs/scenarios/sipauth.rst) · [verifyauth scenario](https://github.com/SIPp/sipp/blob/master/docs/scenarios/actions.rst) | SIPp 是可编写 XML 场景的 SIP 流量生成器，提供 UAC/UAS、INVITE/BYE、注册挑战/认证、Digest 与 AKA 测试，并可控制 TCP/UDP/TLS/SCTP 和 RTP 回放 | 以 SIPp 建立合成注册/呼叫/释放 corpus：401/407 → retry → 200、refresh、unregister、多个 Contact、Invite/PRACK/ACK/BYE；用结果回归 NetParse 状态与 frame evidence | 测试工具能力，不代表其状态判断可直接作为 NetParse 规则，也不提供真实市场需求规模 |
| [docs/27 KB 规范](../27_通信运维故障知识库与风险诊断规范.md) · [docs/28 协议矩阵](../28_有线调度协议分析矩阵与验收计划.md) | 当前知识库已列 REG-001/002/003、SIP-001–006、SDP/RTP/RTCP 候选问题；业务矩阵明确 REGISTER 到 INVITE/PRACK/ACK/SDP/RTP/BYE 的逐阶段检查 | 本轮不再扩充新协议清单；把已有候选规则做成有证据的生命周期视图和 1–3 项操作建议 | 项目已有需求基线，不等同于现场频率统计 |

### 7.1 对市场研究的结论

1. 成熟工具分工明确：Wireshark/TShark 负责协议字段解码和帧级核验；sngrep 负责 SIP ladder/会话视图；SIPp 负责可重复测试流量；HOMER/VoIPmonitor 负责采集、VoIP 观测与运营。NetParse 应整合工作流，不重复造 dissector。
2. 真实排障需要从“401/407 是不是失败”转向“challenge 后有没有认证重试与最终 grant”；从“200 是不是成功”转向按 CSeq method 和 transaction/Dialog 区分 REGISTER、INVITE、PRACK、BYE 的不同含义。
3. Registration 与 Call 不保证共享 Call-ID。业务关联需要 AoR/Contact/身份映射和证据边；仅 IP 或时间相近只能是 candidate。
4. 用户期望的是“注册是否建立/是否续期、呼叫在哪个阶段停下、媒体是否按 SDP 生效、哪个 Dialog 是否释放”，不是冗长 SIP RFC 文本或把每条消息都标成故障。
5. 没有授权现场 PCAP/设备日志时，规则保持 synthetic_validated 或 candidate；不得声称客户市场份额、故障发生率或现场根因已验证。


## 8. B4-1 REGISTER Contact grant 事实与实施约束

- [RFC 3261 §10.2.1.1–10.2.3、§10.3](https://www.rfc-editor.org/rfc/rfc3261.html) 明确区分 UA 请求的 expiry 与 registrar 根据本地策略选定的 expiry；请求可以在全局 Expires 或每个 Contact 的 expires 参数表达期望值。成功响应应返回当前完整 binding 列表，每个 Contact 都有 registrar 选定的 expires 参数。
- RFC 3261 明确：单个 Contact 的 expiry=0 请求删除该 binding；Contact `*` 必须作为唯一 Contact 值出现，并且请求必须带 Expires:0，否则属于无效 REGISTER 请求。无 Contact 的 REGISTER 请求不会改变 binding 列表。
- 因此 NetParse B4-1 只从匹配 2xx REGISTER response Contact 的 expires parameter 输出 Registrar-granted per-contact expiry；不把 request Expires 或 response global Expires 替代 per-contact grant；2xx 缺少 Contact list 时保留 `contact_list_not_observed`，不从请求倒推现状。
- 原始 Contact URI 仅用于当前注册组内的内存映射；面向报告输出 opaque ref，以降低用户标识/终端地址暴露风险。多个 Contact 继续一对多，不压成一个终端。
- 当前 PR #207 synthetic tests 验证多 Contact 不同 grant、wildcard unregister、单 Contact remove、混合删除/续期、invalid wildcard、缺失响应 Contact list、隐私。真实现场字段确认仍为 0。


## 9. 2026-12-14 发布版本与工具链再次核验

本轮补充核验只确认工具版本/职责，不改变当前 B4-2 之后的工作包优先级。

| 项目 | 本轮可核验内容 | 决策 |
|---|---|---|
| sngrep v1.10.0 | 2026-11-25 发布；包含 Media Inspector、SIP-free RTP inspection、negotiated codec column、HEP3 TCP listener、RTPengine session view，以及多项 parser/capture 安全修复。 | 版本固定为 1.10.0 时必须保留 release/tag URL 和 checksum；继续只做独立对照，不直接嵌入 GPL-3.0 代码。 |
| SIPp v3.8.0 | 官方 release 2026-10-13；适合脚本化 REGISTER、呼叫、PRACK/ACK/BYE、SDP/RTP 等重复场景。 | 继续只作为 synthetic corpus / 场景发生器，不作为 parser oracle 或现场需求频率来源。 |
| VoIPmonitor Sniffer troubleshooting | 文档将“抓包接口是否实际收到包”置于 sensor tuning 之前，并要求检查双向 SPAN/TAP、VLAN、接口 drop、buffer 与处理队列。 | L0 capture-quality 必须先于网络根因判断；应分开显示捕获接口、传感器处理、存储和查询的可观测证据。 |
| HOMER 11 HEP ingest benchmark | 指定 Linux/硬件/网络/缓冲参数的实验结果呈现 UDP receive/drop 与 TCP backpressure 的差异，同时暴露 decode/writer 处理瓶颈。 | 只能作为分层链路设计参考，不能直接套用吞吐量到用户现场；区分 capture → HEP transport → backend ingest/storage → query/UI。 |
| Zeek CaptureLoss | 由 ACK 跨越序列缺口形成 capture-loss 测量线索；文档指出可能原因包括本机/NIC 或 SPAN 过载，不能直接定位外部链路。 | TCP/SCTP sequence gap、capture loss 和已定位 on-wire loss 必须分开分类。 |

### 可复核 URL

- sngrep v1.10.0：<https://github.com/irontec/sngrep/releases/tag/v1.10.0>
- SIPp v3.8.0：<https://github.com/SIPp/sipp/releases/tag/v3.8.0>
- VoIPmonitor Sniffer troubleshooting：<https://www.voipmonitor.org/doc/Sniffer_troubleshooting>
- HOMER HEP ingest performance：<https://github.com/sipcapture/homer/blob/homer11/docs/HEP_INGEST_MPPS.md>
- Zeek CaptureLoss：<https://docs.zeek.org/en/master/scripts/policy/misc/capture-loss.zeek.html>
- RFC 3261：<https://www.rfc-editor.org/rfc/rfc3261.html>

以上来源适合确认功能、标准语义和运维步骤，不构成代表性市场统计。单个 GitHub issue、release note、stars/forks、合成性能结果均不得用来推算现场问题发生率或市场份额。


## 10. 2026-12-14 当前版本工具与竞争力补充核验

| 项目 | 本轮核验信息 | 对 NetParse 的取舍 |
|---|---|---|
| Wireshark/TShark 5.0.0（2026-12-02） | 发布说明新增 compact JSON、PCAPNG process information、Zstandard capture/export 等能力。 | 持续作为字段/值/偏移 oracle；可单独评估 compact JSON 对适配器资源的影响，不复制 dissector。 |
| sngrep 1.10.0（2026-11-25） | 上游 11 月提交包含 Media Inspector、RTPengine session 视图；发行版本支持媒体工作流和 HEP3 TCP listener。 | 对标 call list/ladder/media 工作流；NetParse 应做跨层关联而不是复刻 ncurses。 |
| sngrep issue #510（2025-06-19，核验时仍 open） | 用户请求 SCTP 支持。 | 说明专注 SIP 的工具不等于通用承载分析；NetParse 的 SCTP 子集可补位，但必须明确 I-DATA 等未支持边界。 |
| sngrep issue #466（2023-12-07，核验时仍 open） | 用户报告单个 TCP stream 内连续多个 SIP message/截断消息处理困难。 | 保留 stream framing、多消息、TCP gap、truncated fixtures；该历史 issue 不能证明当前 1.10.0 仍存在同一缺陷。 |
| VoIPmonitor Sniffer troubleshooting（页面本次可访问） | 明确先确认流量到达采集接口，再检查 SPAN 双向、VLAN、过滤器、snaplen、interface drop、ring buffer、offload 和乱序。 | L0 首屏及 next-check 知识规则优先。 |
| HOMER HEP ingest benchmark（基准日期 2026-05-19） | 指定 loopback 测试环境展示 UDP receive/drop 与 TCP backpressure 的差异，并区分 decoder、worker 和 writer 开销。 | 作为 ingest 分层和故障注入设计，不把实验吞吐量宣传成现场指标。 |
| Arkime 6.9.3（2026-12-10） | changelog 涵盖 PCAP 写入收尾/索引、Zstandard PCAP 尾部、恶意流量 CPU 和 Viewer/search 稳定性修复。 | 将 disk-full、pcap finalization、index/query failure 纳入未来部署验收；不以 Arkime 作为轻量本地工具的直接替代。 |
| Zeek / Suricata | Zeek 使用 TCP sequence gap 提供 capture-loss 线索；Suricata 8.0.8（2026-10-29）为安全修复版本。 | 学习事件/规则边界和安全回归；NetParse 当前不做 IDS 规则引擎。 |
| PcapPlusPlus v26.07（2026-07-23） | 继续提供跨平台 packet-processing API 和发行包。 | 仅作为底层库候选，不作为同类终端产品；现阶段不新增运行时依赖。 |

### 10.1 代表性社区问题（定性，不代表频率）

- [sngrep #466](https://github.com/irontec/sngrep/issues/466)：多个 SIP message 共用 TCP stream 时的 framing/截断问题。
- [sngrep #510](https://github.com/irontec/sngrep/issues/510)：SCTP support 请求，核验时仍 open。
- [VoIPmonitor Sniffer troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting)：先确认采集接口是否收到流量，随后查 SPAN/VLAN/snaplen/drop/offload。
- [HOMER HEP ingest benchmark](https://github.com/sipcapture/homer/blob/homer11/docs/HEP_INGEST_MPPS.md)：UDP/TCP HEP ingest 与后台处理瓶颈。
- [Arkime changelog](https://github.com/arkime/arkime/blob/main/CHANGELOG)：长时间运行 PCAP/index/viewer 产品的存储和查询稳定性。
- [Wireshark 5.0.0 release notes](https://www.wireshark.org/docs/relnotes/wireshark-5.0.0)：当前 oracle/导出能力变化。
- [Suricata 8.0.8](https://suricata.io/news/) 和 [PcapPlusPlus v26.07](https://github.com/seladb/PcapPlusPlus/releases)：安全分析与底层 packet-processing 参考。

这些来源支持“哪些痛点值得做回归”和“成熟工具在哪些层已解决问题”，不代表 NetParse 已通过同样的生产验收，也不构成目标行业市场规模/故障率统计。


## 11. 2026-12-14 官方 release/tag 复核

正式版本通过 GitHub Releases API 与上游文档核验：
- Wireshark/TShark 5.0.0（2026-12-02）：`tshark --json-compact` 配合 JSON/JSONRaw 可以减少空白输出；保持固定版字段/值/偏移 oracle，另测 adapter 时间、内存、超时和取消。
- sngrep 1.10.0（2026-11-25）：negotiated codec、SIP-free RTP inspection、Media Inspector、RTPengine session view、HEP3 TCP listener；同时修复 SIP payload OOB 与 crafted NFLOG TLV 风险。借鉴媒体导航，不复制 ncurses 或作无证据关联。
- SIPp 3.8.0（2026-10-13）：多 Dialog / server transaction、WebSocket、Digest/SRTP、RTP/PCAP playback、RTP stats/QoS 辅助工具。只作可重复 synthetic corpus。
- HOMER 11.0.391（2026-12-11）：安全 release，涉及 HEP/HTTP ingest、login、SIPREC、raw SQL；默认 raw SQL 仅 admin，查询行数与 HEP/body/cache 有边界，含 fuzz tests。升级前验权限/token/兼容/容量/回退。
- Arkime 6.9.3（2026-12-10）：修复 full-disk access log、PCAP finalization、空文件、Zstd 尾部/length 和 crafted traffic CPU 风险。纳入未来存储部署故障注入。
- VoIPmonitor Sniffer troubleshooting：先确认报文抵达 capture interface，再查 SPAN/RSPAN 双向、VLAN、filter、RX drops、ring buffer、bond/物理口、offload 和 packet ordering。

这些是工具能力、release 和运维步骤证据，不是市场份额/故障频率/现场根因统计。不同工具分工明确，NetParse 应整合工作流，不复制整套系统。未验证现场缺口、license/security/platform/resource 及分发收益前，不引入 Zeek/Suricata/PcapPlusPlus/gopacket/HOMER/sngrep 运行依赖。公共 CI 只用合成样本。

官方来源：
- https://www.wireshark.org/docs/relnotes/wireshark-5.0.0
- https://github.com/irontec/sngrep/releases/tag/v1.10.0
- https://github.com/SIPp/sipp/releases/tag/v3.8.0
- https://github.com/sipcapture/homer/releases/tag/11.0.391
- https://github.com/arkime/arkime/blob/main/CHANGELOG
- https://www.voipmonitor.org/doc/Sniffer_troubleshooting


## 12. 2026-12-14 采集可信度、时间基准与签名连续性记录

VoIPmonitor 的采集排障文档把“报文是否真正抵达 capture interface”作为第一步，再检查 SPAN/RSPAN 双向镜像、VLAN、capture filter、RX drop、ring buffer、bond/物理口、offload 和包顺序。这支持 NetParse 将采集质量放在协议诊断之前，而不是把“解析器没看到”直接判断成“网络没发送”。

本轮 PR #224 将这条原则落实为可验证输入合同：
- 管理员媒体策略与 collector continuity manifest 采用不同用途的 HMAC-SHA256 keyring，不允许请求端自行提交 `verified=true`。
- HMAC 是共享密钥消息认证；它能证明记录由持有对应密钥的一方签发且未被篡改，不等同公钥签名的不可否认性。Key provisioning、rotation、revocation 必须在受控运维配置完成。
- 连续性记录必须匹配 PCAP/PCAPNG capture、Section、interface、方向及 timestamp basis ID/分辨率；只比较两个数字但不核对时钟基准，会制造虚假的静默区间。
- VAD 与 DTX 静音抑制都需在连续媒体策略中明确禁用；未知不等于 false。
- 即使 HMAC 通过，采集器签发流程、key provisioning/rotation/revocation、protected config、Service wiring 和现场验证仍是独立工作包；当前产品不得提前触发 RTP-stop 告警。

Sources:
- RFC 2104 HMAC: https://www.rfc-editor.org/info/rfc2104
- VoIPmonitor Sniffer troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
