# 有线调度通信运维：开源工具与真实排障证据复核

**采集日期：** 2026-12-11  
**范围：** SIP/SDP/RTP、采集质量、LinkType/VLAN、HEP 与可重复测试工具  
**性质：** 定向公开证据研究，不是具有代表性的市场份额或故障频率统计。

## 1. 研究结论

本轮证据进一步支持 NetParse 的产品方向：用户需要的是能将采集质量、承载层、SIP 生命周期和媒体流放在同一条证据链中分析的轻量工作台；不是重新造一个 Wireshark，也不是把 Homer/VoIPmonitor/sngrep 的全部功能堆进一个安装包。

最重要的五个工程结论：

1. **采集质量必须先于协议根因。** 如果 SPAN 只镜像单方向、SIP 与 RTP 在不同 VLAN/接口、snaplen 过短或过滤条件错误，后续看见的“无响应/单向媒体”可能只是观察点不完整。
2. **SIP 响应归属必须按 CSeq method 与 transaction/Dialog 解释。** Homer 11 的存储路由说明 SIP responses（如 200 OK、180 Ringing）按 CSeq 的 method 路由；不能单看状态码，或把 200 一律视为 INVITE 成功。
3. **媒体不是一个简单的“RTP 正常”布尔值。** SDP 的多个 m-line、每个方向的实际 RTP tuple、SSRC/PT、RTCP report target 都应分开记录；一个 m-line 有包不能代表所有音频媒体正常。
4. **网卡抓到 RTP 不等于应用已消费媒体。** 报告必须把接口可见、内核接收队列、应用读取/解码、端点播放分层；单点 PCAP 无法证明最后两层。
5. **成熟工具要按职责互补。** TShark 用作字段/偏移 oracle；sngrep 用作 SIP 事务与呼叫梯形图交互参照；VoIPmonitor 用作媒体流及质量统计语义参照；HOMER 用作 HEP 采集/检索架构参照；SIPp 用作可重复场景发生器；Asterisk/Kamailio 用作协议行为和互操作实验参考。

## 2. 可追溯公开证据

| 证据来源 | 公开记录 / 发布情况 | 实际观察到的运维问题或能力 | 对 NetParse 的设计影响 |
|---|---|---|---|
| VoIPmonitor Sniffer troubleshooting | 页面于 2026-12-10 前后抓取，2026-12-11 复核 | 指出 SIP 可见但 RTP 仅单方向时，应检查 SPAN 是否镜像 ingress 与 egress；RTP 无法关联呼叫时，还应考虑 SIP/RTP 位于不同接口或 VLAN、NAT 映射、媒体端口被设备改写 | Capture Profile 必须记录 sensor/interface/VLAN/方向；先评估双向覆盖，再给 SIP/RTP 根因；SDP tuple 与 observed RTP tuple 并列展示 |
| HOMER 11 官方文档 | 文档于 2026-12-11 可访问；HOMER 11.x 文档 | HOMER 定位为 HEP ingest、DuckLake 存储、Node 查询服务、Coordinator REST API；SIP call、registration、default 消息分表；响应按 CSeq method 路由；另有 RTP/RTCP 数据表 | HOMER 是 HEP ingest/query 对标，不是直接 raw PCAP parser；NetParse 的 SIP transaction / REGISTER binding / media objects 必须分型 |
| Wireshark 官方 Display Filter Reference | IEEE 802.1ad 条目列出 S-VID/C-VID/PCP/DEI 等字段；官方索引覆盖至 5.0.0 | ieee8021ad.svid、ieee8021ad.cvid、ieee8021ad.priority、ieee8021ad.dei 与一般 802.1Q vlan.* 不能粗暴当作同一字段数组 | QinQ oracle 按外层 TPID 选择 802.1ad 字段；对 PCP/DEI 重复字段按标签次序比较；bit mask 与原始 TCI 承载宽度分开 |
| SIPp 官方 GitHub Releases | v3.8.0 官方 release 标记为 Latest，发布日期 2026-10-13 | 项目定位为 SIP 场景/负载发生器；v3.8.0 包含多 Dialog/transaction 场景、SIP over WebSocket、RTP 统计与媒体相关能力，并修复 TCP/TLS/SCTP/UDP/RTP 等问题 | 测试场景应固定 SIPp tag/commit/hash；不要把 SIPp 当解码器或生产信令代理；用它覆盖 REGISTER challenge、100/180/183、PRACK、fork、ACK、CANCEL、re-INVITE、BYE 等序列 |
| Wireshark User’s Guide – Telephony | 官方使用指南持续维护 | 提供 VoIP Calls、RTP Streams、RTP Stream Analysis 等不同视图 | 借鉴主列表、呼叫梯形图、媒体统计三种互补视图；普通视图默认简化，字段/原始字节作为按需下钻 |
| Asterisk issue #1847 | 2026-03-31 的公开 issue | RTP bind 地址与 NAT 组合可能造成媒体方向问题 | SDP 声明地址和实际媒体 tuple 需对照；没有 NAT/SBC translation 证据时只能列候选，不归因 |
| Asterisk issue #1940 | 2026-05-20 提交，后续 2026-10 仍有讨论 | 多个 SDP m-line 情况下，若只监视单一媒体段，可能错误判断 RTP timeout | 每个 m-line/MID 独立维护 endpoint、协议、方向、PT/codec、活动窗口和流量 |
| Asterisk issue #2065 | 2026-08-05 的公开 issue | tcpdump 可以看到 RTP，而应用仍可能没有从 socket 读取数据 | 明确区分 capture-visible、kernel socket receive、application read/decode、endpoint playback；不声称 PCAP 能证明扬声器发声 |

### 公开来源链接

- VoIPmonitor Sniffer troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
- HOMER 11 documentation: https://sipcapture.github.io/homer/
- HOMER 11 storage layout: https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md
- Wireshark IEEE 802.1ad display filter reference: https://www.wireshark.org/docs/dfref/i/ieee8021ad.html
- Wireshark display filter index (5.0.0 coverage): https://www.wireshark.org/docs/dfref/index.html
- SIPp official releases: https://github.com/SIPp/sipp/releases
- Wireshark User's Guide – Telephony: https://www.wireshark.org/docs/wsug_html/index
- Asterisk issue #1847: https://github.com/asterisk/asterisk/issues/1847
- Asterisk issue #1940: https://github.com/asterisk/asterisk/issues/1940
- Asterisk issue #2065: https://github.com/asterisk/asterisk/issues/2065

## 3. 市场证据与事实边界

上述问题来自公开项目文档、工具手册、issue 和协议分析资料的定向抽样。它们能证明这些故障形态和工具能力在真实生态中存在，能帮助构造合理的诊断路径与回归样本；**不能**据此计算行业故障占比、客户数量、工具市场份额或“最常见故障”排名。

后续如要形成优先级，应以以下证据组合为依据：

- 多个独立项目或运维团队重复出现同类问题；
- 工具 issue / release / troubleshooting 文档能够追溯到具体版本或代码；
- 现场获得授权的脱敏 PCAP、设备日志或多观察点数据；
- 每个知识规则都具有正例、反例、边界样本、误报说明；
- field-confirmed 与 synthetic-regression 分开统计。

不因某个 issue star 数高、评论多或单一用户报告就推断其故障发生频率。

## 4. 对产品路线的增量要求

1. D2.1.1 继续把 LinkType、VLAN/QinQ、SLL/SLL2、Raw IP、PCAPNG interface 作为最底层的可信度入口；TShark 5.0.0 按字段值、byte offset、bitmask 对照。
2. D2.2 先产出 IPv4/IPv6 fragment facts（ID、offset、MF、长度、重复/重叠/缺口/截断），不因“看起来需要”立即做大规模 IP 重组。
3. SIP/SDP/RTP/RTCP 维持每事务、每 Dialog、每 revision、每 m-line、每方向媒体流的结构边界。
4. 诊断报告分开 Severity、Confidence、Capture completeness，并把 OBSERVED / DERIVED / HYPOTHESIS 显示在结论里。
5. 普通运维人员默认只看阶段、现象、风险和 1–3 条下一步检查；专家需要时才下钻字段、十六进制、TShark 对照和原始帧。
6. 所有场景生成器、解析器、字段 oracle 固定版本/commit/hash；工具升级需回放 Golden 并审核语义差异。

## 5. 对应验收样本

| 场景 | 正例需要观察到 | 反例 / 边界需要确认 |
|---|---|---|
| 单向 SPAN | SIP 与 RTP 两方向统计、镜像接口角色明确 | 一方向无流量时不能断言对端未发送 |
| NAT / SBC 媒体地址改写 | SDP 地址端口与实际 RTP tuple 不同且可回溯 | 单点 PCAP 不足以确定是哪台设备改写 |
| 多 m-line SDP | 每个 m-line/MID 可独立关联 RTP/RTCP | 只首个 m-line 有 RTP 时，不得把其他 m-line 状态合并 |
| RTP socket 未消费 | 报告能表明 PCAP 只证明接口可见 | 没有端侧统计时，不推断应用已读或播放 |
| QinQ | 外层 S-VID、内层 C-VID，PCP/DEI 按 tag 分层 | 802.1Q 单标签与 802.1ad/QinQ 不能混用字段族 |
| PCAPNG 多接口 | interface_id 与每接口 LinkType 分别保留 | SLL2 interface_index 与 PCAPNG interface_id 不可互换 |



## 6. 固定 TShark 5.0.0 的 QinQ 运行时核验补充

静态 Display Filter Reference 列出的字段不应直接等同于某一版本、某一封包的 PDML 输出。本项目 D2.1.1 使用固定 TShark 5.0.0 对合成 QinQ 抓包做实际字段/偏移对照，观察到外层 802.1ad S-tag 在 PDML 中使用 `ieee8021ad.id`、`ieee8021ad.priority`、`ieee8021ad.dei`，内层 C-tag 使用 `vlan.id`、`vlan.priority`、`vlan.dei`。部分 PCP/DEI 子字段的 PDML 不提供 bitmask，因此本项目 oracle 将该项标注为 unavailable，并继续严格检查 decoded value 和 absolute byte offset。8 份合成 PCAP/PCAPNG 样本共比较 70 个字段，0 个值/偏移差异。该结果只对固定版本及本次合成语料成立；任何 Wireshark 升级均需重新运行。


## 7. 2026-12-11 增量源码与发行版复核

本节是基于官方 GitHub API、仓库源码/TODO 和公开 issue 的定向补充。它用于校准工具边界，不作为故障发生率或市场规模统计。

### 7.1 sngrep：SIP 梯形图价值明确，但不能当作无缺陷 oracle

- 官方仓库当前可读取的版本提交为 `3b5a62b27b1851784a9bd8d358828164f46d1793`，提交信息为 `pkg: version bump to 1.10.0`，时间为 2026-11-25。
- 项目 TODO 仍记录：IP 分片和 TCP segment 只有按序到达时才处理，未完成片段可能一直占用内存；TCP 组装不能只依赖 PSH 来判断消息边界，一个组装数据段里可能包含多条 SIP 消息；长时间运行内存占用需要改进；RTP stream 关联需要纳入方向；RTCP 展示/解析仍需完善。
- issue #466 记录单个 TCP segment 可能承载多条 SIP 消息、而工具只展示第一条的情况；#499 是 IPv4 分片后续片缺少传输端口的案例线索；#510 是 SCTP 支持请求。
- 对 NetParse 的要求：SIP/TCP 必须以完整 TCP byte stream + SIP Content-Length/消息 framing 为边界；TCP PSH 不等于 SIP message boundary；一段数据允许含多条 SIP 消息；fragment 缺片不进入上层应用 parser；媒体按方向/m-line 分开。以上要求需要自己的确定性正反例测试，并用固定工具版本做对照，不以 sngrep 输出作为唯一真值。

### 7.2 SIPp：修正官方版本快照

通过 SIPp 官方 v3.8.0 release 页面及 GitHub Releases API 交叉复核，v3.8.0 页面标记为 **Latest**，发布日期为 2026-10-13；原先表格中的 v3.7.9 Latest 是缓存/旧快照，现已直接改正。v3.8.0 增加多 Dialog/transaction 场景及多项媒体测试能力，适合作为可重复场景发生器版本基线。每次 CI/发布仍应固定 tag、commit 和构建 hash；升级后回放 REGISTER challenge、180/183、100rel/PRACK、fork、delayed offer、re-INVITE、CANCEL/BYE 等场景。

### 7.3 Asterisk 公开问题对产品边界的补充

- #1847（2026-03-31，当前公开 issue）：RTP socket bind 地址与 endpoint transport 自动选择及 NAT 组合出现的互通线索。产品应并列展示 SDP 端点和观察到的 RTP tuple；没有 NAT/conntrack/相邻观察点证据时只列候选。
- #1940（2026-05-20，后续讨论至 2026-10）：多个 SDP audio/media stream 情况下，只追踪首个媒体流可能误触发 RTP timeout。产品必须逐 m-line/MID/方向维护媒体状态。
- #2065（2026-08-05，当前公开 issue）：tcpdump/内核 socket 可见 RTP，但应用进程没有读取/消费的线索。产品必须分清 capture-visible、kernel receive、application read/decode 和 endpoint playback；PCAP 只能证明采集点可见。
- 以上是具体实现/故障类型的公开线索，不说明任何一种问题的行业发生比例。

### 7.4 VoIPmonitor 与 HOMER 的使用边界

VoIPmonitor 的排障资料提示：逻辑 bond/bridge 与物理接口的选择、SPAN ingress/egress 是否完整、VLAN、snaplen、sensor ID、网卡 offload、接口 drops、内部 packet buffer 饱和和抓包顺序/镜像重排会影响媒体统计与故障判断。例如 SIP 包在 capture/PCAP 视图可见，但 sensor ID 缺失时可能无法进入 CDR/Call Flow；RTP 单向可见也可能是 SPAN 只镜像一个方向。因此诊断顺序必须先做 capture quality 和 sensor/ingest integrity，再判 SIP/RTP；不能先将 capture gap 认定成网络丢包。

HOMER 11 的 HEP ingest/query 已有独立 synthetic runtime 对照。HOMER 作为 HEP 接入、存储和多观察点查询参考，不是 NetParse 的 raw-PCAP frame/offset decoder；RTP 包级 sequence/SSRC 统计仍由原始 PCAP 解析链路负责。

### 7.5 研究证据转化

本次增量实际落为以下设计/测试约束，而不是新增长协议数量：
1. TCP/SIP framing 不以 PSH 判定完整 SIP 消息；测试一个 TCP stream 含多条 SIP message。
2. IP fragment 事实层先于 UDP/TCP/SCTP/SIP 上层；D2.2 暂不做 fragment reassembly。
3. RTP/RTCP 按 m-line/MID、方向、SSRC 和 epoch 分开统计。
4. 抓包观察、内核接收、应用消费、端点播放明确分层。
5. 工具版本固定并记录 release/tag/commit/hash；公开 issue 只作为 case evidence，不做市场频率推断。

**公开来源：**
- sngrep 1.10.0 commit: https://github.com/irontec/sngrep/commit/3b5a62b27b1851784a9bd8d358828164f46d1793
- sngrep TODO: https://github.com/irontec/sngrep/blob/master/TODO
- sngrep issue #466: https://github.com/irontec/sngrep/issues/466
- sngrep issue #499: https://github.com/irontec/sngrep/issues/499
- sngrep issue #510: https://github.com/irontec/sngrep/issues/510
- SIPp v3.8.0: https://github.com/SIPp/sipp/releases/tag/v3.8.0
- Asterisk issues: https://github.com/asterisk/asterisk/issues/1847 ; https://github.com/asterisk/asterisk/issues/1940 ; https://github.com/asterisk/asterisk/issues/2065
- VoIPmonitor capture troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
