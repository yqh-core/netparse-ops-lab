# 有线调度通信运维：2026-12-14 开源社区与工具版本研究增补

**访问日期：** 2026-12-14  
**用途：** 将最新上游 release 和具体 GitHub 问题转化为可测试的产品要求。  
**证据边界：** issue 是单个用户/开发者报告时记为 C 级；正式 release、维护者说明或厂商运维文档可支持能力/流程判断，但不代表目标现场故障率。不得把历史问题描述成当前版本缺陷。

## 1. 新增社区问题样本

| 项目 / 来源 | 日期与状态 | 原始信号 | NetParse 的回归/设计动作 | 证据等级 |
|---|---|---|---|---|
| [sngrep #466](https://github.com/irontec/sngrep/issues/466) | 2023-12-07；查询时 OPEN | 用户报告 TCP stream 内有多条 SIP 消息，旧版呼叫视图只处理首条 | 对同一 stream 多消息、消息头/体跨 segment、Content-Length、截断和 stream gap 做 framing 正反例；不以 PSH/segment 断消息 | C |
| [heplify #357](https://github.com/sipcapture/heplify/issues/357) | 2026-08-14 创建；2026-09-04 CLOSED | 同一 TCP reassembly callback 中多个 Reassembly entries 的 Seen 时间不同；实现把所有消息继承第一条时间，误差可达数十毫秒至约秒级 | 对重组后的每条 SIP message 保留来源 frame 与 timestamp evidence；不能只给 stream/batch 一个统一时间。问题已关闭，不代表 heplify 当前仍有此缺陷 | C（带并行采集案例） |
| [VoIPmonitor #117](https://github.com/voipmonitor/sniffer/issues/117) | 2025-01-29 创建；查询时 OPEN | 高负载 SBC 场景的 VoIPmonitor CDR/录音质量很差，但报告者称实际通话正常，怀疑传感器处理延迟/漏处理 | 分离现场网络 RTP 质量、capture NIC/RX drops、sensor processing lag、后端写入延迟与播放工具结果；没有接口计数器/对端证据时不声称线路丢包 | C |
| [VoIPmonitor #123](https://github.com/voipmonitor/sniffer/issues/123) | 2025-04-21 创建；查询时 OPEN | B-leg 100 Trying 比携带关联标识的 INVITE 更早到达，导致按首条消息创建会话时错误分配 call file | 关联对象允许乱序增量补全；用 branch/tag/事务/显式关联标识和有效范围，不将 first-seen packet 作为最终身份 | C |
| [PcapPlusPlus #1979](https://github.com/seladb/PcapPlusPlus/issues/1979) | 2025-09-29 创建；2025-12-03 更新；查询时 OPEN | 用户报告 FIN/RST 后收到的数据帧被忽略，长文件传输中部分 stream 出现 missing bytes | 将 FIN/RST 后迟到数据、关闭状态、缺口、流完整度和 tuple reuse 作为 TCP 负例/边界测试；不照搬其他库的关闭策略 | C |

### 1.1 不应被误读的结论

- 上述 issue 不说明 sngrep、heplify、VoIPmonitor 或 PcapPlusPlus 的最新 release 一定仍存在同样问题。
- heplify #357 已关闭；它最重要的学习点是时间证据不能在批量重组时被压平。
- VoIPmonitor #117 是单一用户的分析结果与实际体验不一致报告，不是统计学证明。
- VoIPmonitor #123 说明乱序到达是工程上必须容忍的边界，不证明某一产品普遍错误。
- PcapPlusPlus #1979 是单一数据路径报告，不足以成为 NetParse TCP 规则，更不能证明当前 NetParse 实现存在相同缺陷。
- 所有新信号只能成为测试候选；只有在本项目代码/测试确认仍有缺口时，才新开工作包。

## 2. 上游工具版本核验

| 工具 | 本轮观察到的版本与发布日期 | 功能/风险信号 | NetParse 采用决策 |
|---|---|---|---|
| Wireshark/TShark | 5.0.0，2026-12-02；5.0.1 官方路线图暂列 2026-12-16 | 固定 dissector/field/value/offset oracle | 继续固定 5.0.0；5.0.1 正式发布后另做 release diff、golden parity、资源与安装验证，再决定升级 |
| sngrep | v1.10.0，2026-11-25 | negotiated codec、Media Inspector、SIP-free RTP inspection、HEP3 TCP listener 等 | 用于 SIP/媒体工作流对照；不复制其完整 UI/代码 |
| HOMER | 11.0.391，2026-12-11 | 官方标记为 security release；涉及 HEP/HTTP ingest、login/session、SIPREC receiver 和 raw SQL 权限；默认 raw SQL 改为管理员权限，查询/请求/内存边界也变化 | 部署前隔离升级，验证 role/SQL/token、dashboard、HEP ingest/query、数据兼容、资源和隐私；旧 11.0.367 只能作为历史测试基线 |
| heplify | v2.1.2，2026-11-25 | HEP capture agent/forwarder 的发布维护与构建基线 | 定位为可选采集/转发，不当作离线 PCAP parser；评估 AGPL-3.0 及部署义务 |
| SIPp | v3.7.9（官方 Release 页面当前列为 latest；2026-09-30） | SIP 场景生成与 RTP/PCAP playback 工具；3.7.9 是 3.7.8 的回归修复版，Release 说明后续变更将进入 3.8.0 | 合成 REGISTER、呼叫、early media、PRACK、ACK、BYE、re-INVITE、hold/fork/乱序语料的发生器，不是解析器；不把未出现的 v3.8.0 标签写成已发布 |
| Arkime | v6.9.3，2026-12-10（stable）；v7.0.0-rc2 为 pre-release | 大规模 PCAP session、index、retention 和 viewer 工作流 | 只借鉴存储/检索/PCAP finalization 运维边界；轻量本地工具不改成 Arkime 类数据湖，RC 不作生产基准 |
| Zeek | v9.0.1（官方 Releases 页面当前列为 latest；2026-10-26） | 版本维护与 CaptureLoss 脚本可借鉴；capture gap 不直接定位物理链路 | 借鉴 capture-loss 语义与安全维护方式；当前不建设 IDS/完整 Zeek runtime；未核实的 v9.0.2 不作为已发布版本 |
| PcapPlusPlus | v26.07，2026-07-23 | 跨平台 packet-processing library 候选 | 只有现有 packet/fragment/reassembly 存在可复现缺口时才评估；先审许可证、维护、安全、性能和分发，不默认新增依赖 |

## 3. 对当前产品的实际改动建议

### P0：证据链必须保留时间和来源

1. TCP 重组后的 SIP 消息必须能回溯其字节来自哪些 segment/frame，消息时间不得无条件继承 stream 首段时间。
2. SIP transaction/Dialog/lifecycle 允许乱序到达后补全，但每一步必须保留 observed timestamp、frame order、clock basis 的区别。
3. FIN/RST 后的包按当前 TCP connection generation 与 sequence-space 语义处理；late data、retransmission、overlap、truncation 和 EOF 不能被压成同一种“连接关闭”。
4. 工具展示的媒体质量必须分开呈现：网络侧 RTP observation、捕获卡/接口 drop、sensor processing lag、HEP/backend/query、endpoint playback。证据不齐时输出 incomplete/unknown。

### P1：把成熟工具的经验变成小而稳定的场景语料

- TCP SIP：一段 stream 多条 SIP message、header/body 跨 segment、乱序到达、重传、gap、overlap、Content-Length 缺失/冲突、EOF 截断。
- 时间和关联：多个 reassembly entries 不同 timestamp、100 Trying 先于 INVITE、同 Call-ID 不同 fork/重复使用、B2BUA A/B leg 延迟关联。
- TCP 关闭：FIN 后迟到数据、FIN/RST 竞态、RST 后数据、tuple reuse、半关闭、抓包结束但无 FIN/RST。
- 采集/分析器：SPAN 单向、VLAN 丢失、snaplen 截断、RX drop 未记录/非零、sensor backlog、HEP ingest/backpressure、storage/query latency。
- 媒体：RTP 单向可见、合法 hold/inactive/静默、SDP direction/PT/endpoint mismatch、re-INVITE epoch、RTCP reporter 与 report target 不唯一。

每份公开语料只存合成包或脱敏索引；绝不提交原始用户 PCAP、Digest/社区字符串、号码、私网身份或语音 payload。

## 4. 可复核来源

- Wireshark 5.0.0 release: https://www.wireshark.org/news/20261202.html
- Wireshark release roadmap: https://wiki.wireshark.org/Development/Roadmap
- sngrep v1.10.0: https://github.com/irontec/sngrep/releases/tag/v1.10.0
- HOMER 11.0.391: https://github.com/sipcapture/homer/releases/tag/11.0.391
- heplify 2.1.2: https://github.com/sipcapture/heplify/releases/tag/2.1.2
- SIPp v3.7.9 (official latest at review): https://github.com/SIPp/sipp/releases/tag/v3.7.9
- Arkime 6.9.3: https://github.com/arkime/arkime/releases/tag/v6.9.3
- Zeek v9.0.1 (official latest at review): https://github.com/zeek/zeek/releases/tag/v9.0.1
- PcapPlusPlus v26.07: https://github.com/seladb/PcapPlusPlus/releases/tag/v26.07
- VoIPmonitor Sniffer troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting

访问日期：2026-12-14。以上链接为上游 release/项目文档和单个 issue 记录；如版本继续变化，以新会话 live release 页面复核为准。


## 5. 版本登记纠正（2026-12-14 再核验）

本轮复核正式 Release 页面后，纠正本文件早先的两项版本登记：
- **SIPp**：官方 Release 列表当前显示 v3.7.9 为 Latest，发布日期为 2026-09-30；其说明称 3.7.8 后的其它变更将进入 3.8.0。因此原登记的“v3.8.0 已于 2026-10-13 发布”没有官方 Release 标签支持，应以 v3.7.9 作为可验证基线。
- **Zeek**：官方 Release 页面当前显示 v9.0.1 为 Latest，发布日期为 2026-10-26；本轮没有找到 v9.0.2 的正式 Release 记录。因此删除“v9.0.2 已发布”的断言。
- **HOMER**：已直接打开 11.0.391 页面核实发布日期 2026-12-11，且官方称其为 security release；其权限默认值、HEP/HTTP 输入边界和资源约束需在隔离环境验证。
- **Arkime**：主线 CHANGELOG 明确列出 6.9.3（2026-12-10）；同一页面的 6.9.4 条目标注为未来占位日期，不把它误当成当前稳定版。
- **heplify**：2.1.2 容器镜像当前可见，作为 HEP agent/forwarder 的能力观察；本次不以容器发布时间替代 Git tag 发布日期。

上述更正只修正工具版本登记，不改变“只选成熟工具的职责与测试思路，不整包复制、不盲目增加运行时依赖”的技术决策。
