# 有线调度通信运维：2026-12-15 开源社区与运营故障域研究增补

**访问日期：** 2026-12-15  
**目标：** 将真实社区问题转成可验证的回归候选与产品工作流，不复制成熟平台。  
**证据边界：** GitHub issue、论坛帖子和 operator anecdote 是定性线索（通常 C 级）；不是市场份额、故障发生率，也不证明目标调度现场的根因。Issue 的 open/closed 状态是本次查询时观察到的状态，不能据此断言最新 release 仍存在相同缺陷。

## 1. 新增上游问题样本

| 项目 / 来源 | 日期与状态（本轮查询） | 报告信号 | 对 NetParse 的测试/设计动作 | 证据等级 |
|---|---|---|---|---|
| HOMER [#1162](https://github.com/sipcapture/homer/issues/1162) | 2026-12-14 创建；OPEN | HOMER 11.0.391 clean stop 后 settings DuckDB WAL 据报未 checkpoint；重启时 WAL replay 导致启动失败/重启循环 | 报告数据库/结果仓库生命周期与协议事实分离；未来本地 report-store 需要 clean shutdown、WAL recovery、restart fault-injection | C |
| HOMER [#1160](https://github.com/sipcapture/homer/issues/1160) | 2026-12-12 创建，12-14 更新；OPEN | 11.0.367 升级到 11.0.391 后，混合旧/新 writer schema 的 DuckLake partition 在 compaction 阶段据报触发 schema mismatch panic | 升级/版本兼容、writer/schema migration、compaction 故障应归入 storage_or_query，不应标成 SIP/网络故障 | C |
| heplify [#422](https://github.com/sipcapture/heplify/issues/422) | 2026-12-02 创建，12-03 更新；OPEN | heplify 2.1.2 SIPRTCP BPF 据报丢失 RTCP header 条件，宽 UDP port range 被送入 user space；报告者称 CPU 增长约 7–9 倍且 RTCP-fail 计数上升 | 测试 BPF/filter 展开结果、filter 是否实际生效、RTP 被误送 RTCP parser、捕获 CPU 与 parser failure 分离；parser reject 不是线路故障 | C |
| heplify [#411](https://github.com/sipcapture/heplify/issues/411) | 2026-11-12 创建，11-25 CLOSED | 特定版本下 UDP SIP fragments 据报未被 defragment/forward | 把 IP fragment visibility/reassembly 状态放在 L2/L3 与 SIP decoder 之前；未重组时输出 incomplete，不把上层消息缺失归为 SIP 服务异常 | C |
| VoIPmonitor [#142](https://github.com/voipmonitor/sniffer/issues/142) | 2026-11-03 创建，11-03 更新；OPEN | Oracle SBC IPFIX SIP-over-UDP variable-length field 据报把 UDP checksum 当作 SIP message length，截短 SIP record，而原始 PCAP frame 完整 | 同时保留 raw-frame length、exporter record length、decoded SIP length 来源；对可变长字段、checksum 与 payload length 混淆做正反例 | C |
| VoIPmonitor [#143](https://github.com/voipmonitor/sniffer/issues/143) | 2026-11-17 创建；OPEN | 某 query-cache/transaction 配置下 REGISTER SQL batch 重试 duplicate key，导致 store queue 持续增长 | 未来若接外部 store telemetry，分别显示 ingest/queue/write/retry 状态；DB queue 堵塞不等于 REGISTER 被网络拒绝 | C |
| VoIPmonitor [#117](https://github.com/voipmonitor/sniffer/issues/117) | 2025-01-29 创建；本轮查询 OPEN | 高负载 SBC 场景的 CDR/录音质量显示差，但报告者称实际通话正常，怀疑 sensor processing/drop/backlog | 区分网络 RTP observation、NIC RX drop、sensor processing lag、backend 写入和 playback；无独立证据不指认链路丢包 | C |
| PcapPlusPlus [#1979](https://github.com/seladb/PcapPlusPlus/issues/1979) | 2025-09-29 创建，2025-12-03 更新；OPEN | TcpReassembly 路径据报忽略 FIN/RST 后数据，在少量长传输中留下 missing bytes | 保留 late data、FIN/RST、half-close、generation/tuple reuse 和 stream completeness 回归；不照搬另一库关闭语义 | C |
| sngrep [#466](https://github.com/irontec/sngrep/issues/466) | 2023-12-07 创建；OPEN | 一条 TCP stream 包含多条 SIP message，旧版 call view 据报只处理第一条 | SIP framing 必须基于 TCP stream 与 Content-Length；不能以 Ethernet/IP/TCP packet、PSH 或 segment 作为 SIP message 边界 | C |

### 1.1 社区信号归纳

这些样本指向的共同风险，不是简单的“协议 parser 错误”，而是**故障发生在不同处理阶段**：

1. 网络路径或对端服务本身异常；
2. 采集器过滤、分片可见性、网卡 drop、时间戳或方向元数据不完整；
3. 解码、重组、导出或归一化处理错误；
4. HEP/queue/writer/storage/query 后端延迟、重试或恢复失败；
5. GUI / CDR / playback 对数据的展示与原始证据不一致。

因此工具必须把“抓包中看到什么”和“数据处理链条是否可信”分开；不能仅凭最终结果缺失，向上游协议或线路归责。

## 2. 运维工作流与轻量产品需求信号

| 社区讨论 | 时间 | 用户关注点 | 产品方向 |
|---|---|---|---|
| [Local VoIP/network toolbox](https://www.reddit.com/r/VOIP/comments/1tgr2q1/built_a_small_voipnetwork_troubleshooting_toolbox/) | 2026-05-18 | DNS/SIP DNS、RTP/PCAP、call flow、ping/MTR/port checks 放在一个轻量 NOC toolbox | 常见检查入口集中、步骤短；不需要重型平台才能定位单次通话 |
| [Browser-first SIP PCAP analyzer](https://www.reddit.com/r/VOIP/comments/1tffn99/looking_for_pcaps_and_testers_for_a_sip_pcap/) | 2026-05-17 | 单次呼叫 PCAP 快速分析、问题提示、local/client-side privacy、脱敏语料分享 | 默认本地处理、隐私先行；一页给出单次呼叫的简明结论 |
| [Hands-on VoIP engineer workflow](https://www.reddit.com/r/VOIP/comments/1wcmtgl/question_for_the_hands_on_voip_engineers_and/) | 2026-09-10 至 09-24 | REGISTER、呼叫建立/进展/释放、codec、RTP/RTCP，结合设备和 carrier/SBC 日志 | 业务生命周期为主入口，PCAP 是证据之一；可选导入授权日志但不假装 PCAP 单独能证明所有原因 |
| [Wireshark VoIP profiles and cheat sheets](https://www.reddit.com/r/VOIP/comments/1whua28/voip_engineers_and_techs_who_use_wireshark/) | 2026-09-16 | 专用 VoIP profile / filters / fields 降低重复配置成本 | 提供常见 SIP/SDP/RTP 视图和可复制过滤条件，专家细节按需展开 |
| [Wireshark VoIP profile/cheat sheet sharing](https://www.reddit.com/r/VOIP/comments/1t6arey/voip_profiles_and_a_couple_of_cheat/) | 2026-05-07 | 工程师分享常用 profile 与过滤规则 | 建立短小、可学习的术语/过滤知识，不堆长篇协议教材 |

Reddit 讨论只是公开用户经验和功能偏好线索，不是统计样本。当前结论是：普通运维人员更需要“快速定位业务阶段、证据是否完整、下一步检查什么”，而不是默认展开所有包字段。

## 3. 成熟工具职责边界

| 工具 | 继续借鉴的成熟能力 | NetParse 的边界 |
|---|---|---|
| Wireshark/TShark 5.0.0 | 字段/值/offset oracle、LinkType/PCAPNG、过滤/采集元信息、JSON 交换 | 继续固定版本用于 CI 对照；不复制 dissector 全家桶，不把 TShark 作为必需 runtime |
| sngrep 1.10.0 | SIP 呼叫列表/ladder、Media Inspector、codec 视图 | 不复制完整 SIP 终端 UI；NetParse 以业务生命周期和故障解释为主 |
| heplify 2.1.2 | capture agent、filter、HEP forwarder、采集统计 | 作为可选外部采集器；不当离线 PCAP parser，也不把 HEP count 当 raw packet count |
| HOMER 11.0.391 | HEP ingest、decode/writer/backend/query 分层和运行态指标 | 不复制 HEP 数据湖/查询后端；生产接入前需独立验证其安全升级、迁移、资源与恢复风险 |
| VoIPmonitor | SPAN/TAP、NIC RX/drop、capture profile、队列和媒体质量观察 | 不复制 CDR/录音/MOS 平台；quality mismatch 不可自动归责网络 |
| PcapPlusPlus 26.07 | packet processing 和 reassembly 边界测试 | 只有当前实现存在可复现缺口才做独立 POC；先审许可证、平台、安全、资源、回退 |
| Arkime 6.9.3 | PCAP file finalization、磁盘写入失败、索引/存储生命周期 | 不把轻量工具扩成 Arkime 类大规模数据湖 |

HOMER HEP ingest benchmark 显示，UDP socket receive buffer、突发模式、worker scheduling、decoder allocations 与 writer throughput 可以分别形成 ingest bottleneck；TCP 接收的 backpressure 与 UDP drop 语义不同，不能用单一“包丢失”指标替代：https://sipcapture.github.io/homer/HEP_INGEST_MPPS/

Wireshark 5.0.0 的 compact JSON / process metadata 适合作为可选证据输入和 oracle 能力，不改变固定 CI oracle 的策略：https://www.wireshark.org/news/20261202.html

Arkime 6.9.3 的文件收尾与写入错误处理经验支持将 capture/file lifecycle 纳入诊断完整度，而不是只关注 packet decoder：https://github.com/arkime/arkime/blob/main/CHANGELOG

## 4. NetParse 故障归因模型建议

本项目保持 L0–L6 与“业务流程入口 + 协议精细入口”双入口，Finding 继续引用原始 EvidenceRef。新增故障域建议作为**可选归因字段**评估，不替代现有 Severity、Confidence、Completeness，也不在没有证据时强行选域。

| 候选故障域 | 何时可用 | 不允许的推断 |
|---|---|---|
| network_path | 抓包事实、方向/连续性和适当独立观察点支持路径/承载问题 | 单点未见报文不等于网络丢包或某台设备故障 |
| endpoint_or_service | SIP 明确响应、设备/服务日志或注册/业务配置证据支持端点/业务原因 | 仅因某条消息没有出现在当前 capture 就判定服务未响应 |
| capture_sensor | interface direction、BPF/filter、snaplen、NIC RX/drop、fragment visibility、timestamp 或 recorder continuity 有直接证据 | 不能把 analyzer 自己的 decode error 归责采集卡 |
| analysis_pipeline | 可复现的 framing、decoder、reassembly、export/normalization mismatch，或明确处理延迟 | 不能把一个上游历史 issue 直接映射为本项目现存缺陷 |
| storage_or_query | 可获得 queue/retry/write/index/query/restart/compaction telemetry 且能关联当前报告缺失 | PCAP 中存在消息而 UI 未显示，不足以断言数据库故障 |
| unknown | 证据不完整、冲突或无法区分上述领域 | 不允许为了“给答案”强行输出根因 |

候选契约原则：
- failure_domain 可为空/unknown；只有证据能够支持时才输出具体 domain。
- domain 归因需要自己的 EvidenceRef 和 OBSERVED / DERIVED / HYPOTHESIS 类型。
- Severity、Confidence、Capture Completeness 继续独立。
- 对跨 pipeline discrepancy，结果应允许同时显示“raw capture 有帧、某个处理阶段未产出”，而不是把它压缩成网络层告警。
- 具体字段名/版本合同需在实现前审查现有 Finding/KB schema，保持 legacy API 兼容；本文件不是已交付的数据模型。

## 5. 简化后的排障步骤

普通运维默认只需要五步：

1. 选择现象：注册失败、呼叫无法建立、无媒体/单通、媒体中断、呼叫释放异常、抓包结果与业务体验不一致。
2. 导入授权 PCAP/PCAPNG，确认采集点、接口、方向、Section、VLAN、snaplen、filter、drop/truncation 与时间戳。
3. 先看数据可信度，再看故障发生在哪个业务阶段。
4. 给出一个主要发现、证据和误判边界。
5. 给出不超过 1–3 个下一步检查；协议字段放到专家下钻。

协议层次仍按：采集可信度 → L2 链路/分片 → IPv4/IPv6/ICMP → TCP/UDP/SCTP → SIP/REGISTER/事务/Dialog → SDP revision/media section → RTP/RTCP → REGISTER-to-release 业务生命周期 → Finding/KB。只在抓到且有需求时才涉及 Diameter 等扩展协议。

## 6. 下一阶段工作包

当前 Stage 02B.1 信任锚分离已合并（PR #232，merge 5ba20af1cd3764309d93181f4366cd6860bcef7c）。**当前唯一 P0 仍是 Stage 02B RTP-stop trusted Service integration**，不能因 keyring helper 已合并就提升诊断状态。

严格顺序：
1. 02B.2：定义 host-managed Secret Manager/KMS adapter contract、issuer allowlist 和 key audit/rotation/revocation。部署平台尚未确认前不绑定某个云厂商 SDK，不将内存 keyring称生产密钥托管。
2. 02B.3：唯一 sensor/issuer 注册与 collector continuity attestation，明确 direction visibility、filter、drop/truncation、timestamp completeness、coverage interval。
3. 02B.4：可信 UTC 和 CaptureObservation 时间基准，绑定 input digest、PCAPNG Section/interface。
4. 02B.5：provider/key resolver 接入 Service，精确绑定 active Dialog/Fork、SDP revision、media section、media epoch。
5. 02B.6：Finding/NOC 输出 fail-closed；异常、歧义、过期、撤销/缺项继续 not_assessed。
6. 02B.7：正例、反例、unknown、ambiguous、revoked、expired、rotation、clock/scope mismatch、drop/truncation、资源/隐私集成验收。

02B 收口后再实施 **D2.5-B1 failure-domain-aware Finding/KB**：
- 先审查当前 21 条 KB 的重复项、误报条件和证据质量，不直接增加 active 规则。
- 为上表各域建立 synthetic regression fixture：filter over-selection/RTCP false positives、UDP SIP fragments、IPFIX record length mismatch、HEP/store queue backlog、WAL/compaction restart recovery、FIN/RST late data、multi-message SIP stream。
- 将其作为分析器测试候选，而不是把历史项目 issue 当作 NetParse 现存 bug。
- 继续用固定 TShark 5.0.0 做字段/值/offset oracle；sngrep/VoIPmonitor/HOMER/Arkime 只按其职责做语义或流程对照。
- 无 authorized field PCAP 不升级 field-confirmed 状态；D1-A 继续 BLOCKED，D1-C production decoder 继续 NOT_SELECTED。

## 7. 成熟度和生产风险

- 当前产品 v0.3.1 local Preview，不是生产版本。
- KB v1.8.0：21 条（13 active / 8 planned），active synthetic-only；field-confirmed=0、production-verified=0。
- RTP-stop 仍 not_assessed，02B.2–02B.7 未完成。
- D1-A 授权现场 PCAP frame/field/value/offset parity 仍 BLOCKED；D1-C decoder/distribution ADR 未作生产选择。
- 不能把单观察点 packet absence、sensor processing delay、HEP queue backlog 或 database query failure 混同为线路根因。
- 不向公开仓库提交 raw PCAP、账号/凭据、私网身份、电话号码、社区串或语音 payload。

## 8. 本轮研究来源

- HOMER #1162: https://github.com/sipcapture/homer/issues/1162
- HOMER #1160: https://github.com/sipcapture/homer/issues/1160
- heplify #422: https://github.com/sipcapture/heplify/issues/422
- heplify #411: https://github.com/sipcapture/heplify/issues/411
- VoIPmonitor #142: https://github.com/voipmonitor/sniffer/issues/142
- VoIPmonitor #143: https://github.com/voipmonitor/sniffer/issues/143
- VoIPmonitor #117: https://github.com/voipmonitor/sniffer/issues/117
- PcapPlusPlus #1979: https://github.com/seladb/PcapPlusPlus/issues/1979
- sngrep #466: https://github.com/irontec/sngrep/issues/466
- Reddit local VoIP toolbox: https://www.reddit.com/r/VOIP/comments/1tgr2q1/built_a_small_voipnetwork_troubleshooting_toolbox/
- Reddit browser-first SIP PCAP analyzer: https://www.reddit.com/r/VOIP/comments/1tffn99/looking_for_pcaps_and_testers_for_a_sip_pcap/
- Reddit operator workflows: https://www.reddit.com/r/VOIP/comments/1wcmtgl/question_for_the_hands_on_voip_engineers_and/
- Reddit Wireshark VoIP profiles: https://www.reddit.com/r/VOIP/comments/1whua28/voip_engineers_and_techs_who_use_wireshark/
- HOMER HEP ingest benchmark: https://sipcapture.github.io/homer/HEP_INGEST_MPPS/
- Wireshark 5.0.0: https://www.wireshark.org/news/20261202.html
- Arkime changelog: https://github.com/arkime/arkime/blob/main/CHANGELOG

研究于 2026-12-15 访问。状态与 release 以新会话 live upstream 页面复核为准。
