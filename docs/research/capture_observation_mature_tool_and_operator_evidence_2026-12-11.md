# D2.3 CaptureObservation 成熟工具与现场运维证据调研

**更新日期：** 2026-12-11  
**范围：** PCAP/PCAPNG 采集质量与覆盖度  
**用途：** 为 D2.3 数据合同和排障提示提供依据；不是行业故障率或市场份额报告。

## 1. 结论摘要

公开运维资料反复指出的采集问题包括接口选错、SPAN/TAP 未覆盖两个方向、VLAN 未保留、snaplen 截断、capture filter 排除目标流量、NIC/kernel drop、packet buffer 饱和、bond/bridge/offload 引起的观测差异。它们是明确记录的故障类别和检查方法，但不能由此推算有线调度行业的发生率。

NetParse 应先把“这份抓包能证明什么”做成有来源、可追溯、不夸大结论的观察层，再对 SIP/SDP/RTP 根因做出判断。

## 2. 标准与官方工具语义（E1）

### 2.1 PCAPNG Internet-Draft

截至 2026-12-11，IETF Datatracker 最新可见的是 draft-ietf-opsawg-pcapng-06，更新时间为 2026-09-19，状态为 Active Internet-Draft / WG Document，目标为 Informational；它不是已发布 RFC。

它描述的字段为 D2.3 提供重要依据：
- Interface Description Block：LinkType、SnapLen、if_name、if_description、if_filter、if_os、if_hardware、if_tsresol、if_tsoffset；
- Enhanced Packet Block：epb_flags、epb_dropcount；
- Interface Statistics Block：ifrecv、ifdrop、filteraccept、osdrop、usrdeliv 等接口统计；
- packet direction flags：EPB flags 可表达 inbound/outbound/unknown；
- Simple Packet Block：没有 packet timestamp；
- interface_id 属于当前 Section scope，跨多个 Section 时必须附带 section namespace。

ISB 允许多次记录同一接口的带时间统计快照，应保留每次来源/时间，不能简单累加。EPB dropcount 是同接口当前包与前一包之间的计数，与 ISB 累计数口径不同。timestamp resolution/offset 不等于 sensor clock accuracy 或跨 sensor synchronization。Draft 后续可能变化，必须锁定版本和字段 mapping，不宣称最终 RFC compliance。

参考：IETF Datatracker，https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/

### 2.2 Wireshark dumpcap

Wireshark 官方 dumpcap 手册说明默认输出 PCAPNG、支持多接口采集，并支持 capture filter（-f）和 snapshot length（-s）。snaplen 控制保存的每包字节数；接口配置和过滤会直接影响最终文件的可观察范围。

工程结论：应解析文件实际携带的 IDB/EPB/ISB 元数据；未保存的采集 filter、接口描述和 live drop counters 必须显示未知，不可根据文件内容猜测。

参考：https://www.wireshark.org/docs/man-pages/dumpcap.html

### 2.3 libpcap pcap_stats

libpcap 官方 pcap_stats(3pcap) 指出 pcap_stats 是从 live capture 开始到查询时的统计接口，普通 savefile 不保存这些统计。ps_recv、ps_drop、ps_ifdrop 分别涉及收到的 packet、OS buffer drop、NIC/interface driver drop；各平台统计语义并不完全一致。

因此：
- 离线 PCAP 没有 drop counters 不等于零丢包；
- 明确的 0 与 not_recorded/not_supplied 必须分开；
- OS drop、NIC drop、SPAN/TAP loss、应用 buffer loss 是不同观测层。

参考：https://github.com/the-tcpdump-group/libpcap/blob/master/pcap_stats.3pcap

## 3. 公开运维问题线索（E2）

VoIPmonitor Sniffer 官方 troubleshooting 文档建议，在 SIP/RTP 单向媒体或无音问题中先确认采集接口确实看到流量，再检查：
- SPAN 是否镜像正确接口/VLAN 和两个方向 ingress/egress；
- 是否选错物理接口、bond/bridge/逻辑接口或观察点；
- snaplen 是否截断较长 SIP 消息；
- NIC/driver RX errors/drops 与 promiscuous mode；
- capture software packet buffer 是否饱和；
- checksum offload、packet reordering 等主机侧观测因素；
- 对照 SDP 协商媒体端口与实际 RTP tuple。

这类文档提供的是故障现象与检查点，不代表所有问题都由抓包配置造成，更不能用来定量行业故障率。

参考：https://www.voipmonitor.org/doc/Sniffer_troubleshooting

## 4. 成熟项目职责分工

| 项目 | 吸收的能力 | 不做的事情 |
|---|---|---|
| Wireshark/TShark/dumpcap | LinkType、PCAPNG、字段/偏移和采集参数 oracle | 不自动作为业务根因真值 |
| libpcap/Npcap | live capture 与 interface statistics 语义 | 不假设 savefile 保存了 live counters |
| VoIPmonitor | SIP CDR、媒体腿、RTP/RTCP 和捕获质量流程 | 不克隆商业数据库、GUI 与全功能平台 |
| sngrep | SIP ladder、transaction/Dialog 展示 | 不当作底层 capture quality / media quality 唯一真值 |
| HOMER + heplify | HEP ingest/query、sensor/source 组织 | HOMER 不是 raw-PCAP parser |
| SIPp | REGISTER/auth/100/180/183/PRACK/fork/re-INVITE/BYE 确定性流量生成 | SIPp 不是 decoder |
| PcapPlusPlus / GoPacket / Zeek / Arkime | reader、flow、index、resource/lifecycle 源码和测试参考 | 未完成 license、API、platform、privacy、resource 审查前不引入运行时依赖 |

同仓库此前的源码/运行审计继续有效：
- docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md
- docs/research/wired_dispatch_ops_tool_and_failure_evidence_2026-12-11.md
- docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md
- docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md

## 5. D2.3 架构决策

1. Capture-level、Interface-level、External acquisition metadata 分层；每个值有来源和 availability。
2. interface identity = (section_index, interface_id)，不混用 SLL2 kernel interface index 与 PCAPNG interface_id。
3. timestamp resolution、timestamp offset、sensor clock accuracy、sensor offset 分开；多 sensor 同步归 D2.4。
4. direction 来自 PCAPNG EPB flags / SLL/SLL2 packet type / user topology，不从 IP src/dst 推 ingress/egress。
5. drop counters 区分 NIC / kernel / packet buffer / SPAN/TAP / PCAPNG ISB / EPB interval；缺失就是 unknown。
6. 首屏只展示文件、接口、时间、方向、截断/drop 和证据限制；所有详细 TLV 和 snapshot 放专家视图。
7. 不用未经现场校准的完整度百分比/丢包阈值；只有用户给目标窗口、端点、接口时，评估这些目标的覆盖。
8. D2.3 不增加 SIP/RTP parser；先把采集可信度做成协议诊断的必经前置输入。

## 6. 证据等级与实施门槛

- E1 标准/官方工具文档：字段和统计含义；
- E2 上游 issue、运维论坛和官方 troubleshooting：真实症状线索，不是故障频率；
- E3 synthetic corpus/tool oracle：当前实现语义符合性；
- E4 授权脱敏现场 PCAP + collector/device evidence：现场确认；
- E5 生产部署、故障闭环和回归记录：生产验证。

GitHub stars、issue 数、论坛帖子数和 synthetic case 数不能替代市场规模或现场发生率数据。D1-A 现场 parity 继续 BLOCKED；D1-C production decoder 继续 NOT_SELECTED；12 条 active KB 规则继续 synthetic-only。

## 7. 先行验收项目

- classic PCAP snaplen/version/time precision；
- PCAPNG IDB name/description/filter/tsresol/tsoffset；
- EPB direction flags/dropcount；
- ISB timestamped snapshots and counters；
- SPB no timestamp；
- multiple Section interface_id reuse；
- explicit drop=0 vs missing counters；
- captured_len/original_len truncation；
- timestamp duplicate/backward and mixed precision;
- API compatibility, streaming memory, report size and TCP A/B.

本轮只冻结架构和数据合同；代码首切片待 D2.3 计划 PR 通过门禁后再实施。

## 8. PR #66 源码审查增补

PR #66 当前 exact HEAD 为 `6c113f04a048e8f91535e15e7f838952ca60f470`。两项阻塞必须在合并前关闭：

1. SPB 的 `timestamp_available=False` 只保留在 CapturePacket；ParsedPacket / PacketSessionFact 未继承，TCP/SIP/SDP/RTP 时间逻辑仍可能把 0.0 当真实 epoch timestamp。需要端到端传播 availability，并禁止 untimed packet 参与有效时间排序、RTT、duration、SDP active window 与媒体时间关联。
2. TCP session 只按 4-tuple 分组；SIP transaction/Dialog/SDP/RTP 关联缺少 PCAPNG `(section_index, interface_id)` scope。多接口/多 Section 重复观察可能被误认为重传、单向流或同一通话。要求隔离 scope，或明确仅支持 per-interface views 并禁止跨 scope 肯定结论。

其他限制：CaptureObservationBuilder 在 link decode 前执行，尚未读取 SLL/SLL2 cooked packet type；当前 direction summary 不能宣称覆盖 SLL/SLL2。需要增加 Section/interface ID 重用、重复 ISB、明确 0 vs missing、mixed resolution 与多接口回归。详细审查意见已记录在 PR #66 discussion comment 7616334023。

CI last checked：Project Integrity #48755523463 SUCCESS；Parser CI #48755523612 中 Python 3.10–3.13 与 TShark 5.0.0 jobs SUCCESS，TCP 10 MiB/high-cardinality job仍 IN_PROGRESS。门禁完整状态以 GitHub 实时记录为准。

## 9. PCAPNG observation scope 与关联误判补充

PCAPNG interface ID 受 Section 作用域限制，不能作为 capture-wide interface identity。即使两个 interface 有相同 LinkType、tuple 或 Call-ID，也不能仅凭这些字段证明它们属于同一端到端对话。

NetParse 的 scope key 至少为 (capture_id, section_index, interface_id)。TCP retransmission/sequence tracking、SIP transaction/Dialog、SDP media contract、RTP flow 和 RTCP report 都需要保留 scope。跨 scope 只允许通过显式 topology/correlation edge 建立关系，默认保留多个 observation。

公开工具中存在多观察点汇聚功能，不意味着原始帧有可直接合并的接口身份和同步时钟。NetParse 必须将 observation provenance 与业务关联置信度分开呈现。