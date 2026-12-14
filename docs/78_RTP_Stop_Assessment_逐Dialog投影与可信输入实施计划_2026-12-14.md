# 78 · RTP 可见性评估闭环与有线调度排障路线

更新：2026-12-14。承接 docs/77。PR #222 已合并；当前 PR #224 已完成 Stage 02A 签名信任记录验证并合并至 main，merge SHA `8e9a70b2c6b526de212b68c6b30db7f38bacbf3f`。Exact-head Parser CI 49301229386 和 Project Integrity 49301229398 SUCCESS；main post-merge Parser CI 49303022279 和 Project Integrity 49303806549 均 SUCCESS；PR #226 最终状态同步合并后 main 为 96e5a77da822188fe6e09142a1fe2c7763cd7cb2；main Parser CI 49303022279 和 Project Integrity 49304624117 均 SUCCESS。

## 1. 产品方向

NetParse 的竞争力不是协议清单最长，而是把采集质量、协议事实、业务状态、证据链和可执行建议串为短工作流。默认供一般运维人员使用：现象、影响、可信度、证据帧和最多 1–3 项下一步；专家才下钻字段、偏移、字节流与标准。

产品状态仍为 v0.3.1 local Preview。知识库 v1.8.0 有 21 条（13 active / 8 planned），active 为 synthetic-only，field-confirmed=0、production-verified=0。没有授权现场样本，不得声称现场验证或故障率统计。

## 2. 总体架构 L0–L6 和双入口

| 层 | 职责 | 业务人员首先看到 |
|---|---|---|
| L0 采集可信度 | PCAP/PCAPNG、Section/interface/sensor、方向、时间戳、snaplen、caplen/wirelen、filter、drop、truncation、provenance | 抓包能否支持结论 |
| L1 链路 | Ethernet/VLAN/MAC/ARP、SPAN/TAP、bond/LAG、端口计数器 | 报文是否到达观察接口 |
| L2 网络 | IPv4/IPv6、ICMP、分片、MTU/PMTU、路由/NAT/ACL/QoS | 哪个观察点看见什么 |
| L3 承载 | TCP connection generation/sequence/window/reassembly；UDP datagram；SCTP association/TSN/SACK | 传输表现与边界 |
| L4 协议 | SIP/SDP/RTP/RTCP 等已实现协议 | 事务和协商是否闭合 |
| L5 业务 | REGISTER→呼叫→媒体→释放；Dialog/fork | 调度业务停在哪一段 |
| L6 诊断/知识库 | Finding、证据引用、置信度、风险、下一步与报告 | 优先核查什么 |

业务入口与专家协议入口共用解析事实和证据引用。解析器产事实，Service 做严格关联，Findings/KB 消费结果；UI 不另做协议身份关联。

## 3. 通用排障顺序

1. **采集先行**：文件完整性、Section/interface/sensor、方向覆盖、时间戳质量、filter、snaplen、截断和 drop counter。没有记录的数值保持 UNKNOWN/NOT_RECORDED，不补零。
2. **链路观察**：确认流量到达 capture interface，再检查 SPAN/TAP 双向、VLAN、接口 RX drop、ring buffer、bond/物理口、offload 和乱序。
3. **网络层**：按证据检查 ARP/VLAN/IP/ICMP/分片/MTU/PMTU/ACL/NAT/路由；无设备计数或第二观察点时不定位具体物理设备。
4. **承载层分别处理**：
   - UDP：datagram 长度、方向、间隔、分片与可见性；不使用 TCP ACK/重传语义。
   - TCP：连接代次、三次握手、seq/ack/window/MSS/options、重传/乱序/缺口/重叠、stream 重组与上层 framing；序列 gap 不直接证明物理链路丢包。
   - SCTP：association、verification tag、chunk、TSN/SACK gap、stream 与重传；不借用 TCP sequence 结论。
5. **业务状态机**：REGISTER/auth challenge/retry/grant/refresh/unregister；INVITE/100/180/183/PRACK/200/ACK/CANCEL/BYE。按 method+CSeq+transaction+完整 Dialog 两标签+fork+SDP revision 关联。
6. **SDP 媒体合同**：offer/answer、m-line/MID、direction、codec/PT、端口、hold/inactive/reject/re-INVITE。SIP 200 OK 不证明 RTP 到达。
7. **RTP/RTCP**：MediaLeg/epoch、SSRC/PT、RTP sequence/timestamp、RTCP RR 分开呈现；无端点测量不推断 MOS 或主观静音。
8. **分层采集/后端**：capture NIC、collector processing、HEP transport、backend ingest/storage、query/UI 是不同故障域。页面无数据不等于网络没发送。
9. **输出**：每条 Finding 附 evidence frame、confidence、未证明事项和 1–3 项操作检查；原始 PCAP 留在用户受控环境。

## 4. 常见问题矩阵

| 现象 | 第一轮检查 | 可以输出 | 不可直接断言 |
|---|---|---|---|
| 无 SIP / 单方向 | L0、SPAN/TAP 双向、VLAN、filter、RX drop | 指定观察点未见/采集未知 | 对端没发送/链路丢包 |
| TCP 信令卡顿 | 双向 stream、seq/ack、gap、重传、framing | stream 完整性事实 | 具体设备丢包 |
| UDP/RTP 不匹配 | SDP direction、m-line/MID、端口/PT/SSRC、scope | 匹配/未匹配事实 | 终端无声/网络根因 |
| SCTP association/gap | INIT/COOKIE、verification tag、TSN/SACK、chunk | association 与 TSN gap 证据 | 具体路由器丢包 |
| REGISTER 失败/掉线 | 401/407、auth retry、最终响应、Contact grant/expiry | 本次事务与观察到的 binding 状态 | 抓包结束等于注册过期 |
| INVITE/183 后停滞 | CSeq/transaction、100/180/183、PRACK/ACK、CANCEL/487 | 呼叫流程停滞点 | 对端设备宕机 |
| fork/释放不完整 | 两标签、branch、BYE/200 | 每个 Dialog 的状态 | 同 Call-ID 自动合并 |
| 200 OK 但媒体异常 | SDP revision、offer/answer、hold、direction | 媒体合同与 RTP 可见性 | 信令成功即媒体通畅 |
| HEP/页面无数据 | collector/sensor、HEP、ingest、storage/index、query | 中断的处理层 | 网络中没有包 |

## 5. 开源取舍

| 工具 | 借鉴能力 | NetParse 决策 |
|---|---|---|
| Wireshark/TShark 5.0.0 | 固定 oracle / Golden 字段、值、偏移；compact JSON | 保持固定版对拍，评估 compact JSON 适配器时间/内存；不重写 dissector |
| sngrep 1.10.0 | call list、negotiated codec、RTP media-only、Media Inspector、RTPengine view、HEP3 TCP listener | 对标业务导航，不复刻 ncurses，不做无证据关联 |
| VoIPmonitor | 采集接口先行；SPAN/VLAN/filter/drop/buffer/offload/乱序 | L0 capture-health 成为每条流程的前置条件 |
| HOMER 11.0.391 | HEP/HTTP/SIPREC ingest、安全与 raw SQL 权限/行数/body/cache 边界 | 可选观测后端；升级需验证权限/token/容量/兼容与回退 |
| SIPp 3.8.0 | 多 Dialog/transaction、REGISTER/呼叫/媒体场景、RTP/PCAP/QoS | 合成 corpus 与负例发生器，不作为现场证据 |
| Arkime 6.9.3 | full disk、PCAP finalization、Zstd 尾部/长度、存储查询 | 纳入将来部署故障注入，不替代轻量本地分析 |
| Zeek/Suricata | capture-loss 与安全事件分类 | 当前不建设 IDS 引擎 |
| PcapPlusPlus/gopacket | 底层 packet processing 库候选 | 缺口、许可、安全、资源和分发收益未验证前不新增依赖 |

以上是工具能力和运维流程证据，不是市场份额或故障率统计。真实现场需求分布仍需授权脱敏 PCAP 和工单。

## 6. Stage 02A：签名信任记录验证（PR #224，门禁进行中）

PR [#224](https://github.com/yqh-core/netparse-ops-lab/pull/224) 新增 `netparse/rtp_stop_trust.py` 并收紧 `rtp_stop.py` helper，使用用途分离的 HMAC-SHA256 envelope 校验管理员媒体策略与 collector 连续性证明。要求 VAD/DTX 静音抑制明确关闭、精确 capture/Section/interface、timestamp basis ID + resolution 匹配、零 drop/truncation/non-monotonic、no filter、complete timestamps 以及 coverage 包含 last RTP 到 observation end。输出只有规范化 helper 输入与 provenance digest，不返回 secret 或完整 manifest。

最新 head `40af472ee7f80cb534a79b8f597dd254c07c27c2`：Project Integrity 49301229398 SUCCESS；Python 3.10–3.13 每版 620 passed / 2 skipped；TShark 5.0.0 oracle SUCCESS；Parser CI 49301229386 中 10 MiB 对比和 100 MiB full/on-demand 已通过，100 MiB paging/export 仍运行，A/B/interval tests 待完成。PR 不得在全绿前合并。

**明确未交付：** 尚未加载真实 protected keyring、没有 collector issuer/attestation 管理服务、没有从实际 CaptureObservation 推导 timestamp basis、没有接入 Service/Dialog/SDP 状态。因此缺少可信输入时当前产品仍保持 `not_assessed`。

## 7. 下一唯一代码包：DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION

PR #224 全门禁通过并合并后，已有 helper 的候选判断必须具备以下可信输入：

### 6.1 管理验证的站点媒体策略
policy ID/version、site/device/service profile、validation reference/审批、continuous-media mode、正数 max silence、明确 VAD/DTX 抑制语义、expected RTP direction、生效范围/时间。不得接受请求自行传 `verified=true`，不得设全局超时；未知 VAD/DTX 保持 unknown。

### 6.2 独立采集器连续性证明
capture ID、PCAPNG Section、interface、sensor/collector identity、方向、覆盖时间窗延伸至 last RTP 之后、clock basis/precision、filter 摘要、drop counter 来源、snaplen/caplen/truncation、EOF/文件完整性和签名或可信控制面引用。任一字段 unknown/mismatch，不能认定连续采集已证实。“后面仍有包”或 EOF 都不是证明。

### 6.3 精确 Dialog 门禁
完整 Dialog 两标签、fork branch、active/hold/released 状态、SDP revision、m-line/MID、方向、MediaLeg/epoch。re-INVITE/UPDATE 后旧合同不能作为当前媒体合同。禁止 Call-ID 单独、IP/port、SSRC、时间接近兜底。

### 6.4 Service/Findings/测试
把策略、连续采集证明和 Dialog state 传给现有 `assess_rtp_stop_candidate()`。任一可信输入缺失时保持 not_assessed/unknown。candidate 仅表示指定已验证观察点在有效策略和连续采集窗口内未见匹配 RTP，不证明端点无声、on-wire loss 或物理根因。

负例：策略缺失/未审批/过期、VAD/DTX unknown、签名错、scope/capture/Section/interface/sensor/direction mismatch、coverage 未延伸、EOF、filter、drop、snaplen/truncation、clock 缺失/非单调、fork、hold/inactive/release、re-INVITE、MID/BUNDLE 歧义、epoch/SSRC/PT restart、普通间隔波动。加入隐私、输出上限、Python 3.10–3.13、TShark oracle、100 MiB/高基数/对抗测试。

## 8. 后续排序与冻结范围
1. PR #222 已全门禁通过并合并；
2. PR #224 Stage 02A 签名信任记录验证全门禁通过并合并；
3. DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION；
4. D2.5-B 通用 Finding/KB 闭环；
5. 授权脱敏现场 PCAP parity 与拓扑映射；
6. decoder adapter / distribution ADR；
7. v0.3.1 Preview 产品化；
8. 有现场证据才扩协议，一次一个。

当前不扩 TLS/IPsec/SRTP 解密、MGCP/ISUP，不加运行依赖，不重造 Wireshark/sngrep/HOMER 能力。

## 9. 新会话恢复
先读 PROJECT_STATE.json、docs/78、docs/77、docs/11 和最近 handoff；再确认 main HEAD、open PR、exact-head Actions 与 post-merge checks。只按 GitHub 实际状态继续，未授权数据不得进入公开仓库。
