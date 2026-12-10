# D2 网络接入与承载层成熟工具能力核验（2026-12-11）

## 1. 当前 NetParse 源码审查

对 main 源码的只读审查确认：

- `decoder.py` 已支持 LinkType Ethernet II (1)、Raw IPv4/IPv6 (12/101/228/229)、Linux SLL (113)、Linux SLL2 (276)。
- Ethernet parser 已循环处理 0x8100、0x88A8 和 0x9100 tag，可处理当前实现中多层 VLAN tag；每层输出 PCP、DEI、VID 与 inner EtherType 字段。
- SLL1 当前只输出 protocol 字段，SLL2 输出 interface index、hardware type、packet type、address length/address，并保留 `link_metadata.sll2`。
- IPv4 parser 输出 Identification、DF/MF、Fragment Offset、IHL/length/checksum；IPv6 parser输出 Fragment header、extension chain、offset/More Fragments。
- 两个 IP parser 都没有 IP fragment reassembly。Non-initial fragment 有明确 warning 并且不会被误送入 TCP/UDP/SCTP parser。
- SCTP parser支持 classic DATA B/E/TSN/SACK 语义，I-DATA 只识别固定字段并显式标记 `unsupported_interleaving`；不能当作完整 Diameter user message。
- 现有 `test_parser.py` 有 IPv6、IPv4/IPv6 non-initial fragment 和 TCP offset 测试；`test_ims_protocols.py` 覆盖 SCTP/Diameter 与 classic DATA fragment。当前 tests 还没有形成完整 VLAN/QinQ/SLL1/SLL2 LinkType parity corpus。
- 这次只做了源码/测试覆盖审查；没有改写 parser，也没有声称这些链路能力全部达到现场生产等级。

## 2. 成熟工具的能力边界

PcapPlusPlus 官方 feature overview 列出 Ethernet II、Linux cooked SLL/SLL2、VLAN、IPv4、IPv6、UDP、TCP；该清单可作为当前 L2/L3 参考能力矩阵，但不列 SCTP。其公开 feature page 声明项目采用 Unlicense。对 NetParse 的合理用法是：用其协议覆盖和数据结构作为候选对照，先做可复现 field/value/offset comparison，再决定是否写 adapter；不因“协议列表看起来更长”就直接引入运行依赖。

Wireshark/TShark 仍然更适合充当多 LinkType、VLAN、IP fragment、SCTP chunk 的选定字段 oracle。它与 PcapPlusPlus 的责任不同：前者负责解析器字段/偏移验证，后者提供一个轻量库的能力对照。

D1-B 已确认的 HOMER/heplify、sngrep、VoIPmonitor 不替代底层 LinkType/IP fragment oracle：
- sngrep：SIP flow/Dialog
- VoIPmonitor：CDR/RTP/RTCP quality semantics
- HOMER：HEP ingest/multi-sensor query
- TShark：packet/field/offset
- PcapPlusPlus：L2/L3 reusable decoding feature reference

## 3. 从源码和成熟工具比较得出的差距

当前更显著的差距不是“完全没有 VLAN/SLL2/IPv6 parser”，而是这些功能缺少系统化的 deterministic regression corpus 和运维解释：
1. VLAN/QinQ parser 已存在，需测试双标签/截断/偏移和不同 EtherType。
2. SLL2 解析 metadata 已存在，需检查 interface index/packet type 不会和 PCAPNG interface_id 混为一个字段；host/outgoing/loopback 必须区分。
3. IPv4/IPv6 fragments 已检测但未重组；当前必须诚实标记 incomplete fragment set，避免上层把它误判为 UDP/SIP 没有响应。
4. SCTP classic DATA 语义已存在，I-DATA 仍明确 unsupported；需要先有样本/需求证据再排期完整 reassembly。
5. 多观察点关联必须维持 capture point namespace，不把不同sensor片段合并成一个虚假的 datagram/association。

## 4. 建议的实施策略

D2.1 只补 LinkType/VLAN/SLL/SLL2/Raw IP regression corpus；D2.2 补 IP fragment facts 和反例；D2.3 才评估有界 IP fragment reassembly；D2.4 单独评估 SCTP I-DATA；D2.5 再增强多观察点/时钟偏移。每一个切片都需有输入 hash、协议栈、field offsets、TShark oracle differences、资源限制与负例。

## 5. 来源

- PcapPlusPlus current features: https://pcapplusplus.github.io/docs/features
- PcapPlusPlus repository / license: https://github.com/seladb/PcapPlusPlus
- RFC 791 IPv4: https://www.rfc-editor.org/rfc/rfc791
- RFC 8200 IPv6: https://www.rfc-editor.org/rfc/rfc8200
- RFC 8260 SCTP I-DATA extension: https://www.rfc-editor.org/rfc/rfc8260
- RFC 9260 SCTP: https://www.rfc-editor.org/rfc/rfc9260


## 6. D2.1a 实施结果与公开社区证据补充（2026-12-11）

### 6.1 NetParse 当前结果

PR #53 已合并 main（merge commit e5a65e371d299f7bec2de2662d90bb3eb9eef997）。Linux SLL v1 LinkType 113 现在暴露 Packet Type、Hardware Type、Address Length、Address 和 Protocol，添加 header truncation 与超长 address length 诊断；独立测试覆盖 QinQ/VLAN offset、SLL v1、SLL2、截断和 interface_id/kernel index 分离。Python 3.10–3.13 每版 342 passed, 2 skipped；TShark 5.0.0、Project Integrity、PR-head TCP 大文件/分页/A-B/对抗区间门禁均通过。main post-merge 的 Parser/TShark/Integrity 已通过；main TCP benchmark 在最后回读时仍在运行。

### 6.2 采集链路是真实排障前提，不只是 parser 技术细节

VoIPmonitor 官方 troubleshooting 页面要求先确认数据实际到达捕获接口，再处理上层 SIP/RTP。其排查清单明确包括：SPAN 镜像是否同时覆盖 ingress/egress、VLAN tag 是否保留、过滤规则是否排除流量、sensor 的 id_sensor 是否正确、snaplen 是否导致 SIP 消息截断。文档还指出单方向镜像会让 RTP 只呈现一个方向，从而形成 one-way audio 的表象。

**NetParse 产品转化：** 分析报告第一屏必须显示 CaptureObservation（接口/LinkType/方向/可见 VLAN/捕获长度/截断/时间窗）。一旦只观察到单方向或抓包不完整，必须降低 finding confidence，不得直接归因设备或运营商链路。

### 6.3 Linux cooked capture 的语义边界

Wireshark Wiki 说明 SLL 是 Linux libpcap 在 any 设备或真实链路层头无法统一提供时使用的 pseudo-link-layer；any 可能汇聚不同物理接口/不同链路层类型，因此 libpcap 使用一致的 cooked header。Wireshark display filter reference 分别提供 sll.pkttype、sll.hatype、sll.halen 和 sll.etype 等字段。

**NetParse 产品转化：** SLL/SLL2 元数据与 Ethernet MAC/EtherType 不能混成一个对象；interface index、PCAPNG interface_id、sensor ID 必须独立字段。SLL 的 outgoing 标记只是采集语义，不证明物理介质上已经发送成功。

### 6.4 成熟库的能力边界

PcapPlusPlus 当前 feature overview（v25.05）列出 SLL/SLL2、VLAN、IPv4/IPv6、Raw IP、TCP/UDP 以及 SIP/SDP。该能力矩阵说明存在可复用的 LinkType/L2/L3 参考实现，但它不是完整 SCTP/Diameter 解析器，也不能仅凭协议清单证明字段 offset、异常报文或多观察点语义与 NetParse 相同。因此继续把它作为 oracle/adapter 候选，不直接增加产品运行依赖。

### 6.5 本轮可追溯来源

- VoIPmonitor capture/SPAN/VLAN/snaplen/id_sensor troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
- VoIPmonitor network interface/filter/snaplen/deduplication config: https://www.voipmonitor.org/doc/Sniffer_configuration
- Wireshark Linux cooked capture semantics: https://wiki.wireshark.org/SLL/
- Wireshark SLL field reference (sll.pkttype, sll.hatype, sll.halen, sll.etype): https://www.wireshark.org/docs/dfref/s/sll.html
- PcapPlusPlus v25.05 feature overview: https://pcapplusplus.github.io/docs/v25.05/features
- PcapPlusPlus current feature overview: https://pcapplusplus.github.io/docs/features
