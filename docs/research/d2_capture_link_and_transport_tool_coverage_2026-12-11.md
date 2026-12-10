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


## 6. 首个实施切片状态（PR #52，2026-12-11）

源码复核后确认：NetParse 的 Ethernet VLAN/QinQ、SLL2、Raw IP 和 IPv4/IPv6 fragment detection 已经存在；更明显的缺口是 SLL v1 (LinkType 113) 只解析了 protocol 字段，没有呈现完整 cooked header 元数据。

PR #52 的第一个小切片扩展 SLL v1 的 packet type / hardware type / address length / address / protocol 字段和 link_metadata，补充 header truncation/address-length diagnostics，并加入 VLAN QinQ、截断 VLAN、SLL v1/SLL2、PCAPNG interface_id 与 SLL2 interface_index 分离、Raw IP LinkType family 测试。

SLL2 packet_type=5 继续映射为 loopback（Linux PACKET_LOOPBACK）；这是 Linux packet socket 的定义，不是需要修改的错误。SLL v1/SLL2 metadata 中的 outgoing/loopback 只描述 packet socket 观察类型，不能解释为物理链路发送成功或终端已接收。

本切片提交 SHA：`a7313b377d290d3dc3fe69387424473d8eca2b6e`；初始 PR #52 CI 仍排队/执行。验收结果以最终 exact-head check runs 为准。尚未增加真实 PCAP corpus / manifest，也未通过 TShark 对拍前宣称字段 parity。
