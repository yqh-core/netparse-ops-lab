"""NetParse Ops Lab —— 双语术语层 (i18n)

设计要点
--------
1. **不修改** `FieldNode.name` / `FieldNode.id`（现有测试与下游依赖它们），
   而是为每个字段附加 `name_zh` / `name_en` / `desc_zh` / `desc_en` / `canonical_id` / `spec_refs`。
2. 术语以 **(layer, name)** 为主键，附带 **canonical_id** 稳定机器标识
   （修正 `don't_fragment_(df)`、`option:_no-operation` 这类自动 slug 脏值）。
3. 每个诊断码给出 **双语标题 / 详情 / 处置建议 / 理论依据(spec_refs) / 判定依据(evidence)**，
   满足"有判断、有风险提示、有理论依据、有运维建议"的要求。
4. 运维场景 (scenarios) 把诊断码组织成面向现场的问题域，可按需过滤。

术语标准：中文采用 RFC/教材通行译名，英文严格采用 RFC 原文术语，不做口语化改写。
"""
from __future__ import annotations

from typing import Any

# --------------------------------------------------------------------------
# 字段术语：key = (layer, name) -> {en, zh, desc_en, desc_zh, spec, id}
# --------------------------------------------------------------------------
FIELD_TERMS: dict[tuple[str, str], dict[str, Any]] = {
    # ---------------- Ethernet II ----------------
    ("Ethernet", "Destination MAC"): dict(
        en="Destination MAC Address", zh="目的 MAC 地址",
        desc_en="Link-layer address of the intended receiver.",
        desc_zh="链路层目的地址，即接收方网卡地址。",
        spec="IEEE 802.3", id="eth.dst_mac"),
    ("Ethernet", "Source MAC"): dict(
        en="Source MAC Address", zh="源 MAC 地址",
        desc_en="Link-layer address of the sending station.",
        desc_zh="链路层源地址，即发送方网卡地址。",
        spec="IEEE 802.3", id="eth.src_mac"),
    ("Ethernet", "EtherType"): dict(
        en="EtherType", zh="以太网类型 EtherType",
        desc_en="Payload protocol identifier carried in the Ethernet header.",
        desc_zh="以太网首部中标识上层协议的类型码，决定后续字节按何种协议解析。",
        spec="IANA Ethernet Numbers", id="eth.ethertype"),

    # ---------------- IPv4 ----------------
    ("IPv4", "Version"): dict(
        en="Version", zh="版本",
        desc_en="IP version; must be 4 for IPv4.",
        desc_zh="IP 版本号，IPv4 固定为 4。",
        spec="RFC 791", id="ip.version"),
    ("IPv4", "IHL"): dict(
        en="Internet Header Length (IHL)", zh="首部长度 IHL",
        desc_en="Header length in 32-bit words; header length = value x 4 bytes.",
        desc_zh="IPv4 首部长度，单位为 32 位字；首部字节数 = 该值 × 4。取值范围 5–15。",
        spec="RFC 791 §3.1", id="ip.ihl"),
    ("IPv4", "DSCP"): dict(
        en="Differentiated Services Code Point", zh="区分服务代码点 DSCP",
        desc_en="6-bit QoS class carried in the Type of Service field.",
        desc_zh="区分服务代码点，用于 QoS 分类与 DiffServ 标记。",
        spec="RFC 2474", id="ip.dscp"),
    ("IPv4", "ECN"): dict(
        en="Explicit Congestion Notification (ECN)", zh="显式拥塞通知 ECN",
        desc_en="2-bit ECN field carried in the Type of Service field.",
        desc_zh="显式拥塞通知字段，RFC 3168 定义的两个比特。",
        spec="RFC 3168", id="ip.ecn"),
    ("IPv4", "Flags"): dict(
        en="Flags (3-bit reserved + DF + MF)", zh="标志位（3 位保留 + DF + MF）",
        desc_en="Fragmentation control: reserved bit, Don't Fragment, More Fragments.",
        desc_zh="分片控制标志：保留位、不分片 DF、更多分片 MF。",
        spec="RFC 791 §3.2", id="ip.flags"),
    ("IPv4", "Reserved Fragment Flag"): dict(
        en="Reserved Flag", zh="保留标志位",
        desc_en="Must be zero; non-zero indicates malformed header.",
        desc_zh="必须为 0，非零表示首部异常。",
        spec="RFC 791", id="ip.reserved_flag"),
    ("IPv4", "Don't Fragment (DF)"): dict(
        en="Don't Fragment (DF)", zh="不分片 DF",
        desc_en="Requests that the datagram not be fragmented by routers.",
        desc_zh="要求路由器不对该报文分片；置位时路径 MTU 过小会收到 ICMP 差错报文。",
        spec="RFC 791 §3.2", id="ip.df"),
    ("IPv4", "More Fragments (MF)"): dict(
        en="More Fragments (MF)", zh="更多分片 MF",
        desc_en="Set on all but the last fragment of a datagram.",
        desc_zh="分片报文的非最后一片置位，最后一片清零。",
        spec="RFC 791 §3.2", id="ip.mf"),
    ("IPv4", "Fragment Offset"): dict(
        en="Fragment Offset", zh="分片偏移量",
        desc_en="Offset of this fragment within the original datagram, in 8-byte units.",
        desc_zh="本分片在原始报文中的偏移，单位为 8 字节。",
        spec="RFC 791 §3.2", id="ip.fragment_offset"),
    ("IPv4", "Identification"): dict(
        en="Identification", zh="标识",
        desc_en="Identifies the datagram for fragment reassembly.",
        desc_zh="分片重组时用于归并同一报文的标识号。",
        spec="RFC 791 §3.2", id="ip.id"),
    ("IPv4", "Protocol"): dict(
        en="Protocol (Next Header)", zh="协议号（上层协议）",
        desc_en="Upper-layer protocol number, e.g. 6 = TCP, 17 = UDP.",
        desc_zh="上层协议号，6 表示 TCP、17 表示 UDP、1 表示 ICMP。",
        spec="IANA Protocol Numbers", id="ip.protocol"),
    ("IPv4", "Header Checksum"): dict(
        en="Header Checksum", zh="首部校验和",
        desc_en="One's-complement checksum over the IPv4 header only.",
        desc_zh="仅对 IPv4 首部计算的一补和校验，伪首部含源/目的地址。",
        spec="RFC 791 §3.1", id="ip.header_checksum"),
    ("IPv4", "Source Address"): dict(
        en="Source Address", zh="源地址",
        desc_en="IPv4 address of the originating host.",
        desc_zh="发起方 IPv4 地址。",
        spec="RFC 791", id="ip.src"),
    ("IPv4", "Destination Address"): dict(
        en="Destination Address", zh="目的地址",
        desc_en="IPv4 address of the intended recipient.",
        desc_zh="接收方 IPv4 地址。",
        spec="RFC 791", id="ip.dst"),
    ("IPv4", "TTL"): dict(
        en="Time To Live (TTL)", zh="生存时间 TTL",
        desc_en="Maximum hop count before the datagram is discarded.",
        desc_zh="报文在网络中可经过的最大跳数，每跳减 1，归零即丢弃。",
        spec="RFC 791 §3.1", id="ip.ttl"),
    ("IPv4", "Total Length"): dict(
        en="Total Length", zh="总长度",
        desc_en="Length of the IP datagram including the header, in bytes.",
        desc_zh="IP 报文总长度（含首部），单位字节。",
        spec="RFC 791 §3.1", id="ip.total_length"),
    ("IPv4 Verification", "IPv4 Header Checksum Verification (derived)"): dict(
        en="IPv4 Header Checksum Verification", zh="IPv4 首部校验和验证结果",
        desc_en="Recomputed checksum compared against the captured value.",
        desc_zh="按捕获字节重算首部校验和并与报文取值比对的结果。",
        spec="RFC 1071", id="ip.checksum_verification"),

    # ---------------- TCP fixed header ----------------
    ("TCP", "Source Port"): dict(
        en="Source Port", zh="源端口",
        desc_en="TCP port of the sending endpoint.",
        desc_zh="发送方 TCP 端口号。",
        spec="RFC 9293 §3.1", id="tcp.srcport"),
    ("TCP", "Destination Port"): dict(
        en="Destination Port", zh="目的端口",
        desc_en="TCP port of the receiving endpoint.",
        desc_zh="接收方 TCP 端口号。",
        spec="RFC 9293 §3.1", id="tcp.dstport"),
    ("TCP", "Sequence Number"): dict(
        en="Sequence Number (SEQ)", zh="序列号 SEQ",
        desc_en="Sequence number of the first data octet in this segment; SYN consumes one sequence number.",
        desc_zh="本报文段第一个数据字节的序列号；SYN 占用一个序列号，首个数据字节为 ISN+1。",
        spec="RFC 9293 §3.4", id="tcp.seq"),
    ("TCP", "Acknowledgment Number"): dict(
        en="Acknowledgment Number (ACK)", zh="确认号 ACK",
        desc_en="Next sequence number expected; meaningful only when the ACK flag is set.",
        desc_zh="期望收到的下一个序列号；仅在 ACK 标志置位时有效。",
        spec="RFC 9293 §3.4", id="tcp.ack"),
    ("TCP", "Data Offset"): dict(
        en="Data Offset", zh="数据偏移",
        desc_en="TCP header length in 32-bit words; header length = value x 4 bytes (20-60).",
        desc_zh="TCP 报头长度，单位 32 位字；报头字节数 = 该值 × 4，合法范围 20–60 字节。",
        spec="RFC 9293 §3.1", id="tcp.data_offset"),
    ("TCP", "Reserved"): dict(
        en="Reserved (3 bits)", zh="保留位（3 比特）",
        desc_en="Currently reserved bits; must be zero on transmission.",
        desc_zh="当前仍为保留的 3 个比特，发送时必须置零，接收时必须忽略。",
        spec="IANA TCP Header Flags", id="tcp.reserved"),
    ("TCP", "AE (Accurate ECN)"): dict(
        en="AE (Accurate ECN)", zh="AE（精确 ECN）",
        desc_en="Accurate ECN flag; historically the NS (Nonce Sum) bit.",
        desc_zh="精确 ECN 标志位，历史上为 NS（Nonce Sum）位，现由 RFC 9768 定义。",
        spec="RFC 9768; IANA TCP Header Flags", id="tcp.flags.ae"),
    ("TCP", "Window"): dict(
        en="Window", zh="窗口",
        desc_en="Advertised receive window as carried on the wire; scaling requires handshake context.",
        desc_zh="报文中携带的原始接收窗口（16 位）；真实窗口需按握手协商的窗口扩大因子换算。",
        spec="RFC 9293 §3.1; RFC 7323 §2.2", id="tcp.window"),
    ("TCP", "Checksum"): dict(
        en="Checksum", zh="校验和",
        desc_en="One's-complement checksum over the TCP segment plus the IP pseudo-header.",
        desc_zh="对 TCP 报头、载荷及 IP 伪首部共同计算的一补和校验。",
        spec="RFC 9293 §3.1; RFC 1071", id="tcp.checksum"),
    ("TCP", "Urgent Pointer"): dict(
        en="Urgent Pointer", zh="紧急指针",
        desc_en="Offset to the octet following the urgent data; meaningful only when URG is set.",
        desc_zh="指向紧急数据之后那个字节的偏移量；仅在 URG 标志置位时有意义。",
        spec="RFC 9293 §3.1; RFC 6093", id="tcp.urgent_pointer"),

    # ---------------- TCP flags ----------------
    ("TCP Flags", "Flag CWR"): dict(
        en="CWR (Congestion Window Reduced)", zh="CWR（拥塞窗口已减小）",
        desc_en="Sender has reduced its congestion window.",
        desc_zh="发送方已减小拥塞窗口。",
        spec="RFC 3168", id="tcp.flags.cwr"),
    ("TCP Flags", "Flag ECE"): dict(
        en="ECE (ECN-Echo)", zh="ECE（ECN 回显）",
        desc_en="Echoes the ECN-Capable Transport (ECT) indication of the received segment.",
        desc_zh="回显所收到报文中的 ECN- capable 传输指示。",
        spec="RFC 3168", id="tcp.flags.ece"),
    ("TCP Flags", "Flag URG"): dict(
        en="URG (Urgent)", zh="URG（紧急）",
        desc_en="Urgent Pointer field is significant.",
        desc_zh="紧急指针字段有效。现代实现不应再使用该机制。",
        spec="RFC 9293 §3.1", id="tcp.flags.urg"),
    ("TCP Flags", "Flag ACK"): dict(
        en="ACK (Acknowledgment)", zh="ACK（确认）",
        desc_en="Acknowledgment Number field is significant.",
        desc_zh="确认号字段有效。",
        spec="RFC 9293 §3.1", id="tcp.flags.ack"),
    ("TCP Flags", "Flag PSH"): dict(
        en="PSH (Push)", zh="PSH（推送）",
        desc_en="Requests immediate delivery of buffered data to the application.",
        desc_zh="提示尽快将缓冲区数据交付应用层。",
        spec="RFC 9293 §3.1", id="tcp.flags.psh"),
    ("TCP Flags", "Flag RST"): dict(
        en="RST (Reset)", zh="RST（复位）",
        desc_en="Aborts the connection; the TCP state machine enters CLOSED.",
        desc_zh="异常中止连接，TCP 状态机转入 CLOSED。",
        spec="RFC 9293 §3.1", id="tcp.flags.rst"),
    ("TCP Flags", "Flag SYN"): dict(
        en="SYN (Synchronize)", zh="SYN（同步）",
        desc_en="Synchronizes sequence numbers and opens a connection; consumes one sequence number.",
        desc_zh="同步序列号并建立连接，占用一个序列号。",
        spec="RFC 9293 §3.1", id="tcp.flags.syn"),
    ("TCP Flags", "Flag FIN"): dict(
        en="FIN (Finish)", zh="FIN（结束）",
        desc_en="No more data from sender; consumes one sequence number.",
        desc_zh="发送方不再发送数据，占用一个序列号。",
        spec="RFC 9293 §3.1", id="tcp.flags.fin"),

    # ---------------- TCP options ----------------
    ("TCP Option", "Option Kind"): dict(
        en="Option Kind", zh="选项类型 Kind",
        desc_en="Option identifier; 0-1 are single-byte forms, others carry a Length byte.",
        desc_zh="选项类型标识；Kind 0 与 1 为单字节格式，其余选项后随 Length 字节。",
        spec="IANA TCP Option Kind Numbers", id="tcp.option.kind"),
    ("TCP Option", "Option Length"): dict(
        en="Option Length", zh="选项长度 Length",
        desc_en="Total option length in bytes, including the Kind and Length octets.",
        desc_zh="选项总长度（字节），包含 Kind 与 Length 自身两个字节。",
        spec="RFC 9293 §3.2", id="tcp.option.length"),
    ("TCP Option", "Option Value"): dict(
        en="Option Value", zh="选项值",
        desc_en="Raw option payload not decoded further.",
        desc_zh="未进一步解码的选项原始内容。",
        spec="RFC 9293 §3.2", id="tcp.option.value"),
    ("TCP Option", "Option: No-Operation"): dict(
        en="NOP (No-Operation)", zh="NOP（无操作）",
        desc_en="Single-byte alignment option; no data.",
        desc_zh="单字节对齐填充选项，不携带数据。",
        spec="RFC 9293 §3.2", id="tcp.option.nop"),
    ("TCP Option", "Option: End of Option List"): dict(
        en="EOL (End of Option List)", zh="EOL（选项列表结束）",
        desc_en="Terminates the option list; remaining header bytes are zero padding.",
        desc_zh="选项列表结束标志，其后剩余报头字节必须为零填充。",
        spec="RFC 9293 §3.2", id="tcp.option.eol"),
    ("TCP Option", "MSS Value"): dict(
        en="Maximum Segment Size (MSS)", zh="最大段长 MSS",
        desc_en="Maximum TCP data size this endpoint is willing to receive; only meaningful in SYN.",
        desc_zh="本端可接收的最大 TCP 数据段长度，仅在 SYN 报文中具有协商意义。",
        spec="RFC 9293 §3.7.1", id="tcp.option.mss"),
    ("TCP Option", "Window Scale Shift"): dict(
        en="Window Scale Shift Count", zh="窗口扩大移位计数",
        desc_en="Negotiated window scale factor is 2^shift; valid range 0-14, effective in SYN only.",
        desc_zh="协商的窗口扩大因子为 2^shift，取值 0–14，仅在 SYN 报文中协商。",
        spec="RFC 7323 §2.2", id="tcp.option.wscale"),
    ("TCP Option", "SACK Permitted"): dict(
        en="SACK Permitted", zh="允许 SACK",
        desc_en="Endpoint declares support for the SACK option.",
        desc_zh="本端声明支持选择性确认 SACK 选项。",
        spec="RFC 2018", id="tcp.option.sack_permitted"),
    ("TCP Option", "SACK Option Data"): dict(
        en="SACK Blocks", zh="SACK 块列表",
        desc_en="Pairs of (Left Edge, Right Edge); Right Edge is the last acknowledged octet.",
        desc_zh="由若干 (左边界, 右边界) 对组成，右边界为已确认的最后一个字节序号（闭区间）。",
        spec="RFC 2018", id="tcp.option.sack"),
    ("TCP Option", "Timestamp Value"): dict(
        en="Timestamp Value (TSval)", zh="时间戳值 TSval",
        desc_en="Sender's current timestamp clock value.",
        desc_zh="发送方当前的时间戳时钟值。",
        spec="RFC 7323 §3", id="tcp.option.tsval"),
    ("TCP Option", "Timestamp Echo Reply"): dict(
        en="Timestamp Echo Reply (TSecr)", zh="时间戳回显值 TSecr",
        desc_en="Timestamp value echoed from the peer's TSval.",
        desc_zh="回显对端最近一次收到的 TSval。",
        spec="RFC 7323 §3", id="tcp.option.tsecr"),
    ("TCP Option", "TCP MD5 Signature"): dict(
        en="TCP MD5 Signature", zh="TCP MD5 签名",
        desc_en="Digest protecting TCP segments; superseded by TCP-AO.",
        desc_zh="用于报文鉴权的摘要值，已被 TCP-AO 取代。",
        spec="RFC 2385", id="tcp.option.md5"),
    ("TCP Option", "UTO Granularity"): dict(
        en="User Timeout Granularity", zh="用户超时粒度",
        desc_en="Exponent G used to interpret the timeout value; timeout = 2^G milliseconds.",
        desc_zh="用于解释超时值的指数 G，超时时间 = 2^G 毫秒。",
        spec="RFC 5482", id="tcp.option.uto_granularity"),
    ("TCP Option", "UTO Timeout Value"): dict(
        en="User Timeout Value", zh="用户超时值",
        desc_en="Recommended upper bound on how long the connection may remain retransmitting.",
        desc_zh="建议的连接持续重传时间上限。",
        spec="RFC 5482", id="tcp.option.uto_value"),
    ("TCP Option", "TCP-AO Key ID"): dict(
        en="TCP-AO Key ID", zh="TCP-AO 密钥标识 Key ID",
        desc_en="Identifier of the key used to compute the MAC.",
        desc_zh="用于计算 MAC 的密钥标识。",
        spec="RFC 5925", id="tcp.option.ao_key_id"),
    ("TCP Option", "TCP-AO RNextKeyID"): dict(
        en="TCP-AO RNextKeyID", zh="TCP-AO 下一密钥标识 RNextKeyID",
        desc_en="Identifier of the key to use for the next segment.",
        desc_zh="下一段报文应使用的密钥标识。",
        spec="RFC 5925", id="tcp.option.ao_rnextkeyid"),
    ("TCP Option", "TCP-AO MAC"): dict(
        en="TCP-AO Message Authentication Code", zh="TCP-AO 消息鉴别码 MAC",
        desc_en="Message authentication code over the TCP segment.",
        desc_zh="对 TCP 报文段计算的消息鉴别码。",
        spec="RFC 5925", id="tcp.option.ao_mac"),
    ("TCP Option", "MPTCP Subtype"): dict(
        en="Multipath TCP Subtype", zh="多路径 TCP 子类型",
        desc_en="MPTCP option subtype; dispatch depends on handshake role.",
        desc_zh="MPTCP 选项子类型，解析方式取决于握手角色。",
        spec="RFC 8684", id="tcp.option.mptcp_subtype"),
    ("TCP Option", "MPTCP Flags"): dict(
        en="Multipath TCP Flags", zh="多路径 TCP 标志位",
        desc_en="Subtype-specific flag bits.",
        desc_zh="由子类型决定的标志位。",
        spec="RFC 8684", id="tcp.option.mptcp_flags"),
    ("TCP Option", "MPTCP Data"): dict(
        en="Multipath TCP Data", zh="多路径 TCP 数据",
        desc_en="Subtype-specific payload.",
        desc_zh="由子类型决定的数据内容。",
        spec="RFC 8684", id="tcp.option.mptcp_data"),
    ("TCP Option", "Fast Open Cookie"): dict(
        en="TCP Fast Open Cookie", zh="TCP 快速打开 Cookie",
        desc_en="Cookie carried in SYN to permit data in the SYN handshake.",
        desc_zh="随 SYN 携带的 Cookie，允许在握手阶段携带数据。",
        spec="RFC 7413", id="tcp.option.tfo_cookie"),

    # ---------------- derived / verification ----------------
    ("TCP Session Context", "Effective Window (derived)"): dict(
        en="Effective Window", zh="有效窗口",
        desc_en="Raw window scaled by the negotiated Window Scale factor; requires handshake context.",
        desc_zh="原始窗口按协商的窗口扩大因子换算后的真实接收窗口，缺少握手上下文时不可推导。",
        spec="RFC 7323 §2.3", id="tcp.window_effective"),
    ("TCP Verification", "TCP Checksum Verification (derived)"): dict(
        en="TCP Checksum Verification", zh="TCP 校验和验证结果",
        desc_en="Recomputed checksum with the IP pseudo-header, compared against the captured value.",
        desc_zh="含 IP 伪首部重算的校验和与报文取值比对结果；分片或截断时不可完整验证。",
        spec="RFC 1071; RFC 9293 §3.1", id="tcp.checksum_verification"),
    ("TCP", "TCP Header Length (derived)"): dict(
        en="TCP Header Length", zh="TCP 报头长度",
        desc_en="Data Offset x 4 bytes.",
        desc_zh="由数据偏移字段乘 4 得到的 TCP 报头长度。",
        spec="RFC 9293 §3.1", id="tcp.header_length"),
    ("TCP", "TCP Segment Length (derived)"): dict(
        en="TCP Segment Length", zh="TCP 报文段长度",
        desc_en="TCP header plus captured TCP payload; excludes link and network headers.",
        desc_zh="TCP 报头加已捕获的 TCP 载荷长度，不含链路层与网络层首部。",
        spec="RFC 9293", id="tcp.segment_length"),
    ("TCP", "TCP Payload Offset (frame, derived)"): dict(
        en="TCP Payload Offset (in frame)", zh="TCP 载荷起始偏移（相对帧）",
        desc_en="First payload byte offset within the captured frame.",
        desc_zh="载荷第一个字节在捕获帧中的绝对偏移位置。",
        spec="RFC 9293", id="tcp.payload_offset"),
    ("TCP", "TCP Payload Length"): dict(
        en="TCP Payload Length", zh="TCP 载荷长度",
        desc_en="Number of captured TCP payload bytes.",
        desc_zh="已捕获的 TCP 载荷字节数。",
        spec="RFC 9293", id="tcp.payload_length"),

    # ---------------- ARP ----------------
    ("ARP", "Hardware Type"): dict(
        en="Hardware Type", zh="硬件类型",
        desc_en="Link-layer address type, e.g. 1 = Ethernet.",
        desc_zh="链路层地址类型，1 表示以太网。",
        spec="RFC 826", id="arp.hardware_type"),
    ("ARP", "Protocol Type"): dict(
        en="Protocol Type", zh="协议类型",
        desc_en="Network-layer protocol type, e.g. 0x0800 = IPv4.",
        desc_zh="网络层协议类型，0x0800 表示 IPv4。",
        spec="RFC 826", id="arp.protocol_type"),
    ("ARP", "Hardware Address Length"): dict(
        en="Hardware Address Length", zh="硬件地址长度",
        desc_en="Length in octets of each hardware address; 6 for Ethernet.",
        desc_zh="每个硬件地址的字节长度，以太网为 6。",
        spec="RFC 826", id="arp.hardware_length"),
    ("ARP", "Protocol Address Length"): dict(
        en="Protocol Address Length", zh="协议地址长度",
        desc_en="Length in octets of each protocol address; 4 for IPv4.",
        desc_zh="每个协议地址的字节长度，IPv4 为 4。",
        spec="RFC 826", id="arp.protocol_length"),
    ("ARP", "Operation"): dict(
        en="Operation", zh="操作码",
        desc_en="1 = Request, 2 = Reply.",
        desc_zh="1 表示请求，2 表示应答。",
        spec="RFC 826", id="arp.operation"),
    ("ARP", "Sender MAC"): dict(
        en="Sender Hardware Address", zh="发送方硬件地址",
        desc_en="Hardware address of the sender.",
        desc_zh="发送方的链路层地址。",
        spec="RFC 826", id="arp.sender_mac"),
    ("ARP", "Sender IPv4"): dict(
        en="Sender Protocol Address", zh="发送方协议地址",
        desc_en="Protocol address of the sender.",
        desc_zh="发送方的网络层地址。",
        spec="RFC 826", id="arp.sender_ipv4"),
    ("ARP", "Target MAC"): dict(
        en="Target Hardware Address", zh="目标方硬件地址",
        desc_en="Hardware address of the target; zero in a Request.",
        desc_zh="目标方的链路层地址；请求报文中该字段通常为零。",
        spec="RFC 826", id="arp.target_mac"),
    ("ARP", "Target IPv4"): dict(
        en="Target Protocol Address", zh="目标方协议地址",
        desc_en="Protocol address being resolved.",
        desc_zh="待解析的目标网络层地址。",
        spec="RFC 826", id="arp.target_ipv4"),

    # ---------------- UDP ----------------
    ("UDP", "Source Port"): dict(
        en="Source Port", zh="源端口",
        desc_en="UDP port of the sending endpoint.",
        desc_zh="发送方 UDP 端口号。",
        spec="RFC 768", id="udp.srcport"),
    ("UDP", "Destination Port"): dict(
        en="Destination Port", zh="目的端口",
        desc_en="UDP port of the receiving endpoint.",
        desc_zh="接收方 UDP 端口号。",
        spec="RFC 768", id="udp.dstport"),
    ("UDP", "Length"): dict(
        en="Length", zh="长度",
        desc_en="UDP header plus payload length in bytes; minimum 8.",
        desc_zh="UDP 首部加载荷的总长度，最小值为 8 字节。",
        spec="RFC 768", id="udp.length"),
    ("UDP", "Checksum"): dict(
        en="Checksum", zh="校验和",
        desc_en="Optional in IPv4 (0 = not computed), mandatory in IPv6.",
        desc_zh="IPv4 下可选（0 表示未计算），IPv6 下必须计算。",
        spec="RFC 768; RFC 8200 §8.1", id="udp.checksum"),
}

# --------------------------------------------------------------------------
# 诊断术语：code -> {en:{title,detail,rec}, zh:{...}, spec:[...], evidence}
# --------------------------------------------------------------------------
DIAG_TERMS: dict[str, dict[str, Any]] = {
    "TCP_ZERO_WINDOW": dict(
        en=dict(title="TCP Zero Window", detail="The receiver advertised a zero window: its receive buffer is full and it can no longer accept new data.",
                  rec="Inspect the receiving application and its socket receive buffer (SO_RCVBUF). If the application is slow to drain the socket, enlarge the buffer or fix the application. Verify that window scaling was negotiated (WS option present in the SYN) - a zero window with scaling is far more expensive than without."),
        zh=dict(title="TCP 零窗口", detail="接收方通告了零窗口，表示其接收缓冲区已满，无法再接收新数据。",
                  rec="检查接收端应用与套接字接收缓冲区（SO_RCVBUF）配置。若应用读取过慢，应扩大缓冲区或修复应用消费逻辑。同时确认 SYN 中协商了窗口扩大（WS 选项）——开启缩放后零窗口造成的停顿代价远大于未缩放时。"),
        spec=["RFC 9293 §3.8.2.4"], evidence="Window field == 0 in a segment that carries data or ACK"),
    "TCP_RST": dict(
        en=dict(title="TCP Reset (RST)", detail="A segment with the RST flag was observed. The connection was aborted rather than closed gracefully.",
                  rec="Determine which side sent the RST and why. Common causes: the socket was closed while data was still in flight, an idle timeout expired, a firewall or load balancer injected the RST, or the peer crashed. Correlate with the application logs on both ends."),
        zh=dict(title="TCP 连接复位 RST", detail="观察到带 RST 标志位的报文，连接被异常中止而非正常关闭。",
                  rec="确认是哪一端发出 RST 及其原因。常见场景：套接字关闭时仍有数据在途、空闲超时到期、防火墙或负载均衡设备注入 RST、对端进程崩溃。建议与两端应用日志时间对齐分析。"),
        spec=["RFC 9293 §3.10.7.1"], evidence="RST flag set in the TCP header"),
    "TCP_CHECKSUM_MISMATCH": dict(
        en=dict(title="TCP checksum mismatch", detail="The recomputed checksum does not match the value carried in the segment.",
                  rec="Distinguish a genuine corruption from NIC checksum offload: offloaded segments are captured before the checksum is filled in and will always mismatch on the sending side. Disable transmit checksum offload (ethtool -K <if> tx off) and re-capture, or validate only the receiving side."),
        zh=dict(title="TCP 校验和不匹配", detail="按伪首部重算的校验和与报文中携带的取值不一致。",
                  rec="区分真实损坏与网卡校验和卸载（checksum offload）：卸载场景下抓包点在网卡填充校验和之前，发送侧必然不匹配。可关闭发送侧卸载（ethtool -K <网卡> tx off）后重抓，或仅以接收侧结果为准。"),
        spec=["RFC 9293 §3.1; RFC 1071"], evidence="Recomputed checksum != captured checksum field"),
    "TCP_CHECKSUM_INCOMPLETE": dict(
        en=dict(title="TCP checksum not fully verifiable", detail="The segment is fragmented, truncated or missing address context, so the checksum cannot be recomputed.",
                  rec="Capture the complete datagram (including the first fragment) and make sure the capture point has both source and destination addresses. Reassemble IP fragments before verifying the transport checksum."),
        zh=dict(title="TCP 校验和无法完整验证", detail="报文存在分片、截断或缺少地址上下文，校验和无法重算。",
                  rec="需抓取完整数据报（含首片），并确认抓包点同时具备源/目的地址。验证传输层校验和前应先完成 IP 分片重组。"),
        spec=["RFC 9293 §3.1"], evidence="Pseudo-header or payload unavailable at capture point"),
    "TCP_RESERVED_NONZERO": dict(
        en=dict(title="TCP reserved bits are non-zero", detail="One or more of the three currently reserved bits in byte 12 are set.",
                  rec="Per the IANA TCP Header Flags registry these bits must be zero on transmission; non-zero values indicate a non-conforming stack or an off-path artefact. Note that bit offset 7 is now assigned to AE (RFC 9768) and must not be reported as reserved."),
        zh=dict(title="TCP 保留位非零", detail="字节 12 中当前保留的 3 个比特中有非零取值。",
                  rec="按 IANA TCP Header Flags 注册表，这些比特发送时必须为 0；非零说明发送端实现不符合规范或链路被篡改。需注意比特偏移 7 已分配给 AE（RFC 9768），不得再计入保留位。"),
        spec=["IANA TCP Header Flags; RFC 9768"], evidence="Reserved bit mask (byte 12 & 0xE0) != 0"),
    "TCP_ZERO_DATA_OFFSET": dict(
        en=dict(title="TCP Data Offset is zero", detail="The Data Offset field is 0, which would imply a 0-byte header.",
                  rec="This is a malformed segment and must be rejected. Confirm whether the capture is truncated at the TCP header or the sender is non-conforming. Check for middlebox rewriting."),
        zh=dict(title="TCP 数据偏移为零", detail="数据偏移字段取值为 0，隐含报头长度为 0 字节。",
                  rec="该报文段属于畸形报文，必须被拒绝。需确认是抓包在 TCP 报头处被截断，还是发送端实现不合规范，并排查中间设备改写。"),
        spec=["RFC 9293 §3.1"], evidence="Data Offset field == 0"),
    "TCP_DATA_OFFSET_LT5": dict(
        en=dict(title="Invalid TCP Data Offset (below 5)", detail="The Data Offset is smaller than 5, which would make the TCP header shorter than the 20-byte minimum.",
                  rec="Treat the segment as malformed. Verify the capture length covers at least the claimed header, and check whether a device truncated or rewrote the segment."),
        zh=dict(title="TCP 数据偏移非法（小于 5）", detail="数据偏移小于 5，隐含的 TCP 报头长度不足 20 字节的最小值。",
                  rec="按畸形报文处理。需确认捕获长度覆盖所声明的报头长度，并排查是否有设备截断或改写了该报文段。"),
        spec=["RFC 9293 §3.1"], evidence="Data Offset field < 5"),
    "TCP_DATA_OFFSET_GT15": dict(
        en=dict(title="Invalid TCP Data Offset (above 15)", detail="The Data Offset exceeds 15, which is not representable as a 4-bit value.",
                  rec="Treat the segment as malformed. Confirm the bytes were captured at the right offset; a mis-aligned capture (for example starting mid-segment) produces this symptom."),
        zh=dict(title="TCP 数据偏移非法（大于 15）", detail="数据偏移超过 15，超出 4 位字段的取值范围。",
                  rec="按畸形报文处理。需确认抓包起点对齐正确；从报文中间开始捕获会导致该现象。"),
        spec=["RFC 9293 §3.1"], evidence="Data Offset field > 15"),
    "TCP_HEADER_TRUNCATED": dict(
        en=dict(title="TCP header is truncated", detail="The captured data ends before the full TCP header could be read.",
                  rec="Increase the capture snaplen so the complete TCP header is captured. A snaplen smaller than the TCP header makes every field-level check unreliable."),
        zh=dict(title="TCP 报头被截断", detail="捕获的数据在读完整 TCP 报头之前就已结束。",
                  rec="调大抓包 snaplen 以捕获完整 TCP 报头。snaplen 小于 TCP 报头长度时，所有字段级检查结果都不可靠。"),
        spec=["RFC 9293 §3.1"], evidence="Captured length < claimed TCP header length"),
    "TCP_HEADER_LENGTH_EXCEEDS_SEGMENT": dict(
        en=dict(title="TCP header exceeds captured segment", detail="The Data Offset claims a header longer than the captured TCP segment.",
                  rec="Either the capture was truncated (snaplen) or the Data Offset is wrong. Compare against the IP Total Length to decide which."),
        zh=dict(title="TCP 报头长度超出已捕获报文段", detail="数据偏移声明的报头长度超过了实际捕获到的 TCP 报文段长度。",
                  rec="可能是抓包被截断（snaplen 过小），也可能是数据偏移字段本身错误。可与 IP 总长度对照判断。"),
        spec=["RFC 9293 §3.1"], evidence="Data Offset x 4 > captured TCP segment length"),
    "TCP_OPTION_PADDING_NONZERO": dict(
        en=dict(title="Non-zero bytes after EOL", detail="Bytes following the End of Option List marker are not zero, which violates the padding rule.",
                  rec="Per RFC 9293 the bytes after EOL must be zero. Non-zero padding suggests a non-conforming stack or a corrupted header. Report it as a data-quality issue."),
        zh=dict(title="EOL 之后存在非零字节", detail="选项列表结束标记之后的字节不全为零，违反填充规则。",
                  rec="按 RFC 9293，EOL 之后的字节必须为 0。非零填充通常来自不合规范的协议栈或报头被篡改，建议按数据质量问题上报。"),
        spec=["RFC 9293 §3.2"], evidence="Bytes after option kind 0 are non-zero"),
    "TCP_OPTION_HEADER_TRUNCATED": dict(
        en=dict(title="TCP option header is truncated", detail="An option Kind byte was present but the following Length byte is missing.",
                  rec="The capture is truncated inside the option area, or the sender emitted a malformed option. Increase snaplen and re-capture before drawing conclusions."),
        zh=dict(title="TCP 选项首部被截断", detail="存在选项类型字节，但缺少其后的长度字节。",
                  rec="抓包在选项区被截断，或发送端输出了畸形选项。应调大 snaplen 重抓后再下结论。"),
        spec=["RFC 9293 §3.2"], evidence="Option kind present without length byte"),
    "TCP_OPTION_LENGTH_INVALID": dict(
        en=dict(title="Invalid TCP option length", detail="An option declares a length smaller than the mandatory 2 bytes.",
                  rec="Treat the segment as malformed. Length 0 and 1 are undefined for multi-byte options and must not be interpreted. Confirm the capture offset is correct before blaming the sender."),
        zh=dict(title="TCP 选项长度非法", detail="某个选项声明的长度小于必需的 2 字节。",
                  rec="按畸形报文处理。多字节选项的长度 0 与 1 属未定义取值，不得继续解释。归因发送端之前，先确认抓包偏移正确。"),
        spec=["RFC 9293 §3.2"], evidence="Option Length < 2"),
    "TCP_OPTION_OVERRUN": dict(
        en=dict(title="TCP option exceeds header boundary", detail="An option length points beyond the end of the TCP header implied by the Data Offset.",
                  rec="The Data Offset and the option lengths disagree. Check whether the capture was truncated, or whether a device rewrote the header. Cross-check against the IP header length."),
        zh=dict(title="TCP 选项超出报头边界", detail="选项长度指向了数据偏移所确定的 TCP 报头范围之外。",
                  rec="数据偏移与选项长度互相矛盾。需确认是抓包截断还是有设备改写了报头，并与 IP 首部长度交叉验证。"),
        spec=["RFC 9293 §3.1"], evidence="Option end > Data Offset x 4"),
    "TCP_OPTION_LENGTH_UNEXPECTED": dict(
        en=dict(title="Unexpected TCP option length", detail="An option carries a length that differs from the length defined for its Kind.",
                  rec="Record the deviation and compare with the peer's behaviour. Known deviations exist for some vendor-specific options; otherwise treat it as an interoperability risk."),
        zh=dict(title="TCP 选项长度异常", detail="某个选项携带的长度与其 Kind 定义的长度不一致。",
                  rec="记录该偏差并与对端行为比对。部分厂商私有选项存在已知偏差；否则应按互操作风险处理。"),
        spec=["IANA TCP Option Kind Numbers"], evidence="Option length differs from registered length"),
    "TCP_SYN_OPTION_OUTSIDE_SYN": dict(
        en=dict(title="TCP negotiation option outside SYN", detail="An option that may only appear in a SYN (MSS, Window Scale, SACK Permitted) was found in another segment.",
                  rec="Confirm whether the segment was misclassified as non-SYN due to a corrupted flag field. If the flags are correct, the sender is non-conforming; the receiver must ignore such options."),
        zh=dict(title="非 SYN 报文中出现协商类选项", detail="本应仅出现在 SYN 中的选项（MSS、窗口扩大、允许 SACK）出现在其他报文段。",
                  rec="先确认是否因标志位被篡改而误判为非 SYN。若标志位正确，则发送端不合规范，接收端应忽略这些选项。"),
        spec=["RFC 9293 §3.7; RFC 7323 §2.2"], evidence="MSS/WS/SACK-Permitted option in a non-SYN segment"),
    "TCP_WS_SHIFT_GT14": dict(
        en=dict(title="Window scale shift exceeds 14", detail="The advertised Window Scale shift count is greater than 14.",
                  rec="RFC 7323 limits the shift to 14, so the effective window cannot exceed 1 GiB. Values above 14 must be treated as an invalid negotiation; verify the option bytes were captured correctly."),
        zh=dict(title="窗口扩大移位计数超过 14", detail="通告的窗口扩大移位计数大于 14。",
                  rec="RFC 7323 规定移位计数上限为 14，即有效窗口不得超过 1 GiB。大于 14 的取值应按协商无效处理，并核验选项字节是否捕获正确。"),
        spec=["RFC 7323 §2.2"], evidence="Window Scale shift > 14"),
    "TCP_SACK_LENGTH_INVALID": dict(
        en=dict(title="Invalid SACK option length", detail="The SACK option length is not consistent with the number of blocks it should carry.",
                  rec="A SACK option must be 2 + 8n bytes. Treat inconsistent lengths as malformed and ignore the block list; check whether the option was truncated in transit."),
        zh=dict(title="SACK 选项长度非法", detail="SACK 选项长度与其应携带的块数量不一致。",
                  rec="SACK 选项长度必须为 2 + 8n 字节。长度不一致按畸形处理并忽略块列表；同时排查选项是否在传输中被截断。"),
        spec=["RFC 2018"], evidence="SACK length not equal to 2 + 8n"),
    "TCP_UTO_ZERO_RESERVED": dict(
        en=dict(title="Zero TCP User Timeout value is reserved", detail="The User Timeout option carries a zero value, which is reserved.",
                  rec="RFC 5482 reserves the zero value. It is not fatal, but it means no recommended upper bound is expressed; note it if the connection shows long stalls."),
        zh=dict(title="TCP 用户超时取值为零（保留）", detail="用户超时选项携带了零值，该取值属保留。",
                  rec="RFC 5482 将零值定义为保留。并非致命问题，但表示未表达推荐的重传时间上限；若连接出现长时间停顿应一并记录。"),
        spec=["RFC 5482"], evidence="User Timeout value == 0"),
    "TCP_SYN_FIN_COMBINATION": dict(
        en=dict(title="SYN and FIN are both set", detail="A segment carries both the SYN and FIN flags.",
                  rec="This combination is illegal: SYN opens a connection and FIN closes one. It usually indicates a malformed segment, an off-path injection or a broken middlebox. RFC 9293 requires SYN and FIN not to be combined."),
        zh=dict(title="SYN 与 FIN 同时置位", detail="同一报文段同时带有 SYN 与 FIN 标志。",
                  rec="该组合非法：SYN 用于建立连接、FIN 用于关闭连接，通常意味着畸形报文、路径上注入或中间设备故障。RFC 9293 要求 SYN 与 FIN 不得同时出现。"),
        spec=["RFC 9293 §3.1"], evidence="SYN flag and FIN flag both set"),
    "TCP_URGENT_POINTER_WITHOUT_URG": dict(
        en=dict(title="Urgent Pointer is non-zero while URG is clear", detail="The Urgent Pointer field carries a non-zero value although the URG flag is not set.",
                  rec="The field is only meaningful when URG is set, so this is most likely a stale value rather than an active urgent-data indication. Modern stacks should not rely on URG at all."),
        zh=dict(title="URG 未置位但紧急指针非零", detail="URG 标志未置位，而紧急指针字段却携带非零取值。",
                  rec="该字段仅在 URG 置位时才有意义，因此多数情况是残留取值而非真实的紧急数据指示。现代协议栈不应再依赖 URG 机制。"),
        spec=["RFC 9293 §3.1"], evidence="Urgent Pointer != 0 and URG flag clear"),
    "CAPTURE_TRUNCATED": dict(
        en=dict(title="Captured frame is shorter than original frame", detail="The capture snaplen cut the frame short; some bytes were never recorded.",
                  rec="Re-capture with a larger snaplen. Every field-level conclusion for this frame is provisional, and checksum verification in particular will be inconclusive."),
        zh=dict(title="捕获帧长度小于原始帧长度", detail="抓包 snaplen 过小导致帧被截断，部分字节从未被记录。",
                  rec="应调大 snaplen 重新抓包。该帧的所有字段级结论均为暂定结果，尤其是校验和验证必然无法得出结论。"),
        spec=["pcap(3)"], evidence="captured_len < original_len"),
    "CAPTURE_METADATA": dict(
        en=dict(title="Capture metadata notice", detail="Informational notice about the capture file itself, for example a non-standard link type.",
                  rec="Check that the link type is handled by the decoder before interpreting the protocol stack. Unsupported link types are reported separately."),
        zh=dict(title="抓包元数据提示", detail="关于抓包文件本身的提示信息，例如使用了非标准链路类型。",
                  rec="需确认解码器已支持该链路类型后再解读协议栈；不支持的链路类型会单独报告。"),
        spec=["pcap(3)"], evidence="Capture-level metadata condition"),
    "DECODER_INTERNAL_ERROR": dict(
        en=dict(title="Packet decoder stopped safely", detail="An internal error occurred while decoding this packet; decoding was aborted for this packet only.",
                  rec="The decoder stopped at the offending field instead of reading out of bounds. Capture the file again to confirm reproducibility and report it with the packet index."),
        zh=dict(title="报文解码器已安全中止", detail="解码该报文时发生内部错误，解码仅在本报文上中止。",
                  rec="解码器在出错字段处停止而非越界读取。请重新抓包确认可复现性，并连同报文序号一并上报。"),
        spec=["—"], evidence="Decoder exception"),
    "ETHERNET_HEADER_TRUNCATED": dict(
        en=dict(title="Ethernet header truncated", detail="The captured data is shorter than the 14-byte Ethernet header.",
                  rec="Increase snaplen. Without a complete Ethernet header the EtherType and the frame offset base are unknown, so no protocol above layer 2 can be located reliably."),
        zh=dict(title="以太网首部被截断", detail="捕获的数据不足 14 字节的以太网首部。",
                  rec="应调大 snaplen。缺少完整以太网首部时无法确定 EtherType 与帧偏移基准，二层以上协议均无法可靠定位。"),
        spec=["IEEE 802.3"], evidence="captured_len < 14"),
    "VLAN_HEADER_TRUNCATED": dict(
        en=dict(title="VLAN tag truncated", detail="A VLAN tag was expected but the captured data ends inside it.",
                  rec="Increase snaplen. VLAN tags shift every upper-layer offset by 4 bytes each, so a truncated tag corrupts all field offsets above layer 2."),
        zh=dict(title="VLAN 标签被截断", detail="预期存在 VLAN 标签，但捕获数据在该标签内部即已结束。",
                  rec="应调大 snaplen。每个 VLAN 标签会使二层以上所有字段偏移整体后移 4 字节，标签截断将导致全部偏移错误。"),
        spec=["IEEE 802.1Q"], evidence="captured_len inside VLAN tag"),
    "LINKTYPE_NOT_SUPPORTED": dict(
        en=dict(title="Capture link type not yet supported", detail="The capture file uses a link type the decoder does not handle yet.",
                  rec="Identify the link type from the capture file header and convert it before analysis, for example with editcap -T. Until then only the raw bytes are meaningful."),
        zh=dict(title="暂不支持的抓包链路类型", detail="抓包文件使用了解码器尚未处理的链路类型。",
                  rec="先从抓包文件头识别链路类型并转换后再分析，例如使用 editcap -T 转换。在此之前只有原始字节具有意义。"),
        spec=["pcap(3)"], evidence="Unknown link type value"),
    "IPV4_HEADER_TRUNCATED": dict(
        en=dict(title="IPv4 header truncated", detail="The captured data ends inside the IPv4 header.",
                  rec="Increase snaplen. Without a complete IPv4 header the protocol number, lengths and header checksum cannot be validated."),
        zh=dict(title="IPv4 首部被截断", detail="捕获的数据在 IPv4 首部内部即已结束。",
                  rec="应调大 snaplen。缺少完整 IPv4 首部时无法校验协议号、长度字段与首部校验和。"),
        spec=["RFC 791 §3.1"], evidence="captured_len < IPv4 header length"),
    "IPV4_VERSION_INVALID": dict(
        en=dict(title="Invalid IPv4 version", detail="The Version field is not 4.",
                  rec="Confirm the capture offset is correct - a mis-aligned start produces this symptom. Otherwise the datagram is not IPv4 and must not be decoded as such."),
        zh=dict(title="IPv4 版本号非法", detail="版本字段取值不是 4。",
                  rec="先确认抓包偏移正确，从报文中间开始捕获会出现该现象。否则该数据报不是 IPv4，不得按 IPv4 解码。"),
        spec=["RFC 791 §3.1"], evidence="Version field != 4"),
    "IPV4_IHL_INVALID": dict(
        en=dict(title="Invalid IPv4 IHL", detail="The Internet Header Length is below 5, which is impossible for a valid IPv4 header.",
                  rec="Treat the datagram as malformed. With IHL < 5 the header would be shorter than the 20-byte minimum and no upper-layer offset can be derived."),
        zh=dict(title="IPv4 首部长度 IHL 非法", detail="首部长度小于 5，对合法的 IPv4 首部而言不可能。",
                  rec="按畸形数据报处理。IHL 小于 5 时首部短于 20 字节最小值，无法推导出上层协议偏移。"),
        spec=["RFC 791 §3.1"], evidence="IHL < 5"),
    "IPV4_OPTIONS_TRUNCATED": dict(
        en=dict(title="IPv4 header/options truncated", detail="The captured data ends inside the IPv4 header or its options.",
                  rec="Increase snaplen. IPv4 options are variable in length, so the transport-layer offset depends on the full option area being present."),
        zh=dict(title="IPv4 首部或选项被截断", detail="捕获数据在 IPv4 首部或其选项区内即已结束。",
                  rec="应调大 snaplen。IPv4 选项长度可变，传输层偏移取决于完整的选项区是否被捕获。"),
        spec=["RFC 791 §3.1"], evidence="captured_len < IHL x 4"),
    "IPV4_CHECKSUM_MISMATCH": dict(
        en=dict(title="IPv4 header checksum mismatch", detail="The recomputed IPv4 header checksum differs from the captured value.",
                  rec="Usually NIC checksum offload: the captured value is the placeholder written before the checksum was computed. Re-capture with transmit offload disabled to confirm."),
        zh=dict(title="IPv4 首部校验和不匹配", detail="重算的 IPv4 首部校验和与捕获取值不一致。",
                  rec="多数情况为网卡校验和卸载：捕获到的是校验和计算前的占位值。可关闭发送侧卸载后重抓确认。"),
        spec=["RFC 791 §3.1; RFC 1071"], evidence="Recomputed checksum != captured checksum field"),
    "IPV4_TOTAL_LENGTH_LT_HEADER": dict(
        en=dict(title="IPv4 total length smaller than header", detail="The Total Length field is smaller than the IPv4 header length implied by the IHL.",
                  rec="The datagram is malformed. This also invalidates the transport-layer payload length, so no TCP or UDP field can be trusted for this frame."),
        zh=dict(title="IPv4 总长度小于首部长度", detail="总长度字段小于由 IHL 推导出的 IPv4 首部长度。",
                  rec="该数据报畸形，同时也使传输层载荷长度失效，本帧的 TCP/UDP 字段均不可信。"),
        spec=["RFC 791 §3.1"], evidence="Total Length < IHL x 4"),
    "IPV4_PACKET_TRUNCATED": dict(
        en=dict(title="IPv4 datagram truncated in capture", detail="The captured data is shorter than the IPv4 Total Length announces.",
                  rec="Increase snaplen. The missing tail may contain the transport header or payload, so the protocol stack below IPv4 cannot be decoded."),
        zh=dict(title="IPv4 数据报在抓包中被截断", detail="捕获数据短于 IPv4 总长度所声明的长度。",
                  rec="应调大 snaplen。缺失的尾部可能包含传输层首部或载荷，导致 IPv4 以下的协议栈无法解码。"),
        spec=["RFC 791 §3.1"], evidence="captured_len < IP Total Length"),
    "IPV4_DF_AND_MF": dict(
        en=dict(title="DF and MF both set", detail="Don't Fragment and More Fragments are both set, which is an invalid combination.",
                  rec="A datagram may not be both unfragmentable and more-fragments. Treat it as malformed and check for corruption or off-path injection."),
        zh=dict(title="DF 与 MF 同时置位", detail="不分片 DF 与更多分片 MF 同时置位，属于非法组合。",
                  rec="报文不可能既不可分片又有后续分片。按畸形处理，并排查数据损坏或路径上注入。"),
        spec=["RFC 791 §3.2"], evidence="DF flag and MF flag both set"),
    "IPV4_RESERVED_FLAG": dict(
        en=dict(title="IPv4 reserved fragment flag is set", detail="The reserved bit in the IPv4 flags field is set.",
                  rec="RFC 791 requires this bit to be zero. Non-zero values indicate a non-conforming implementation or corruption."),
        zh=dict(title="IPv4 保留标志位置位", detail="IPv4 标志字段中的保留比特被置位。",
                  rec="RFC 791 要求该比特为 0。非零取值说明实现不合规范或数据被损坏。"),
        spec=["RFC 791 §3.2"], evidence="reserved flag bit set"),
    "IPV4_FRAGMENT": dict(
        en=dict(title="IPv4 fragmentation present", detail="This datagram is part of a fragmented IPv4 datagram.",
                  rec="Fragmented traffic must be reassembled before transport analysis, and the transport checksum can only be verified after reassembly. Capture the first fragment as well."),
        zh=dict(title="存在 IPv4 分片", detail="该数据报属于被分片的 IPv4 数据报。",
                  rec="分片流量必须在传输层分析前完成重组，传输层校验和也只有重组后才能验证。抓包时需包含首片。"),
        spec=["RFC 791 §3.2"], evidence="Fragment Offset != 0 or MF flag set"),
    "IPV4_OPTION_TRUNCATED": dict(
        en=dict(title="IPv4 option truncated", detail="An IPv4 option was declared but the captured data ends inside it.",
                  rec="Increase snaplen so the complete option area is captured; otherwise the transport-layer offset cannot be derived."),
        zh=dict(title="IPv4 选项被截断", detail="声明了某个 IPv4 选项，但捕获数据在该选项内部即已结束。",
                  rec="应调大 snaplen 以捕获完整选项区，否则无法推导传输层偏移。"),
        spec=["RFC 791 §3.1"], evidence="IPv4 option extends beyond captured data"),
    "IPV4_OPTION_LENGTH_INVALID": dict(
        en=dict(title="IPv4 option length invalid", detail="An IPv4 option declares a length that does not fit within the header.",
                  rec="Treat the datagram as malformed. Validate each option length against the remaining option area before advancing the cursor."),
        zh=dict(title="IPv4 选项长度非法", detail="某个 IPv4 选项声明的长度超出首部可容纳范围。",
                  rec="按畸形数据报处理。推进游标前应逐个校验选项长度是否落在剩余选项区内。"),
        spec=["RFC 791 §3.1"], evidence="IPv4 option length exceeds option area"),
    "IPV6_HEADER_TRUNCATED": dict(
        en=dict(title="IPv6 header truncated", detail="The captured data ends inside the fixed IPv6 header.",
                  rec="Increase snaplen. The IPv6 header is a fixed 40 bytes; without it the next-header value cannot be trusted."),
        zh=dict(title="IPv6 首部被截断", detail="捕获数据在固定长度的 IPv6 首部内部即已结束。",
                  rec="应调大 snaplen。IPv6 首部固定为 40 字节，缺失时无法信任下一首部取值。"),
        spec=["RFC 8200 §3"], evidence="captured_len < 40"),
    "IPV6_JUMBOGRAM_UNSUPPORTED": dict(
        en=dict(title="IPv6 payload length is zero", detail="The Payload Length is zero, which indicates a jumbogram that this decoder does not handle.",
                  rec="Jumbograms exceed 65535 bytes and require the Jumbo Payload option. Exclude them from the current analysis scope or add explicit support."),
        zh=dict(title="IPv6 载荷长度为 0", detail="载荷长度为 0，通常表示超大报文（jumbogram），当前解码器未处理该形式。",
                  rec="超大报文长度超过 65535 字节并依赖 Jumbo Payload 选项。可将其排除在当前分析范围之外，或补充显式支持。"),
        spec=["RFC 2675; RFC 8200 §3"], evidence="IPv6 Payload Length == 0"),
    "IPV6_FRAGMENT_HEADER_TRUNCATED": dict(
        en=dict(title="IPv6 Fragment header truncated", detail="The captured data ends inside the IPv6 Fragment extension header.",
                  rec="Increase snaplen. The fragment header carries the offset and identification needed for reassembly."),
        zh=dict(title="IPv6 分片首部被截断", detail="捕获数据在 IPv6 分片扩展首部内部即已结束。",
                  rec="应调大 snaplen。分片首部携带重组所需的偏移量与标识信息。"),
        spec=["RFC 8200 §4.5"], evidence="captured_len inside Fragment extension header"),
    "IPV6_AH_TRUNCATED": dict(
        en=dict(title="IPv6 AH header truncated", detail="The captured data ends inside the IPv6 Authentication Header.",
                  rec="Increase snaplen. The AH length field determines the size of the header and therefore the next-header offset."),
        zh=dict(title="IPv6 认证首部被截断", detail="捕获数据在 IPv6 认证首部内部即已结束。",
                  rec="应调大 snaplen。AH 首部的长度字段决定首部大小，进而决定下一首部偏移。"),
        spec=["RFC 4302"], evidence="captured_len inside Authentication Header"),
    "IPV6_EXTENSION_TRUNCATED": dict(
        en=dict(title="IPv6 extension header truncated", detail="The captured data ends inside an IPv6 extension header.",
                  rec="Increase snaplen. The extension header chain must be walked completely before the transport header can be located."),
        zh=dict(title="IPv6 扩展首部被截断", detail="捕获数据在某个 IPv6 扩展首部内部即已结束。",
                  rec="应调大 snaplen。必须完整遍历扩展首部链，才能定位传输层首部。"),
        spec=["RFC 8200 §4"], evidence="captured_len inside extension header"),
    "IPV6_EXTENSION_LENGTH_INVALID": dict(
        en=dict(title="IPv6 extension length exceeds capture", detail="An IPv6 extension header declares a length beyond the captured data.",
                  rec="Treat the datagram as malformed, or re-capture with a larger snaplen if truncation is the likely cause."),
        zh=dict(title="IPv6 扩展首部长度超出捕获范围", detail="某个 IPv6 扩展首部声明的长度超过了已捕获数据。",
                  rec="按畸形数据报处理；若截断可能性更大，可调大 snaplen 重新抓包。"),
        spec=["RFC 8200 §4"], evidence="extension header length > captured bytes"),
    "NON_INITIAL_FRAGMENT_NOT_DECODED": dict(
        en=dict(title="Non-initial IP fragment not passed to transport decoder", detail="This is a non-first fragment, so it does not contain a transport header and was not decoded further.",
                  rec="Reassemble the datagram before transport analysis. Verify the transport checksum only on the reassembled payload."),
        zh=dict(title="非首片未送入传输层解码", detail="本片不是首片，不含传输层首部，因此未继续解码。",
                  rec="需先完成数据报重组再进行传输层分析；传输层校验和也只能在重组后的载荷上验证。"),
        spec=["RFC 791 §3.2"], evidence="IPv4 fragment offset != 0 or IPv6 Fragment header present"),
    "UDP_HEADER_TRUNCATED": dict(
        en=dict(title="UDP header truncated", detail="The captured data ends before the full 8-byte UDP header.",
                  rec="Increase snaplen. Without the full header the UDP length and checksum cannot be validated."),
        zh=dict(title="UDP 首部被截断", detail="捕获数据在读完整 8 字节 UDP 首部之前即已结束。",
                  rec="应调大 snaplen。缺少完整首部时无法校验 UDP 长度与校验和。"),
        spec=["RFC 768"], evidence="captured_len < 8"),
    "UDP_LENGTH_LT8": dict(
        en=dict(title="Invalid UDP length", detail="The UDP Length field is smaller than the 8-byte minimum header size.",
                  rec="Treat the datagram as malformed. The length field also bounds the payload, so it must be validated before slicing."),
        zh=dict(title="UDP 长度非法", detail="UDP 长度字段小于 8 字节的首部最小值。",
                  rec="按畸形数据报处理。该长度字段同时限定载荷边界，切分前必须校验。"),
        spec=["RFC 768"], evidence="UDP Length < 8"),
    "UDP_TRUNCATED": dict(
        en=dict(title="UDP datagram truncated", detail="The captured data is shorter than the UDP Length field announces.",
                  rec="Increase snaplen. The payload shown is only a prefix of the real datagram."),
        zh=dict(title="UDP 数据报被截断", detail="捕获数据短于 UDP 长度字段所声明的长度。",
                  rec="应调大 snaplen。当前展示的载荷只是真实数据报的前缀。"),
        spec=["RFC 768"], evidence="captured_len < UDP Length"),
    "ARP_HEADER_TRUNCATED": dict(
        en=dict(title="ARP header truncated", detail="The captured data ends before the fixed 8-byte ARP header.",
                  rec="Increase snaplen. Without the full header the operation code and address lengths are unknown."),
        zh=dict(title="ARP 首部被截断", detail="捕获数据在读完整 8 字节 ARP 首部之前即已结束。",
                  rec="应调大 snaplen。缺少完整首部时无法确定操作码与地址长度。"),
        spec=["RFC 826"], evidence="captured_len < 8"),
    "ARP_ADDRESS_FIELDS_TRUNCATED": dict(
        en=dict(title="ARP address fields truncated", detail="The captured data ends inside the variable-length address portion of the ARP message.",
                  rec="Increase snaplen. The address area length depends on the hardware and protocol type fields, so it can only be derived after the header is complete."),
        zh=dict(title="ARP 地址字段被截断", detail="捕获数据在 ARP 报文可变长度的地址区内部即已结束。",
                  rec="应调大 snaplen。地址区长度取决于硬件类型与协议类型字段，只有首部完整后才能推导。"),
        spec=["RFC 826"], evidence="captured_len < 8 + 2x(hlen+plen)"),
}

# --------------------------------------------------------------------------
# 运维场景：把诊断码组织成面向现场的问题域
# --------------------------------------------------------------------------
SCENARIOS: list[dict[str, Any]] = [
    dict(
        id="handshake",
        en="Connection establishment and handshake", zh="连接建立与三次握手",
        en_desc="Validate the three-way handshake, option negotiation and sequence-space setup.",
        zh_desc="校验三次握手、选项协商与序列空间初始化是否正常。",
        codes=["TCP_SYN_FIN_COMBINATION", "TCP_OPTION_LENGTH_UNEXPECTED", "TCP_SYN_OPTION_OUTSIDE_SYN", "TCP_WS_SHIFT_GT14"],
        en_checks=["SYN and SYN-ACK carry MSS, Window Scale and SACK Permitted as expected.",
                   "The third handshake segment acknowledges the SYN with the correct sequence number.",
                   "Neither side sets SYN and FIN together, and no negotiation option appears outside a SYN."],
        zh_checks=["SYN 与 SYN-ACK 应按预期携带 MSS、窗口扩大与允许 SACK 选项。",
                   "第三次握手报文的确认号应正确确认对端的 SYN。",
                   "任一端都不得同时置位 SYN 与 FIN，协商类选项也不得出现在非 SYN 报文中。"],
        en_advice="If the handshake stalls, capture the full SYN exchange with a larger snaplen before tuning anything else.",
        zh_advice="若握手停滞，应先以更大的 snaplen 抓取完整的 SYN 交互，再做其他调整。"),
    dict(
        id="window",
        en="Window, scaling and throughput", zh="窗口、窗口扩大与吞吐",
        en_desc="Assess the advertised window, the negotiated scale factor and the resulting effective window.",
        zh_desc="评估通告窗口、协商出的扩大因子以及由此得到的有效窗口。",
        codes=["TCP_ZERO_WINDOW", "TCP_WS_SHIFT_GT14"],
        en_checks=["Raw Window value per segment and the negotiated Window Scale shift per direction.",
                   "Effective window is derivable only after both SYNs exchanged the Window Scale option.",
                   "A zero window persists only when the receiver application stops draining its socket buffer."],
        zh_checks=["逐报文的原始 Window 取值，以及按方向协商出的窗口扩大移位计数。",
                   "只有在双方 SYN 都交换了窗口扩大选项后，有效窗口才可推导。",
                   "零窗口持续出现，只可能是接收端应用不再读取套接字缓冲区。"],
        en_advice="Use the effective window divided by the measured RTT to estimate the per-connection throughput ceiling: window / RTT is the hard limit set by flow control.",
        zh_advice="用「有效窗口 ÷ 实测 RTT」估算单连接吞吐上限：窗口除以 RTT 就是流控给出的硬上限。"),
    dict(
        id="reliability",
        en="Reliability, retransmission and sequence space", zh="可靠性、重传与序列空间",
        en_desc="Identify retransmissions, duplicate acknowledgements and sequence-space anomalies.",
        zh_desc="识别重传、重复确认与序列空间异常。",
        codes=["TCP_CHECKSUM_MISMATCH", "TCP_CHECKSUM_INCOMPLETE", "TCP_URGENT_POINTER_WITHOUT_URG"],
        en_checks=["Retransmission candidates: same sequence range sent more than once.",
                   "Duplicate ACK candidates: the same acknowledgement repeated on a segment that carries data.",
                   "Sequence numbers compared modulo 2^32, never with plain greater/less."],
        zh_checks=["重传候选：同一序列区间被发送了多次。",
                   "重复确认候选：携带数据的报文重复确认了同一确认号。",
                   "序列号一律按模 2³² 比较，禁止直接使用大小比较。"],
        en_advice="Rule out checksum offload before concluding that a retransmission was caused by corruption.",
        zh_advice="在下结论说重传由数据损坏引起之前，先排除校验和卸载的影响。"),
    dict(
        id="options",
        en="TCP options and extension negotiation", zh="TCP 选项与扩展协商",
        en_desc="Check every option kind for correct length, placement and negotiation context.",
        zh_desc="逐项检查每个选项类型的长度、位置与协商上下文。",
        codes=["TCP_OPTION_LENGTH_INVALID", "TCP_OPTION_OVERRUN", "TCP_OPTION_HEADER_TRUNCATED", "TCP_OPTION_PADDING_NONZERO",
               "TCP_SACK_LENGTH_INVALID", "TCP_UTO_ZERO_RESERVED", "TCP_SYN_OPTION_OUTSIDE_SYN"],
        en_checks=["Each option's Length byte covers Kind + Length + data and stays inside the header.",
                   "Bytes after the EOL option are zero.",
                   "SACK blocks are 8 bytes each and the Right Edge is inclusive."],
        zh_checks=["每个选项的长度字节应覆盖 Kind + Length + 数据，且整体位于报头范围内。",
                   "EOL 选项之后的字节必须全部为零。",
                   "SACK 块每块 8 字节，右边界为闭区间。"],
        en_advice="Unknown option kinds must be preserved verbatim with their byte range; never silently drop them.",
        zh_advice="未知选项类型必须原样保留其字节区间，绝不能静默丢弃。"),
    dict(
        id="integrity",
        en="Integrity and checksum verification", zh="完整性与校验和验证",
        en_desc="Validate IPv4 and TCP checksums and distinguish real corruption from capture offload.",
        zh_desc="校验 IPv4 与 TCP 校验和，并区分真实损坏与抓包卸载假象。",
        codes=["TCP_CHECKSUM_MISMATCH", "TCP_CHECKSUM_INCOMPLETE", "IPV4_CHECKSUM_MISMATCH"],
        en_checks=["Checksum status is reported per direction: sending side may be affected by offload.",
                   "A checksum can only be verified when the complete segment and both IP addresses are present.",
                   "Verification is reported as a distinct derived field, never mixed into the raw checksum value."],
        zh_checks=["校验和按方向分别报告：发送侧可能受卸载影响。",
                   "只有在报文段完整且源/目的地址齐备时才能完成校验和验证。",
                   "校验结果作为独立的推导字段呈现，不与报文中的原始校验和取值混同。"],
        en_advice="Re-capture with transmit checksum offload disabled before treating a mismatch as evidence of corruption.",
        zh_advice="在把校验和不匹配当作数据损坏的证据之前，应关闭发送侧校验和卸载重新抓包。"),
    dict(
        id="malformed",
        en="Malformed and truncated segments", zh="畸形与截断报文",
        en_desc="Find length inconsistencies and truncated headers, and decide whether they are capture artefacts.",
        zh_desc="定位长度不一致与被截断的首部，并判断其属于抓包假象还是真实畸形。",
        codes=["TCP_HEADER_TRUNCATED", "TCP_HEADER_LENGTH_EXCEEDS_SEGMENT", "TCP_DATA_OFFSET_LT5", "TCP_DATA_OFFSET_GT15",
               "TCP_ZERO_DATA_OFFSET", "TCP_RESERVED_NONZERO", "TCP_OPTION_LENGTH_INVALID", "TCP_OPTION_OVERRUN"],
        en_checks=["Data Offset is within 5..15 and does not exceed the captured segment.",
                   "Every length field is validated against the available bytes before it is used.",
                   "Capture truncation and protocol malformation are reported as different conditions."],
        zh_checks=["数据偏移取值在 5–15 之间，且不超过已捕获报文段长度。",
                   "每个长度字段在被使用前，都必须先与可用字节数校验。",
                   "抓包截断与协议畸形必须作为不同性质的问题分别报告。"],
        en_advice="Never let a malformed length drive an allocation or a slice; bound every read by the captured length.",
        zh_advice="绝不能让畸形长度驱动内存分配或数据切片；每次读取都必须以捕获长度为上界。"),
    dict(
        id="fragmentation",
        en="Fragmentation and encapsulation", zh="分片与封装",
        en_desc="Handle IP fragmentation and tunnel encapsulation without misplacing field offsets.",
        zh_desc="正确处理 IP 分片与隧道封装，避免字段偏移错位。",
        codes=["IPV4_FRAGMENT", "NON_INITIAL_FRAGMENT_NOT_DECODED", "IPV4_PACKET_TRUNCATED", "IPV4_TOTAL_LENGTH_LT_HEADER",
               "IPV4_IHL_INVALID", "IPV4_OPTIONS_TRUNCATED", "IPV6_EXTENSION_TRUNCATED", "IPV6_FRAGMENT_HEADER_TRUNCATED",
               "IPV6_EXTENSION_LENGTH_INVALID"],
        en_checks=["Transport-layer offsets are derived from IHL x 4, never assumed to be 20 bytes.",
                   "The IPv6 extension header chain is walked completely before the transport header is located.",
                   "Tunnel encapsulations are unwrapped recursively, recomputing offsets at each layer."],
        zh_checks=["传输层偏移一律由 IHL × 4 推导，不得假设为 20 字节。",
                   "必须完整遍历 IPv6 扩展首部链后才能定位传输层首部。",
                   "隧道封装需要递归剥离，每一层都重新计算偏移。"],
        en_advice="Reassemble fragments before transport analysis, and capture the first fragment as well.",
        zh_advice="传输层分析前先完成分片重组，并确保抓包包含首片。"),
    dict(
        id="teardown",
        en="Connection teardown and reset", zh="连接关闭与复位",
        en_desc="Interpret FIN/RST sequences and identify who aborted the connection and why.",
        zh_desc="解读 FIN/RST 序列，判断是哪一端中止了连接以及原因。",
        codes=["TCP_RST", "TCP_SYN_FIN_COMBINATION"],
        en_checks=["A normal close sends FIN from each side; the last ACK completes the sequence space.",
                   "A RST aborts immediately and leaves the connection in CLOSED.",
                   "FIN and ACK each consume one sequence number."],
        zh_checks=["正常关闭由双方各发一个 FIN，最后一个 ACK 完成序列空间交接。",
                   "RST 会立即中止连接，状态直接转入 CLOSED。",
                   "FIN 与 ACK 各占用一个序列号。"],
        en_advice="Correlate the RST with idle timeouts, firewall injection and application restarts on both ends.",
        zh_advice="将 RST 与空闲超时、防火墙注入以及两端应用重启事件做时间对齐分析。"),
]


# --------------------------------------------------------------------------
# 应用函数
# --------------------------------------------------------------------------
def _field_term(layer: str, name: str) -> dict[str, Any] | None:
    t = FIELD_TERMS.get((layer, name))
    if t:
        return t
    # 退化：同名字段跨层复用（例如 UDP 与 TCP 的 Source Port）
    for (l, n), v in FIELD_TERMS.items():
        if n == name:
            return v
    return None


def _apply_field(f: dict[str, Any]) -> None:
    t = _field_term(f.get("layer", ""), f.get("name", ""))
    if not t:
        return
    f["name_en"] = t["en"]
    f["name_zh"] = t["zh"]
    f["desc_en"] = t.get("desc_en", "")
    f["desc_zh"] = t.get("desc_zh", "")
    if t.get("spec"):
        f["spec_refs"] = [t["spec"]]
    f["canonical_id"] = t.get("id", f.get("id"))


def _apply_diag(d: dict[str, Any]) -> None:
    t = DIAG_TERMS.get(d.get("code", ""))
    if not t:
        return
    en, zh = t.get("en", {}), t.get("zh", {})
    d["title_en"] = en.get("title", d.get("title", ""))
    d["title_zh"] = zh.get("title", "")
    d["detail_en"] = en.get("detail", d.get("detail", ""))
    d["detail_zh"] = zh.get("detail", "")
    d["recommendation_en"] = en.get("rec") or d.get("recommendation") or ""
    d["recommendation_zh"] = zh.get("rec", "")
    d["spec_refs"] = t.get("spec", [])
    d["evidence"] = t.get("evidence", "")


def apply_i18n(report: dict[str, Any]) -> dict[str, Any]:
    """就地补全双语字段与诊断文案，并附加场景目录。"""
    for p in report.get("packets", []):
        for f in p.get("fields", []):
            _apply_field(f)
        for d in p.get("diagnostics", []):
            _apply_diag(d)
    for s in report.get("sessions", []):
        for d in s.get("issues", []) or []:
            if isinstance(d, dict):
                _apply_diag(d)
    report["scenarios"] = scenario_catalog()
    report["i18n"] = {
        "locales": ["zh-CN", "en-US"],
        "default_locale": "zh-CN",
        "field_terms": len(FIELD_TERMS),
        "diagnostic_terms": len(DIAG_TERMS),
        "scenarios": len(SCENARIOS),
    }
    return report


def scenario_catalog() -> list[dict[str, Any]]:
    out = []
    for s in SCENARIOS:
        out.append({
            "id": s["id"], "name_en": s["en"], "name_zh": s["zh"],
            "desc_en": s["en_desc"], "desc_zh": s["zh_desc"],
            "diagnostic_codes": s["codes"],
            "checks_en": s["en_checks"], "checks_zh": s["zh_checks"],
            "advice_en": s["en_advice"], "advice_zh": s["zh_advice"],
        })
    return out


def scenario_by_id(sid: str) -> dict[str, Any] | None:
    for s in SCENARIOS:
        if s["id"] == sid:
            return s
    return None


def filter_report_by_scenario(report: dict[str, Any], sid: str) -> dict[str, Any]:
    """按运维场景过滤诊断，只保留与该场景相关的诊断项。"""
    sc = scenario_by_id(sid)
    if not sc:
        return report
    keep = set(sc["codes"])
    for p in report.get("packets", []):
        p["diagnostics"] = [d for d in p.get("diagnostics", []) if d.get("code") in keep]
        p["scenario"] = sid
    for s in report.get("sessions", []):
        s["issues"] = [d for d in (s.get("issues") or []) if isinstance(d, dict) and d.get("code") in keep]
    report["scenario"] = {"id": sc["id"], "name_en": sc["en"], "name_zh": sc["zh"],
                          "checks_en": sc["en_checks"], "checks_zh": sc["zh_checks"],
                          "advice_en": sc["en_advice"], "advice_zh": sc["zh_advice"]}
    return report
