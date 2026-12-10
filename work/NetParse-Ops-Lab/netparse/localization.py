from __future__ import annotations
import re

LAYER_ZH = {
    "Ethernet": "以太网", "Ethernet II": "以太网 II", "VLAN": "VLAN 标签",
    "IPv4": "IPv4", "IPv6": "IPv6", "IPv6 Fragment": "IPv6 分片扩展头",
    "IPv6 Extension": "IPv6 扩展头", "IPv4 Option": "IPv4 选项", "IPv4 Verification": "IPv4 校验",
    "TCP": "TCP", "TCP Flags": "TCP 控制标志", "TCP Option": "TCP 选项",
    "TCP Verification": "TCP 校验", "TCP Session Context": "TCP 会话上下文",
    "UDP": "UDP", "ARP": "ARP", "Linux SLL": "Linux cooked capture (SLL)",
    "Linux SLL2": "Linux cooked capture v2 (SLL2)",
}

FIELD_ZH = {
    "Destination MAC": "目的 MAC 地址", "Source MAC": "源 MAC 地址", "EtherType": "以太类型",
    "Version": "版本", "IHL": "首部长度（IHL）", "DSCP": "区分服务代码点（DSCP）", "ECN": "显式拥塞通知（ECN）",
    "Total Length": "总长度", "Identification": "标识", "Flags": "标志位", "Fragment Offset": "分片偏移",
    "TTL": "生存时间（TTL）", "Protocol": "上层协议号", "Header Checksum": "首部校验和",
    "Reserved Fragment Flag": "保留分片标志位", "Don't Fragment (DF)": "禁止分片（DF）", "More Fragments (MF)": "后续分片标志（MF）",
    "Source Address": "源 IP 地址", "Destination Address": "目的 IP 地址", "Traffic Class": "流量类别（Traffic Class）",
    "Flow Label": "流标签（Flow Label）", "Payload Length": "负载长度", "Next Header": "下一个首部",
    "Hop Limit": "跳数限制（Hop Limit）", "Source Port": "源端口", "Destination Port": "目的端口",
    "Sequence Number": "序列号（SEQ）", "Acknowledgment Number": "确认号（ACK）", "Data Offset": "数据偏移（Data Offset）",
    "Reserved": "保留位（Reserved）", "AE (Accurate ECN)": "准确 ECN 标志（AE）", "Window": "接收窗口（Window）",
    "Checksum": "校验和（Checksum）", "Urgent Pointer": "紧急指针（Urgent Pointer）",
    "Flag CWR": "拥塞窗口已减少（CWR）", "Flag ECE": "ECN 回显（ECE）", "Flag URG": "紧急指针有效（URG）",
    "Flag ACK": "确认字段有效（ACK）", "Flag PSH": "推送（PSH）", "Flag RST": "复位（RST）",
    "Flag SYN": "同步序列号（SYN）", "Flag FIN": "发送结束（FIN）",
    "TCP Header Length (derived)": "TCP 首部长度（推导值）", "TCP Segment Length (derived)": "TCP 段长度（推导值）",
    "TCP Segment Length (declared)": "TCP 段声明长度", "TCP Segment Length (captured)": "TCP 段捕获长度",
    "TCP Payload Offset (frame, derived)": "TCP 负载帧偏移（推导值）", "TCP Payload Length": "TCP 负载长度",
    "TCP Checksum Verification (derived)": "TCP 校验和验证结果（推导值）", "Effective Window (derived)": "有效窗口（推导值）",
    "Option Kind": "选项类型（Kind）", "Option Length": "选项长度（Length）", "Option Value": "选项值", "IANA Option Status": "IANA 注册状态",
    "MSS Value": "最大报文段大小（MSS）", "Window Scale Shift": "窗口扩大移位值（Shift）", "SACK Permitted": "允许选择性确认（SACK Permitted）",
    "SACK Option Data": "SACK 选项数据", "Timestamp Value": "时间戳值（TSval）", "Timestamp Echo Reply": "时间戳回显（TSecr）",
    "TCP MD5 Signature": "TCP MD5 认证摘要", "TCP-AO Key ID": "TCP-AO 密钥标识（KeyID）",
    "TCP-AO RNextKeyID": "TCP-AO 下一个密钥标识（RNextKeyID）", "TCP-AO MAC": "TCP-AO 消息认证码（MAC）",
    "MPTCP Subtype": "多路径 TCP 子类型", "MPTCP Flags": "多路径 TCP 标志位", "MPTCP Data": "多路径 TCP 数据",
    "Fast Open Cookie": "TCP Fast Open Cookie", "UTO Granularity": "用户超时粒度（G）", "UTO Timeout Value": "用户超时数值",
    "IANA Option Status": "IANA 注册状态",
    "TCP Option: No-Operation": "无操作选项（NOP）", "TCP Option Kind: End of Option List": "选项列表结束（EOL）",
    "Hardware Type": "硬件类型", "Protocol Type": "协议类型", "Hardware Address Length": "硬件地址长度",
    "Protocol Address Length": "协议地址长度", "Operation": "操作码", "Sender MAC": "发送方 MAC 地址",
    "Sender IPv4": "发送方 IPv4 地址", "Target MAC": "目标 MAC 地址", "Target IPv4": "目标 IPv4 地址",
    "Length": "长度", "SLL Protocol": "SLL 协议类型", "SLL2 Protocol": "SLL2 协议类型",
    "SLL2 Reserved": "SLL2 保留字段", "SLL2 Interface Index": "SLL2 接口索引",
    "SLL2 Hardware Type": "SLL2 硬件类型", "SLL2 Packet Type": "SLL2 报文类型",
    "SLL2 Address Length": "SLL2 链路地址长度", "SLL2 Address": "SLL2 链路地址",
    "IPv4 Header Checksum Verification (derived)": "IPv4 首部校验和验证（推导值）",
    "IPv6 Header Length": "IPv6 首部长度", "Destination Options Header Length": "目的选项扩展头长度",
    "TCP Option Data": "TCP 选项数据", "Option Data": "选项数据",
    "TCP Segment Length (derived)": "TCP 段长度（推导值）",
    "TCP Checksum Verification (derived)": "TCP 校验和验证（推导值）",
    "More Fragments": "后续分片标志（M）", "IPv4 Option: End": "IPv4 选项结束", "IPv4 Option: NOP": "IPv4 无操作选项",
}

DESCRIPTION_ZH = {
    "Source Port": "发送端 TCP 端口。", "Destination Port": "接收端 TCP 端口。",
    "Sequence Number": "本段首个数据字节的序列号；SYN 和 FIN 各消耗一个序列号。",
    "Acknowledgment Number": "确认方期望接收的下一个序列号；仅在 ACK 标志置位时有意义。",
    "Data Offset": "TCP 首部长度，以 32 位字为单位；最小值为 5（20 字节）。",
    "Reserved": "当前保留的 3 个控制位，必须为零。",
    "AE (Accurate ECN)": "准确 ECN 控制标志；历史上该位曾标记为 NS。",
    "Window": "线上原始 16 位接收窗口值；若双方在 SYN 中协商 Window Scale，非 SYN 段才按发送方移位值计算有效窗口。",
    "Checksum": "TCP 校验和，计算范围包含 IP 伪首部和整个 TCP 段。",
    "Urgent Pointer": "仅当 URG 标志置位时才有意义。",
    "Flag CWR": "发送方通知已降低拥塞窗口。", "Flag ECE": "ECN 回显标志。",
    "Flag URG": "紧急指针字段有效。", "Flag ACK": "确认号字段有效。", "Flag PSH": "推送标志。",
    "Flag RST": "复位连接标志。", "Flag SYN": "同步序列号并发起/确认连接建立。", "Flag FIN": "发送方不再发送数据，进入有序关闭流程。",
    "IANA Option Status": "该 TCP Option Kind 在 IANA 注册表中的状态；未知选项的数据仍按原始字节保留。",
    "MSS Value": "本端在 SYN 中通告的接收方向最大 TCP 数据长度，不等同于链路 MTU。",
    "Window Scale Shift": "窗口扩大移位值；有效窗口 = 原始 Window × 2^shift，且需双方在 SYN 中协商。",
    "SACK Permitted": "在 SYN 中声明支持选择性确认（SACK）。",
    "Timestamp Value": "发送方当前 TCP 时间戳值。", "Timestamp Echo Reply": "回显对端之前提供的时间戳。",
    "TCP Header Length (derived)": "由 Data Offset × 4 得到，不是额外线上字段。",
    "TCP Segment Length (declared)": "根据 IP 层声明长度扣除 IP 首部/扩展头计算；抓包截断时可能大于实际捕获长度。",
    "TCP Segment Length (captured)": "当前抓包中实际交给 TCP 解码器的字节数。",
    "TCP Payload Offset (frame, derived)": "从以太网帧起始位置计算的 TCP 负载首字节偏移。",
    "TCP Payload Length": "当前捕获到的 TCP 负载长度。",
    "TCP Checksum Verification (derived)": "使用对应 IP 伪首部计算得到的验证状态；校验失败也可能由发送端校验和卸载造成。",
    "Effective Window (derived)": "结合该发送方向 SYN 中通告的 Window Scale 得出的有效接收窗口。",
    "MSS 与 MTU 的区别": "MSS 是 TCP 数据长度参数；MTU/PMTU 属于链路/IP 路径约束，不是 TCP 首部字段。",
    "Checksum": "TCP 校验和覆盖 TCP 首部、TCP 负载以及由 IP 层地址/协议/长度构成的伪首部。",
    "Window": "发送方通告其愿意接收的后续 TCP 数据字节数；非 SYN 报文的有效值可能受 Window Scale 影响。",
    "Source MAC": "当前链路层帧的源 MAC 地址；经路由转发后通常会改变。",
    "Destination MAC": "当前链路层帧的目的 MAC 地址；它不是端到端目的 IP 地址。",
}

UNIT_ZH = {"port": "端口", "bytes": "字节", "bytes (unscaled raw field)": "字节（线上原始值，未扩大）", "32-bit words": "32 位字", "hops": "跳", "shift bits": "移位位数", "frame byte offset": "帧内字节偏移", "8-byte units": "8 字节单位"}

DIAGNOSTIC_ZH = {
    "TCP_STREAM_GAP": ("重组字节流存在序列空间缺口", "按序列号重建该方向字节流后，存在一段未被任何报文覆盖的区间；既可能是采集侧未抓到，也可能是网络真实丢包。", "不要基于该流给出完整的应用层结论；请关联第二观测点或以更大 snaplen 重新抓包。"),
    "TCP_STREAM_OVERLAP_CONFLICT": ("重叠区段字节内容不一致", "同一序列区间在不同报文段中携带了不同字节，正常 TCP 栈不会出现该情况。", "排查校验和卸载、旁路篡改与中间设备改写，关闭卸载后重新抓包验证。"),
    "TCP_STREAM_RETRANSMITTED": ("字节流中存在重传/重复字节", "部分字节被重复交付且内容一致，属于正常 TCP 重传行为。", "若重传频率偏高则排查链路丢包，否则无需处理。"),
    "TCP_STREAM_OUT_OF_ORDER": ("报文段乱序到达", "部分报文段的序列偏移低于此前已见到的段，属于乱序到达。", "路径乱序常见；若与高频重传同时出现，检查接口计数器后再归因应用。"),
    "TCP_STREAM_BASE_UNKNOWN": ("流偏移基准为首个观测数据段", "该方向未抓到初始 SYN，流偏移以首个观测数据字节为基准，绝对流位置无法给出。", "如需绝对流位置，请从 SYN 开始抓包或关联包含握手的观测点。"),
    "TCP_STREAM_SEQUENCE_AMBIGUOUS": ("TCP 序列号相对基准存在歧义", "至少一个报文段与当前流基准相差恰好 2^31，无法根据 TCP 序列号比较确定先后关系。", "不要依据受影响的偏移判断流顺序；缩短抓包时间窗并包含 SYN，或关联其他观测点。"),
    "CAPTURE_TRUNCATED": ("抓包帧被截断", "捕获长度小于原始帧长度，字段及校验结果可能不完整。", "提高 snaplen，并在问题链路两端重新采集完整报文。"),
    "TCP_HEADER_TRUNCATED": ("TCP 固定首部不完整", "当前捕获到的 TCP 数据不足 20 字节，无法完整读取固定首部。", "检查 snaplen、抓包截断和 IP 分片重组情况。"),
    "TCP_DATA_OFFSET_LT5": ("TCP Data Offset 小于最小值", "Data Offset 小于 5，声明的 TCP 首部短于 20 字节，属于格式异常。", "检查原始字节、报文构造及中间设备是否修改了报文。"),
    "TCP_HEADER_LENGTH_EXCEEDS_SEGMENT": ("TCP 首部长度超出当前段", "Data Offset 声明的首部长度大于当前捕获到的 TCP 段长度。", "先确认抓包是否截断，再判断报文是否格式异常。"),
    "TCP_OPTION_HEADER_TRUNCATED": ("TCP 选项头被截断", "选项 Kind 后缺少 Length 字节，无法安全继续解析该选项。", "检查 TCP Data Offset、抓包截断及报文生成端。"),
    "TCP_OPTION_LENGTH_INVALID": ("TCP 选项长度非法", "TCP 选项 Length 小于 2，违反选项编码格式。", "核对原始字节并检查设备固件或协议栈实现。"),
    "TCP_OPTION_OVERRUN": ("TCP 选项越过首部边界", "选项声明长度超出 Data Offset 所界定的 TCP 首部范围。", "检查 Data Offset 和选项长度是否一致。"),
    "TCP_ZERO_WINDOW": ("接收端通告零窗口", "该 TCP 段通告的接收窗口为零；发送端可能需要暂停新数据发送并等待窗口更新。", "检查接收端应用读取、socket 接收队列、内存压力及后续 Window Update。"),
    "TCP_RST": ("观察到 TCP RST", "该报文设置 RST 标志。RST 表示复位，不单独证明是防火墙或网络设备丢弃。", "确认 RST 发送方向、前序 SYN/ACK/数据及端点应用日志。"),
    "TCP_CHECKSUM_MISMATCH": ("TCP 校验和不匹配", "根据当前抓包字节及 IP 伪首部计算的校验和不匹配。发送端校验和卸载可能造成主机侧抓包显示假阳性。", "使用接收侧 TAP/SPAN 抓包交叉验证，确认卸载状态后再定性。"),
    "TCP_CHECKSUM_INCOMPLETE": ("TCP 校验和无法完整验证", "当前包被截断或分片，缺少计算完整校验和所需的字节。", "补充完整报文或完整分片集合。"),
    "TCP_RESERVED_NONZERO": ("TCP 保留位非零", "TCP 当前保留位出现非零值，应结合扩展定义和实际字节检查。", "核对当前标准位分配、端点协议栈及报文是否被篡改。"),
    "TCP_WS_SHIFT_GT14": ("Window Scale 移位值超出范围", "通告的移位值大于 RFC 7323 规定的最大可用值 14。", "检查 SYN 选项及对端 TCP 实现。"),
    "TCP_SYN_OPTION_OUTSIDE_SYN": ("SYN 协商选项出现在非 SYN 段", "该类选项通常仅在 SYN 阶段协商，非 SYN 段出现需要进一步核对。", "检查报文原始字节及协议实现；不要仅凭这一项认定攻击。"),
    "TCP_SYN_FIN_COMBINATION": ("SYN 与 FIN 同时置位", "控制标志组合异常，需核验报文来源与捕获完整性。", "检查流量是否为扫描、畸形报文或抓包损坏。"),
    "TCP_URGENT_POINTER_WITHOUT_URG": ("URG 未置位但 Urgent Pointer 非零", "URG 未置位时 Urgent Pointer 不具备正常语义。", "确认报文字段及发送端协议栈行为。"),
    "IPV4_FRAGMENT": ("发现 IPv4 分片", "当前数据报出现 MF 或非零 Fragment Offset；本版本尚未进行 IPv4 分片重组。", "检查全部分片是否完整到达，并在具备重组能力的分析器中复核。"),
    "NON_INITIAL_FRAGMENT_NOT_DECODED": ("非首片未交给传输层解码", "非首片不包含 TCP/UDP 固定首部，不能直接按 TCP/UDP 首部解释。", "获取完整分片集合后进行 IP 分片重组。"),
    "TCP_DATA_OFFSET_GT15": ("TCP Data Offset 超出 4 位字段范围", "Data Offset 字段为 4 bit，最大表示值为 15；该告警通常表示字段解码或数据源异常。", "核对原始报文和字段偏移，检查解析器版本。"),
    "TCP_ZERO_DATA_OFFSET": ("TCP Data Offset 为零", "TCP 首部长度无法为零，报文不符合 TCP 固定首部格式。", "核对原始字节、报文生成端及抓包完整性。"),
    "TCP_SACK_LENGTH_INVALID": ("TCP SACK 选项长度非法", "SACK 选项长度必须至少包含一个 8 字节块，且块长度必须是 8 字节的整数倍。", "核对 TCP Option Kind 5 的 Length 和原始字节。"),
    "TCP_OPTION_LENGTH_UNEXPECTED": ("TCP 选项长度与定义不符", "该 Option Kind 的 Length 与注册定义或当前解析规则不匹配。", "对照 IANA TCP Option Kind 注册表及对应 RFC 核查。"),
    "TCP_OPTION_PADDING_NONZERO": ("EOL 之后存在非零填充字节", "End of Option List 后的填充区域出现非零字节，需检查是否为异常填充或报文格式问题。", "查看原始 Options 字节并对照 Data Offset。"),
    "TCP_UTO_ZERO_RESERVED": ("TCP User Timeout 为零", "RFC 5482 将零 User Timeout 值保留。", "检查 TCP UTO Kind 28 的原始值和协商上下文。"),
    "TCP_CHECKSUM_MISMATCH": ("TCP 校验和不匹配", "根据当前抓包字节及 IP 伪首部计算的校验和不匹配；发送端校验和卸载可能造成主机侧抓包假阳性。", "在接收侧 TAP/SPAN 复采，并核对 checksum offload 后再定性。"),
    "TCP_SYN_OPTION_OUTSIDE_SYN": ("SYN 协商选项出现在非 SYN 报文", "Window Scale、SACK Permitted 等协商类选项通常在 SYN 阶段使用。", "核对报文原始字节和 TCP 实现；不要仅凭此项认定攻击。"),
    "TCP_SYN_FIN_COMBINATION": ("SYN 与 FIN 同时置位", "该控制标志组合异常，应核验报文生成端和抓包内容。", "检查扫描、畸形流量或报文损坏。"),
    "TCP_URGENT_POINTER_WITHOUT_URG": ("URG 未置位但 Urgent Pointer 非零", "URG 未置位时 Urgent Pointer 不具备通常定义的有效语义。", "核对 URG 标志与 Urgent Pointer 原始值。"),
    "TCP_WS_SHIFT_GT14": ("Window Scale 移位值超出范围", "RFC 7323 允许的有效移位值上限为 14。", "检查 SYN 中 Window Scale 选项以及端点协议栈。"),
    "TCP_HEADER_TRUNCATED": ("TCP 固定首部被截断", "当前抓包提供的 TCP 字节不足以完整解码固定首部。", "检查 snaplen、分片集合和抓包过滤配置。"),
    "TCP_OPTION_HEADER_TRUNCATED": ("TCP 选项头部被截断", "选项 Kind 后缺少 Length 字节，无法继续安全解码。", "检查 snaplen、Data Offset 和原始 Options 字节。"),
    "TCP_OPTION_LENGTH_INVALID": ("TCP 选项 Length 非法", "TCP 选项 Length 小于 2，违反选项编码要求。", "检查原始选项字节和报文生成端。"),
    "TCP_OPTION_OVERRUN": ("TCP 选项超过首部边界", "TCP Option Length 声明的字节数超出 Data Offset 所界定的选项区。", "核对 Data Offset、Option Length 和捕获完整性。"),
}


def field_localization(name: str, layer: str, description: str = "", unit: str | None = None) -> dict:
    name_zh = FIELD_ZH.get(name)
    if not name_zh:
        m = re.fullmatch(r"SACK Block (\d+) (Left|Right) Edge", name)
        if m:
            name_zh = f"SACK 块 {m.group(1)} {'左边界' if m.group(2) == 'Left' else '右边界'}"
        else:
            m = re.fullmatch(r"VLAN (\d+) (.*)", name)
            if m:
                tail = FIELD_ZH.get(m.group(2), m.group(2))
                name_zh = f"VLAN {m.group(1)} {tail}"
            elif name.startswith("Option Kind:"):
                name_zh = "选项类型：选项列表结束（EOL）"
            elif name.startswith("Flag "):
                name_zh = FIELD_ZH.get(name, name)
            else:
                name_zh = name
    return {
        "name_zh": name_zh,
        "layer_zh": LAYER_ZH.get(layer, layer),
        "description_zh": DESCRIPTION_ZH.get(name, description),
        "unit_zh": UNIT_ZH.get(unit or "", unit),
    }


def diagnostic_localization(code: str, title: str, detail: str, recommendation: str | None):
    zh = DIAGNOSTIC_ZH.get(code)
    return {
        "title_zh": zh[0] if zh else title,
        "detail_zh": zh[1] if zh else detail,
        "recommendation_zh": zh[2] if zh else (recommendation or ""),
    }
