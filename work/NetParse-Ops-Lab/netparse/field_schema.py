"""Versioned field identifiers for the TCP wire and derived-field contract."""
from __future__ import annotations
import re

TCP_FIELD_SCHEMA_VERSION = "1.0.0"
TCP_FIELD_SCHEMA = {
    "tcp.source_port": {
        "name_en": "Source Port",
        "name_zh": "源端口",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 16,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header",
        "repeatable": false
    },
    "tcp.destination_port": {
        "name_en": "Destination Port",
        "name_zh": "目的端口",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 16,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header",
        "repeatable": false
    },
    "tcp.sequence_number": {
        "name_en": "Sequence Number",
        "name_zh": "序列号",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 32,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header",
        "repeatable": false
    },
    "tcp.acknowledgment_number": {
        "name_en": "Acknowledgment Number",
        "name_zh": "确认号",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 32,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header",
        "repeatable": false
    },
    "tcp.data_offset": {
        "name_en": "Data Offset",
        "name_zh": "数据偏移",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 4,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.reserved": {
        "name_en": "Reserved",
        "name_zh": "保留位",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 3,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.ae": {
        "name_en": "AE (Accurate ECN)",
        "name_zh": "准确 ECN 标志",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 9768 §3.1.1; IANA TCP Header Flags",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.cwr": {
        "name_en": "Flag CWR",
        "name_zh": "拥塞窗口减小标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 3168; RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.ece": {
        "name_en": "Flag ECE",
        "name_zh": "ECN 回显标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 3168; RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.urg": {
        "name_en": "Flag URG",
        "name_zh": "紧急指针有效标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.ack": {
        "name_en": "Flag ACK",
        "name_zh": "确认标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.psh": {
        "name_en": "Flag PSH",
        "name_zh": "推送标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.rst": {
        "name_en": "Flag RST",
        "name_zh": "复位标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.syn": {
        "name_en": "Flag SYN",
        "name_zh": "同步序列号标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.flags.fin": {
        "name_en": "Flag FIN",
        "name_zh": "发送结束标志",
        "layer": "TCP Flags",
        "category": "wire",
        "width_bits": 1,
        "source": "RFC 9293",
        "offset_basis": "tcp_header_bit",
        "repeatable": false
    },
    "tcp.window": {
        "name_en": "Window",
        "name_zh": "窗口",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 16,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header",
        "repeatable": false
    },
    "tcp.checksum": {
        "name_en": "Checksum",
        "name_zh": "校验和",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 16,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header",
        "repeatable": false
    },
    "tcp.urgent_pointer": {
        "name_en": "Urgent Pointer",
        "name_zh": "紧急指针",
        "layer": "TCP",
        "category": "wire",
        "width_bits": 16,
        "source": "RFC 9293 §3.1",
        "offset_basis": "tcp_header",
        "repeatable": false
    },
    "tcp.option.kind": {
        "name_en": "Option Kind",
        "name_zh": "选项类型",
        "layer": "TCP Option",
        "category": "wire",
        "width_bits": 8,
        "source": "RFC 9293 §3.1; IANA TCP Option Kind Numbers",
        "offset_basis": "option_start",
        "repeatable": true
    },
    "tcp.option.length": {
        "name_en": "Option Length",
        "name_zh": "选项长度",
        "layer": "TCP Option",
        "category": "wire",
        "width_bits": 8,
        "source": "RFC 9293 §3.1; IANA TCP Option Kind Numbers",
        "offset_basis": "option_start",
        "repeatable": true
    },
    "tcp.option.iana_status": {
        "name_en": "IANA Option Status",
        "name_zh": "IANA 注册状态",
        "layer": "TCP Option",
        "category": "registry",
        "width_bits": "string",
        "source": "IANA TCP Option Kind Numbers",
        "offset_basis": "option_start",
        "repeatable": true
    },
    "tcp.option.value.raw": {
        "name_en": "Option Value",
        "name_zh": "选项原始值",
        "layer": "TCP Option",
        "category": "raw",
        "width_bits": "variable",
        "source": "IANA TCP Option Kind Numbers",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.value.truncated": {
        "name_en": "Option Value (truncated)",
        "name_zh": "截断的选项值",
        "layer": "TCP Option",
        "category": "raw",
        "width_bits": "variable",
        "source": "RFC 9293 §3.1",
        "offset_basis": "captured_option_remainder",
        "repeatable": true
    },
    "tcp.option.padding.after_eol": {
        "name_en": "Option Padding After EOL",
        "name_zh": "EOL 后填充",
        "layer": "TCP Option",
        "category": "padding",
        "width_bits": "variable",
        "source": "RFC 9293 §3.1",
        "offset_basis": "option_area_remainder",
        "repeatable": false
    },
    "tcp.option.mss.value": {
        "name_en": "MSS Value",
        "name_zh": "最大报文段长度",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 16,
        "source": "RFC 9293; RFC 6691",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.window_scale.shift": {
        "name_en": "Window Scale Shift",
        "name_zh": "窗口缩放位数",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 8,
        "source": "RFC 7323 §2.2",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.sack.permitted": {
        "name_en": "SACK Permitted",
        "name_zh": "允许选择确认",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 0,
        "source": "RFC 2018",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.sack.block.left_edge": {
        "name_en": "SACK Block Left Edge",
        "name_zh": "SACK 块左边界",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 32,
        "source": "RFC 2018",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.sack.block.right_edge": {
        "name_en": "SACK Block Right Edge",
        "name_zh": "SACK 块右边界",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 32,
        "source": "RFC 2018",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.sack.data.invalid": {
        "name_en": "SACK Option Data",
        "name_zh": "无效 SACK 选项数据",
        "layer": "TCP Option",
        "category": "raw_invalid",
        "width_bits": "variable",
        "source": "RFC 2018",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.timestamp.value": {
        "name_en": "Timestamp Value",
        "name_zh": "时间戳值",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 32,
        "source": "RFC 7323",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.timestamp.echo_reply": {
        "name_en": "Timestamp Echo Reply",
        "name_zh": "时间戳回显应答",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 32,
        "source": "RFC 7323",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.md5.signature": {
        "name_en": "TCP MD5 Signature",
        "name_zh": "TCP MD5 签名",
        "layer": "TCP Option",
        "category": "raw_authenticator",
        "width_bits": 128,
        "source": "RFC 2385",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.uto.granularity": {
        "name_en": "UTO Granularity",
        "name_zh": "用户超时粒度",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 1,
        "source": "RFC 5482",
        "offset_basis": "option_value_bit",
        "repeatable": true
    },
    "tcp.option.uto.timeout_value": {
        "name_en": "UTO Timeout Value",
        "name_zh": "用户超时数值",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 15,
        "source": "RFC 5482",
        "offset_basis": "option_value_bit",
        "repeatable": true
    },
    "tcp.option.ao.key_id": {
        "name_en": "TCP-AO Key ID",
        "name_zh": "TCP-AO 密钥编号",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 8,
        "source": "RFC 5925",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.ao.rnext_key_id": {
        "name_en": "TCP-AO RNextKeyID",
        "name_zh": "TCP-AO 下一密钥编号",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 8,
        "source": "RFC 5925",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.ao.mac": {
        "name_en": "TCP-AO MAC",
        "name_zh": "TCP-AO 消息认证码",
        "layer": "TCP Option",
        "category": "raw_authenticator",
        "width_bits": "variable",
        "source": "RFC 5925",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.mptcp.subtype": {
        "name_en": "MPTCP Subtype",
        "name_zh": "MPTCP 子类型",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 4,
        "source": "RFC 8684",
        "offset_basis": "option_value_bit",
        "repeatable": true
    },
    "tcp.option.mptcp.flags": {
        "name_en": "MPTCP Flags",
        "name_zh": "MPTCP 标志",
        "layer": "TCP Option",
        "category": "wire_decoded",
        "width_bits": 4,
        "source": "RFC 8684",
        "offset_basis": "option_value_bit",
        "repeatable": true
    },
    "tcp.option.mptcp.data": {
        "name_en": "MPTCP Data",
        "name_zh": "MPTCP 数据",
        "layer": "TCP Option",
        "category": "raw_or_subtype_data",
        "width_bits": "variable",
        "source": "RFC 8684",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.accecn.ee0b": {
        "name_en": "AccECN EE0B",
        "name_zh": "AccECN E0 字节计数器",
        "layer": "TCP Option",
        "category": "wire_decoded_counter",
        "width_bits": 24,
        "source": "RFC 9768 §3.2.3.1",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.accecn.eceb": {
        "name_en": "AccECN ECEB",
        "name_zh": "AccECN CE 字节计数器",
        "layer": "TCP Option",
        "category": "wire_decoded_counter",
        "width_bits": 24,
        "source": "RFC 9768 §3.2.3.1",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.accecn.ee1b": {
        "name_en": "AccECN EE1B",
        "name_zh": "AccECN E1 字节计数器",
        "layer": "TCP Option",
        "category": "wire_decoded_counter",
        "width_bits": 24,
        "source": "RFC 9768 §3.2.3.1",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.option.accecn.padding": {
        "name_en": "AccECN Trailing Padding",
        "name_zh": "AccECN 尾部填充",
        "layer": "TCP Option",
        "category": "padding",
        "width_bits": "variable",
        "source": "RFC 9768 §3.2.3",
        "offset_basis": "option_value_remainder",
        "repeatable": true
    },
    "tcp.option.fast_open.cookie": {
        "name_en": "Fast Open Cookie",
        "name_zh": "TCP Fast Open Cookie",
        "layer": "TCP Option",
        "category": "opaque_cookie",
        "width_bits": "variable",
        "source": "RFC 7413 §4.1.1 and verified Erratum 4239",
        "offset_basis": "option_value",
        "repeatable": true
    },
    "tcp.derived.header_length": {
        "name_en": "TCP Header Length (derived)",
        "name_zh": "TCP 首部长度（派生）",
        "layer": "TCP",
        "category": "derived",
        "width_bits": 0,
        "source": "RFC 9293 §3.1",
        "offset_basis": "derived_from_data_offset",
        "repeatable": false
    },
    "tcp.derived.segment_length": {
        "name_en": "TCP Segment Length (derived)",
        "name_zh": "TCP 段长度（解码字节）",
        "layer": "TCP",
        "category": "derived",
        "width_bits": 0,
        "source": "Derived from captured TCP bytes",
        "offset_basis": "decoded_segment",
        "repeatable": false
    },
    "tcp.derived.segment_length.declared": {
        "name_en": "TCP Segment Length (declared)",
        "name_zh": "TCP 段声明长度",
        "layer": "TCP",
        "category": "derived",
        "width_bits": 0,
        "source": "Derived from IP length",
        "offset_basis": "ip_declared_payload",
        "repeatable": false
    },
    "tcp.derived.segment_length.captured": {
        "name_en": "TCP Segment Length (captured)",
        "name_zh": "TCP 段捕获长度",
        "layer": "TCP",
        "category": "derived",
        "width_bits": 0,
        "source": "Capture metadata",
        "offset_basis": "captured_tcp_bytes",
        "repeatable": false
    },
    "tcp.derived.payload_offset.frame": {
        "name_en": "TCP Payload Offset (frame, derived)",
        "name_zh": "TCP 负载帧偏移（派生）",
        "layer": "TCP",
        "category": "derived",
        "width_bits": 0,
        "source": "Derived from Data Offset",
        "offset_basis": "absolute_frame_offset",
        "repeatable": false
    },
    "tcp.derived.payload_length": {
        "name_en": "TCP Payload Length",
        "name_zh": "TCP 负载长度",
        "layer": "TCP",
        "category": "derived",
        "width_bits": 0,
        "source": "Derived from captured TCP header and bytes",
        "offset_basis": "captured_payload",
        "repeatable": false
    },
    "tcp.derived.checksum_verification": {
        "name_en": "TCP Checksum Verification (derived)",
        "name_zh": "TCP 校验和验证（派生）",
        "layer": "TCP Verification",
        "category": "derived_status",
        "width_bits": 0,
        "source": "RFC 9293 §3.1",
        "offset_basis": "checksum_calculation",
        "repeatable": false
    },
    "tcp.session.effective_window": {
        "name_en": "Effective Window (derived)",
        "name_zh": "有效接收窗口（派生）",
        "layer": "TCP Session Context",
        "category": "session_derived",
        "width_bits": 0,
        "source": "RFC 7323",
        "offset_basis": "negotiated_window_scale",
        "repeatable": false
    }
}

_FIELD_ID_BY_KEY = {
    ("TCP", "Source Port"): "tcp.source_port",
    ("TCP", "Destination Port"): "tcp.destination_port",
    ("TCP", "Sequence Number"): "tcp.sequence_number",
    ("TCP", "Acknowledgment Number"): "tcp.acknowledgment_number",
    ("TCP", "Data Offset"): "tcp.data_offset",
    ("TCP", "Reserved"): "tcp.reserved",
    ("TCP", "AE (Accurate ECN)"): "tcp.ae",
    ("TCP", "Window"): "tcp.window",
    ("TCP", "Checksum"): "tcp.checksum",
    ("TCP", "Urgent Pointer"): "tcp.urgent_pointer",
    ("TCP", "TCP Header Length (derived)"): "tcp.derived.header_length",
    ("TCP", "TCP Segment Length (derived)"): "tcp.derived.segment_length",
    ("TCP", "TCP Segment Length (declared)"): "tcp.derived.segment_length.declared",
    ("TCP", "TCP Segment Length (captured)"): "tcp.derived.segment_length.captured",
    ("TCP", "TCP Payload Offset (frame, derived)"): "tcp.derived.payload_offset.frame",
    ("TCP", "TCP Payload Length"): "tcp.derived.payload_length",
    ("TCP Verification", "TCP Checksum Verification (derived)"): "tcp.derived.checksum_verification",
    ("TCP Option", "Option Kind"): "tcp.option.kind",
    ("TCP Option", "Option Kind: End of Option List"): "tcp.option.kind",
    ("TCP Option", "Option: No-Operation"): "tcp.option.kind",
    ("TCP Option", "Option Length"): "tcp.option.length",
    ("TCP Option", "IANA Option Status"): "tcp.option.iana_status",
    ("TCP Option", "Option Value"): "tcp.option.value.raw",
    ("TCP Option", "Option Value (truncated)"): "tcp.option.value.truncated",
    ("TCP Option", "Option Padding After EOL"): "tcp.option.padding.after_eol",
    ("TCP Option", "MSS Value"): "tcp.option.mss.value",
    ("TCP Option", "Window Scale Shift"): "tcp.option.window_scale.shift",
    ("TCP Option", "SACK Permitted"): "tcp.option.sack.permitted",
    ("TCP Option", "SACK Option Data"): "tcp.option.sack.data.invalid",
    ("TCP Option", "Timestamp Value"): "tcp.option.timestamp.value",
    ("TCP Option", "Timestamp Echo Reply"): "tcp.option.timestamp.echo_reply",
    ("TCP Option", "TCP MD5 Signature"): "tcp.option.md5.signature",
    ("TCP Option", "UTO Granularity"): "tcp.option.uto.granularity",
    ("TCP Option", "UTO Timeout Value"): "tcp.option.uto.timeout_value",
    ("TCP Option", "TCP-AO Key ID"): "tcp.option.ao.key_id",
    ("TCP Option", "TCP-AO RNextKeyID"): "tcp.option.ao.rnext_key_id",
    ("TCP Option", "TCP-AO MAC"): "tcp.option.ao.mac",
    ("TCP Option", "MPTCP Subtype"): "tcp.option.mptcp.subtype",
    ("TCP Option", "MPTCP Flags"): "tcp.option.mptcp.flags",
    ("TCP Option", "MPTCP Data"): "tcp.option.mptcp.data",
    ("TCP Option", "AccECN Trailing Padding"): "tcp.option.accecn.padding",
    ("TCP Option", "Fast Open Cookie"): "tcp.option.fast_open.cookie",
    ("TCP Session Context", "Effective Window (derived)"): "tcp.session.effective_window",
}
_FLAG_IDS = {f"Flag {name}": f"tcp.flags.{name.lower()}" for name in ("CWR", "ECE", "URG", "ACK", "PSH", "RST", "SYN", "FIN")}
_ACCECN_IDS = {f"AccECN {name}": f"tcp.option.accecn.{name.lower()}" for name in ("EE0B", "ECEB", "EE1B")}


def tcp_field_id(layer: str, name: str) -> str | None:
    key = (layer, name)
    if key in _FIELD_ID_BY_KEY:
        return _FIELD_ID_BY_KEY[key]
    if layer == "TCP Flags":
        return _FLAG_IDS.get(name)
    if layer == "TCP Option":
        if name in _ACCECN_IDS:
            return _ACCECN_IDS[name]
        if re.fullmatch(r"SACK Block \d+ Left Edge", name):
            return "tcp.option.sack.block.left_edge"
        if re.fullmatch(r"SACK Block \d+ Right Edge", name):
            return "tcp.option.sack.block.right_edge"
    return None


def schema_for_field_id(field_id: str) -> dict | None:
    return TCP_FIELD_SCHEMA.get(field_id)
