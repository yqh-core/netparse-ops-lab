from __future__ import annotations
from ..models import FieldNode, Diagnostic
from ..field_schema import TCP_FIELD_SCHEMA_VERSION, tcp_field_id, schema_for_field_id

def hx(data: bytes) -> str:
    return data.hex(" ").upper()

def add_field(fields: list[FieldNode], name: str, layer: str, frame_offset: int, local_offset: int,
              bit_length: int, raw: bytes, value=None, raw_value=None, unit=None,
              description="", spec=None, status="ok", bit_in_byte=0, field_id=None):
    stable_id = field_id or tcp_field_id(layer, name)
    if stable_id is None:
        stable_id = name.lower().replace(" ", "_")
    schema_version = TCP_FIELD_SCHEMA_VERSION if schema_for_field_id(stable_id) is not None else None
    fields.append(FieldNode(
        id=stable_id, name=name, layer=layer,
        byte_offset=frame_offset + local_offset,
        bit_offset=(frame_offset + local_offset) * 8 + bit_in_byte,
        bit_length=bit_length, raw_hex=hx(raw), raw_value=raw_value if raw_value is not None else value,
        value=value, unit=unit, description=description, spec=spec, status=status,
        schema_version=schema_version
    ))

def diag(items: list[Diagnostic], severity: str, code: str, title: str, detail: str, recommendation=None,
         category="general", confidence="medium", standard=None, evidence=None, caveats=None, wireshark_filter=None):
    from ..localization import diagnostic_localization
    localized = diagnostic_localization(code, title, detail, recommendation)
    meta = {
        "TCP_ZERO_WINDOW": ("receiver", "high", "RFC 9293 §3.8.6.1; RFC 1122 §4.2.2.17", "tcp.analysis.zero_window"),
        "TCP_RST": ("reset", "high", "RFC 9293 §3.5.2; RFC 5961", "tcp.flags.reset == 1"),
        "TCP_CHECKSUM_MISMATCH": ("format", "medium", "RFC 9293 §3.1", "tcp.checksum.status == 0"),
        "TCP_CHECKSUM_INCOMPLETE": ("format", "high", "RFC 9293 §3.1", "tcp"),
        "TCP_RESERVED_NONZERO": ("format", "high", "RFC 9293 §3.1; RFC 9768", "tcp"),
        "TCP_DATA_OFFSET_LT5": ("format", "high", "RFC 9293 §3.1", "tcp.hdr_len < 20"),
        "TCP_HEADER_LENGTH_EXCEEDS_SEGMENT": ("format", "high", "RFC 9293 §3.1", "tcp"),
        "TCP_OPTION_HEADER_TRUNCATED": ("format", "high", "RFC 9293 §3.1", "tcp.options"),
        "TCP_OPTION_LENGTH_INVALID": ("format", "high", "RFC 9293 §3.1", "tcp.options"),
        "TCP_OPTION_OVERRUN": ("format", "high", "RFC 9293 §3.1", "tcp.options"),
        "TCP_SACK_LENGTH_INVALID": ("format", "high", "RFC 2018", "tcp.options.sack_le || tcp.options.sack_re"),
        "TCP_OPTION_LENGTH_UNEXPECTED": ("format", "medium", "IANA TCP Parameters", "tcp.options"),
        "TCP_OPTION_PADDING_NONZERO": ("format", "medium", "RFC 9293 §3.1", "tcp.options"),
        "TCP_UTO_ZERO_RESERVED": ("format", "high", "RFC 5482", "tcp.options"),
        "TCP_DATA_OFFSET_GT15": ("format", "high", "RFC 9293 §3.1", "tcp.hdr_len"),
        "TCP_ZERO_DATA_OFFSET": ("format", "high", "RFC 9293 §3.1", "tcp.hdr_len == 0"),
        "TCP_HEADER_TRUNCATED": ("format", "high", "Capture metadata", "tcp"),
        "TCP_WS_SHIFT_GT14": ("format", "high", "RFC 7323 §2.2", "tcp.options.wscale.shift > 14"),
        "TCP_SYN_OPTION_OUTSIDE_SYN": ("format", "medium", "RFC 7323; RFC 2018", "tcp.options"),
        "TCP_SYN_FIN_COMBINATION": ("format", "medium", "RFC 9293 §3.1", "tcp.flags.syn == 1 && tcp.flags.fin == 1"),
        "TCP_URGENT_POINTER_WITHOUT_URG": ("format", "medium", "RFC 9293 §3.1", "tcp.urgent_pointer > 0 && tcp.flags.urg == 0"),
        "CAPTURE_TRUNCATED": ("visibility", "high", "Capture metadata", "frame.cap_len < frame.len"),
        "NON_INITIAL_FRAGMENT_NOT_DECODED": ("path", "high", "RFC 791; RFC 8200", "ip.frag_offset > 0 || ipv6.fragment"),
    }.get(code)
    if meta:
        category = meta[0] if category == "general" else category
        confidence = meta[1] if confidence == "medium" else confidence
        standard = standard or meta[2]
        wireshark_filter = wireshark_filter or meta[3]
    items.append(Diagnostic(
        severity, code, title, detail, recommendation, category, confidence, standard,
        localized["title_zh"], localized["detail_zh"], localized["recommendation_zh"],
        list(evidence or []), list(caveats or []), wireshark_filter
    ))

def checksum16(data: bytes) -> int:
    if len(data) & 1: data += b"\x00"
    total = sum((data[i] << 8) | data[i+1] for i in range(0, len(data), 2))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff
