from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any

@dataclass
class FieldNode:
    id: str
    name: str
    layer: str
    byte_offset: int
    bit_offset: int
    bit_length: int
    raw_hex: str
    raw_value: Any = None
    value: Any = None
    unit: str | None = None
    description: str = ""
    spec: str | None = None
    status: str = "ok"
    schema_version: str | None = None
    children: list["FieldNode"] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        from .localization import field_localization
        result = asdict(self)
        localized = field_localization(self.name, self.layer, self.description, self.unit)
        result.update(localized)
        status_values = {
            "Assigned": "已分配",
            "Assigned (also known incompatible deployment)": "已分配（另有已知不兼容部署）",
            "Reserved": "保留",
            "Reserved (known unauthorized use)": "保留（存在未授权使用）",
            "Experimental (RFC 3692; explicit experiments only; not for defaults)": "实验用途（RFC 3692；仅限明确配置的实验，不得作为默认选项）",
            "Unassigned": "未分配",
        }
        if isinstance(self.value, str) and self.name == "IANA Option Status":
            result["value_zh"] = status_values.get(self.value, self.value)
        else:
            result["value_zh"] = self.value
        return result

@dataclass
class Diagnostic:
    severity: str
    code: str
    title: str
    detail: str
    recommendation: str | None = None
    category: str = "general"
    confidence: str = "medium"
    standard: str | None = None
    title_zh: str | None = None
    detail_zh: str | None = None
    recommendation_zh: str | None = None
    evidence: list[str] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)
    wireshark_filter: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class CapturePacket:
    index: int
    timestamp: float
    captured_len: int
    original_len: int
    link_type: int
    data: bytes
    interface_id: int | None = None
    capture_warnings: list[str] = field(default_factory=list)
    data_offset: int | None = None
    section_index: int | None = None
    timestamp_available: bool = True
    packet_direction: str | None = None
    packet_dropcount: int | None = None
    packet_flags: dict[str, Any] | None = None

@dataclass
class ParsedPacket:
    index: int
    timestamp: float
    captured_len: int
    original_len: int
    link_type: int
    protocol_stack: list[str] = field(default_factory=list)
    summary: str = ""
    fields: list[FieldNode] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    tcp: dict[str, Any] | None = None
    ip: dict[str, Any] | None = None
    transport: dict[str, Any] | None = None
    application: dict[str, Any] | None = None
    payload_hex: str = ""
    payload_bytes: bytes = b""
    frame_hex: str = ""
    frame_hex_truncated: bool = False
    error: str | None = None
    interface_id: int | None = None
    section_index: int | None = None
    data_offset: int | None = None
    link_metadata: dict[str, Any] | None = None
    timestamp_available: bool = True

    def to_dict(self) -> dict[str, Any]:
        result = {
            "index": self.index, "timestamp": self.timestamp if self.timestamp_available else None,
            "captured_len": self.captured_len, "original_len": self.original_len,
            "link_type": self.link_type, "interface_id": self.interface_id,
            "data_offset": self.data_offset,
            "protocol_stack": self.protocol_stack,
            "summary": self.summary,
            "fields": [f.to_dict() for f in self.fields],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "tcp": self.tcp, "ip": ({k: (v.hex() if isinstance(v, bytes) else v) for k, v in self.ip.items()} if self.ip else None), "transport": self.transport, "application": self.application,
            "payload_hex": self.payload_hex, "frame_hex": self.frame_hex, "frame_hex_truncated": self.frame_hex_truncated, "error": self.error,
        }
        # Absence of timestamp_available means the timestamp is present;
        # absence of section_index means the default Section 0. Emit only
        # exceptional values so large packet arrays remain compact.
        if not self.timestamp_available:
            result["timestamp_available"] = False
        if self.section_index != 0:
            result["section_index"] = self.section_index

        # Link metadata is sparse (currently SLL/SLL2 only). Do not add a null
        # member to every Ethernet/TCP packet in large reports.
        if self.link_metadata:
            result["link_metadata"] = self.link_metadata
        return result


@dataclass(slots=True)
class PacketSessionFact:
    """Compact on-demand record shared by TCP session analysis and packet summaries.

    It deliberately omits FieldNode trees and frame/payload hex previews. Mutable
    TCP/IP/transport dictionaries and the payload buffer are transferred by
    reference from the decoded packet; payload remains alive until stream analysis
    completes, then the service releases it.
    """
    index: int
    timestamp: float
    captured_len: int
    original_len: int
    link_type: int
    protocol_stack: list[str]
    summary: str
    diagnostics: list[Diagnostic]
    tcp: dict[str, Any] | None
    ip: dict[str, Any] | None
    transport: dict[str, Any] | None
    application: dict[str, Any] | None
    payload_bytes: bytes
    error: str | None
    interface_id: int | None
    data_offset: int | None
    link_metadata: dict[str, Any] | None = None
    timestamp_available: bool = True
    section_index: int | None = None

    @classmethod
    def from_parsed(cls, packet: ParsedPacket) -> "PacketSessionFact":
        return cls(
            index=packet.index, timestamp=packet.timestamp,
            captured_len=packet.captured_len, original_len=packet.original_len,
            link_type=packet.link_type, protocol_stack=packet.protocol_stack,
            summary=packet.summary, diagnostics=packet.diagnostics,
            tcp=packet.tcp, ip=packet.ip, transport=packet.transport,
            application=packet.application, payload_bytes=packet.payload_bytes, error=packet.error,
            interface_id=packet.interface_id, data_offset=packet.data_offset,
            link_metadata=packet.link_metadata,
            timestamp_available=packet.timestamp_available,
            section_index=getattr(packet, "section_index", None),
        )
