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

@dataclass(slots=True)
class SessionPacketFact:
    """Minimum packet facts required by TCP session analysis.

    This deliberately excludes decoded field trees, transport presentation,
    protocol labels and frame previews. The packet-list summary is stored
    separately, allowing the full ParsedPacket object to be released before
    connection-level analysis completes.
    """
    index: int
    timestamp: float
    tcp: dict[str, Any]
    ip: dict[str, Any]
    diagnostics: list[Diagnostic] = field(default_factory=list)
    payload_bytes: bytes = b""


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
    payload_hex: str = ""
    payload_bytes: bytes = b""
    frame_hex: str = ""
    frame_hex_truncated: bool = False
    error: str | None = None
    interface_id: int | None = None
    data_offset: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index, "timestamp": self.timestamp,
            "captured_len": self.captured_len, "original_len": self.original_len,
            "link_type": self.link_type, "interface_id": self.interface_id, "data_offset": self.data_offset,
            "protocol_stack": self.protocol_stack,
            "summary": self.summary,
            "fields": [f.to_dict() for f in self.fields],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "tcp": self.tcp, "ip": ({k: (v.hex() if isinstance(v, bytes) else v) for k, v in self.ip.items()} if self.ip else None), "transport": self.transport,
            "payload_hex": self.payload_hex, "frame_hex": self.frame_hex, "frame_hex_truncated": self.frame_hex_truncated, "error": self.error,
        }
