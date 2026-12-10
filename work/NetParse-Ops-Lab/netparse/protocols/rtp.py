from __future__ import annotations

from typing import Any


def parse_rtp_packet(payload: bytes) -> dict[str, Any] | None:
    """Parse the RTP fixed header and optional CSRC/extension/padding boundaries.

    This is a candidate parser only. A packet is not a confirmed RTP media packet until
    its tuple and payload type match an SDP media section.
    """
    if len(payload) < 2 or payload[0] >> 6 != 2:
        return None
    if len(payload) < 12:
        return {"status": "malformed", "error": "RTP fixed header is shorter than 12 bytes"}
    first, second = payload[0], payload[1]
    padding = bool(first & 0x20)
    extension = bool(first & 0x10)
    csrc_count = first & 0x0F
    marker = bool(second & 0x80)
    payload_type = second & 0x7F
    header_length = 12 + csrc_count * 4
    if len(payload) < header_length:
        return {"status": "malformed", "error": "RTP CSRC list exceeds the datagram"}
    csrcs = [
        int.from_bytes(payload[pos:pos + 4], "big")
        for pos in range(12, header_length, 4)
    ]
    extension_profile = None
    extension_length_words = 0
    if extension:
        if len(payload) < header_length + 4:
            return {"status": "malformed", "error": "RTP extension header is truncated"}
        extension_profile = int.from_bytes(payload[header_length:header_length + 2], "big")
        extension_length_words = int.from_bytes(payload[header_length + 2:header_length + 4], "big")
        header_length += 4 + extension_length_words * 4
        if len(payload) < header_length:
            return {"status": "malformed", "error": "RTP extension data exceeds the datagram"}
    padding_length = 0
    if padding:
        padding_length = payload[-1]
        if padding_length == 0 or padding_length > len(payload) - header_length:
            return {"status": "malformed", "error": "RTP padding length is invalid"}
    payload_length = len(payload) - header_length - padding_length
    return {
        "status": "candidate",
        "version": 2,
        "padding": padding,
        "padding_length": padding_length,
        "extension": extension,
        "extension_profile": extension_profile,
        "extension_length_words": extension_length_words,
        "csrc_count": csrc_count,
        "csrcs": csrcs,
        "marker": marker,
        "payload_type": payload_type,
        "sequence_number": int.from_bytes(payload[2:4], "big"),
        "timestamp": int.from_bytes(payload[4:8], "big"),
        "ssrc": int.from_bytes(payload[8:12], "big"),
        "header_length": header_length,
        "payload_length": payload_length,
        "datagram_length": len(payload),
    }
