from __future__ import annotations

from typing import Any

_PACKET_TYPES = {
    200: "SR", 201: "RR", 202: "SDES", 203: "BYE",
    204: "APP", 205: "RTPFB", 206: "PSFB", 207: "XR",
}

# IANA-assigned packet types for which this parser deliberately retains only
# common-header facts. Their type/length boundaries are valid, but their
# packet-specific bodies are not decoded here.
_REGISTERED_UNPARSED_PACKET_TYPES = {
    194: "SMPTE_TC",
    195: "IJ",
    208: "AVB",
    209: "RSI",
    210: "TOKEN",
    211: "IDMS",
    212: "RGRS",
    213: "SNM",
}
_RESERVED_PACKET_TYPES = {
    192: "RESERVED_HISTORIC_FIR",
    193: "RESERVED_HISTORIC_NACK",
}


def _report_block(
    data: bytes,
    offset: int,
    *,
    packet_offset: int,
    index: int,
) -> dict[str, int] | None:
    if len(data) < offset + 24:
        return None
    cumulative = int.from_bytes(data[offset + 5:offset + 8], "big", signed=False)
    if cumulative & 0x800000:
        cumulative -= 0x1000000
    absolute_offset = packet_offset + offset
    return {
        "report_block_index": index,
        "report_block_offset": absolute_offset,
        "report_block_end_offset": absolute_offset + 24,
        "report_block_length": 24,
        "ssrc": int.from_bytes(data[offset:offset + 4], "big"),
        "fraction_lost": data[offset + 4],
        "cumulative_packets_lost": cumulative,
        "highest_sequence": int.from_bytes(data[offset + 8:offset + 12], "big"),
        "interarrival_jitter": int.from_bytes(data[offset + 12:offset + 16], "big"),
        "lsr": int.from_bytes(data[offset + 16:offset + 20], "big"),
        "dlsr": int.from_bytes(data[offset + 20:offset + 24], "big"),
    }


def _parse_sdes(data: bytes, count: int) -> dict[str, Any]:
    offset = 4
    chunks = []
    for _ in range(count):
        if len(data) < offset + 4:
            raise ValueError("RTCP SDES chunk SSRC is truncated")
        ssrc = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
        items = []
        ended = False
        while offset < len(data):
            item_type = data[offset]
            offset += 1
            if item_type == 0:
                ended = True
                while offset % 4 and offset < len(data):
                    if data[offset] != 0:
                        raise ValueError("RTCP SDES alignment padding is non-zero")
                    offset += 1
                break
            if offset >= len(data):
                raise ValueError("RTCP SDES item length is truncated")
            item_length = data[offset]
            offset += 1
            if offset + item_length > len(data):
                raise ValueError("RTCP SDES item exceeds the packet boundary")
            # Keep only the item type and length; CNAME/private text may identify users.
            items.append({"type": item_type, "length": item_length})
            offset += item_length
        if not ended:
            raise ValueError("RTCP SDES chunk is missing its END marker")
        chunks.append({"ssrc": ssrc, "items": items})
    return {"chunks": chunks}


def parse_rtcp_compound(payload: bytes) -> dict[str, Any] | None:
    """Parse bounded RTCP compound packet headers and core SR/RR report blocks."""
    if len(payload) < 4 or payload[0] >> 6 != 2 or not (192 <= payload[1] <= 223):
        return None
    packets = []
    counts: dict[str, int] = {}
    offset = 0
    while offset < len(payload):
        if len(payload) - offset < 4:
            return {"status": "malformed", "error": "RTCP packet header is truncated", "packets": packets}
        first, packet_type = payload[offset], payload[offset + 1]
        version = first >> 6
        count = first & 0x1F
        padded = bool(first & 0x20)
        words_minus_one = int.from_bytes(payload[offset + 2:offset + 4], "big")
        packet_length = (words_minus_one + 1) * 4
        if version != 2 or not (192 <= packet_type <= 223):
            return {"status": "malformed", "error": "RTCP version or packet type is invalid", "packets": packets}
        if packet_length < 4 or offset + packet_length > len(payload):
            return {"status": "malformed", "error": "RTCP length exceeds the compound datagram", "packets": packets}
        part = payload[offset:offset + packet_length]
        if padded:
            if offset + packet_length < len(payload):
                return {
                    "status": "malformed",
                    "error": "RTCP padding bit is set on a non-final compound packet",
                    "packets": packets,
                }
            pad = part[-1]
            if pad == 0 or pad % 4 != 0 or pad > len(part) - 4:
                return {"status": "malformed", "error": "RTCP padding length is invalid", "packets": packets}
            part = part[:-pad]
        if packet_type in _PACKET_TYPES:
            name = _PACKET_TYPES[packet_type]
            decode_status = "partially_supported" if packet_type in {205, 206} else "supported"
        elif packet_type in _REGISTERED_UNPARSED_PACKET_TYPES:
            name = _REGISTERED_UNPARSED_PACKET_TYPES[packet_type]
            decode_status = "registered_unparsed"
        elif packet_type in _RESERVED_PACKET_TYPES:
            name = _RESERVED_PACKET_TYPES[packet_type]
            decode_status = "reserved_unparsed"
        else:
            # Unknown types inside the RTCP-mux-safe range remain bounded
            # common-header facts and do not invalidate later compound packets.
            name = f"UNKNOWN_{packet_type}"
            decode_status = "unknown_type_ignored"
        item: dict[str, Any] = {
            "type": packet_type, "name": name, "decode_status": decode_status,
            "count": count, "length": packet_length, "padding": padded,
            # Offset of this RTCP sub-packet relative to the UDP datagram payload.
            # The decoder uses it to preserve every compound rtcp.pt field span.
            "packet_offset": offset,
        }
        if packet_type == 200:  # Sender Report
            if len(part) < 28 + count * 24:
                return {"status": "malformed", "error": "RTCP SR report blocks are truncated", "packets": packets}
            item.update({
                "ssrc": int.from_bytes(part[4:8], "big"),
                "ntp_seconds": int.from_bytes(part[8:12], "big"),
                "ntp_fraction": int.from_bytes(part[12:16], "big"),
                "rtp_timestamp": int.from_bytes(part[16:20], "big"),
                "sender_packet_count": int.from_bytes(part[20:24], "big"),
                "sender_octet_count": int.from_bytes(part[24:28], "big"),
            })
            blocks = [
                _report_block(part, 28 + index * 24, packet_offset=offset, index=index)
                for index in range(count)
            ]
            item["report_blocks"] = [block for block in blocks if block is not None]
        elif packet_type == 201:  # Receiver Report
            if len(part) < 8 + count * 24:
                return {"status": "malformed", "error": "RTCP RR report blocks are truncated", "packets": packets}
            item["ssrc"] = int.from_bytes(part[4:8], "big")
            blocks = [
                _report_block(part, 8 + index * 24, packet_offset=offset, index=index)
                for index in range(count)
            ]
            item["report_blocks"] = [block for block in blocks if block is not None]
        elif packet_type == 202:  # SDES
            try:
                item.update(_parse_sdes(part, count))
            except ValueError as exc:
                return {"status": "malformed", "error": str(exc), "packets": packets}
        elif packet_type == 203:  # BYE
            if len(part) < 4 + count * 4:
                return {"status": "malformed", "error": "RTCP BYE SSRC list is truncated", "packets": packets}
            item["ssrcs"] = [
                int.from_bytes(part[4 + index * 4:8 + index * 4], "big")
                for index in range(count)
            ]
            reason_offset = 4 + count * 4
            if reason_offset < len(part):
                reason_length = part[reason_offset]
                if reason_offset + 1 + reason_length > len(part):
                    return {"status": "malformed", "error": "RTCP BYE reason exceeds packet boundary", "packets": packets}
                item["reason_length"] = reason_length
        elif packet_type == 204:  # APP
            if len(part) < 12:
                return {"status": "malformed", "error": "RTCP APP packet is shorter than 12 bytes", "packets": packets}
            item["ssrc"] = int.from_bytes(part[4:8], "big")
            item["subtype"] = count
            item["name"] = part[8:12].decode("ascii", errors="replace")
        elif packet_type == 207:  # XR
            if len(part) < 8:
                return {"status": "malformed", "error": "RTCP XR packet is shorter than 8 bytes", "packets": packets}
            item["ssrc"] = int.from_bytes(part[4:8], "big")
            blocks = []
            pos = 8
            while pos < len(part):
                if pos + 4 > len(part):
                    return {"status": "malformed", "error": "RTCP XR block header is truncated", "packets": packets}
                block_type = part[pos]
                block_length = int.from_bytes(part[pos + 2:pos + 4], "big")
                block_bytes = (block_length + 1) * 4
                if block_bytes < 4 or pos + block_bytes > len(part):
                    return {"status": "malformed", "error": "RTCP XR block length exceeds packet boundary", "packets": packets}
                blocks.append({"type": block_type, "length": block_bytes})
                pos += block_bytes
            item["blocks"] = blocks
        elif packet_type in {205, 206}:  # RTPFB / PSFB common sender SSRC
            if len(part) >= 8:
                item["ssrc"] = int.from_bytes(part[4:8], "big")
        # Registered-but-unparsed and unknown types intentionally retain only
        # their common header and bounded length. Do not guess that body[4:8]
        # is an SSRC for packet formats whose structure is not implemented.
        packets.append(item)
        counts[name] = counts.get(name, 0) + 1
        offset += packet_length
    if not packets:
        return None
    return {"status": "candidate", "version": 2, "packet_count": len(packets),
            "type_counts": counts, "packets": packets, "datagram_length": len(payload)}
