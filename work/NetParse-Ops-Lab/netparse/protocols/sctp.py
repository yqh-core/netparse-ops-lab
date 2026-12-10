from __future__ import annotations

from typing import Any

from .diameter import parse_diameter_message

_CHUNK_NAMES = {
    0: "DATA", 1: "INIT", 2: "INIT ACK", 3: "SACK",
    4: "HEARTBEAT", 5: "HEARTBEAT ACK", 6: "ABORT",
    7: "SHUTDOWN", 8: "SHUTDOWN ACK", 9: "ERROR",
    10: "COOKIE ECHO", 11: "COOKIE ACK", 12: "ECNE",
    13: "CWR", 14: "SHUTDOWN COMPLETE", 15: "AUTH",
    64: "I-DATA",
}


def parse_sctp_packet(payload: bytes) -> dict[str, Any] | None:
    """Parse the SCTP common header and chunk boundaries, without claiming association reassembly."""
    if len(payload) < 12:
        return None
    src_port = int.from_bytes(payload[0:2], "big")
    dst_port = int.from_bytes(payload[2:4], "big")
    verification_tag = int.from_bytes(payload[4:8], "big")
    checksum = int.from_bytes(payload[8:12], "little")
    offset = 12
    chunks = []
    diagnostics = []
    while offset < len(payload):
        if len(payload) - offset < 4:
            diagnostics.append("SCTP chunk header is truncated")
            break
        chunk_type, flags = payload[offset], payload[offset + 1]
        chunk_length = int.from_bytes(payload[offset + 2:offset + 4], "big")
        if chunk_length < 4:
            diagnostics.append("SCTP chunk length is smaller than its header")
            break
        if offset + chunk_length > len(payload):
            diagnostics.append("SCTP chunk length exceeds the packet boundary")
            break
        name = _CHUNK_NAMES.get(chunk_type, f"Chunk-{chunk_type}")
        chunk: dict[str, Any] = {
            "type": chunk_type, "name": name, "flags": flags,
            "length": chunk_length, "offset": offset,
        }
        if chunk_type == 0:
            if chunk_length < 16:
                diagnostics.append("SCTP DATA chunk is shorter than 16 bytes")
                chunk["status"] = "malformed"
            else:
                tsn = int.from_bytes(payload[offset + 4:offset + 8], "big")
                stream_id = int.from_bytes(payload[offset + 8:offset + 10], "big")
                stream_sequence = int.from_bytes(payload[offset + 10:offset + 12], "big")
                ppid = int.from_bytes(payload[offset + 12:offset + 16], "big")
                data_start = offset + 16
                data_end = offset + chunk_length
                user_data = payload[data_start:data_end]
                begin = bool(flags & 0x02)
                end = bool(flags & 0x01)
                chunk.update({
                    "status": "complete_chunk" if begin and end else "fragment",
                    "tsn": tsn,
                    "stream_id": stream_id,
                    "stream_sequence": stream_sequence,
                    "ppid": ppid,
                    "beginning": begin,
                    "ending": end,
                    "unordered": bool(flags & 0x04),
                    "data_length": len(user_data),
                    "data_offset": data_start,
                    "user_data": user_data,
                })
                if ppid == 46:
                    if chunk["status"] == "complete_chunk":
                        diameter = parse_diameter_message(user_data)
                        if diameter is not None:
                            chunk["diameter"] = diameter
                        else:
                            chunk["diameter_status"] = "not-recognized"
                    else:
                        chunk["diameter_status"] = "reassembly-required"
                elif src_port == 3868 or dst_port == 3868:
                    # Port 3868 alone is not proof of Diameter. PPID 46 is the
                    # SCTP user-message protocol discriminator used here.
                    chunk["diameter_status"] = "ppid-not-diameter"
        elif chunk_type in {1, 2}:
            if chunk_length < 20:
                diagnostics.append(f"SCTP {name} chunk is shorter than its fixed fields")
                chunk["status"] = "malformed"
            else:
                chunk.update({
                    "initiate_tag": int.from_bytes(payload[offset + 4:offset + 8], "big"),
                    "advertised_receiver_window": int.from_bytes(payload[offset + 8:offset + 12], "big"),
                    "outbound_streams": int.from_bytes(payload[offset + 12:offset + 14], "big"),
                    "inbound_streams": int.from_bytes(payload[offset + 14:offset + 16], "big"),
                    "initial_tsn": int.from_bytes(payload[offset + 16:offset + 20], "big"),
                })
        elif chunk_type == 64:
            # RFC 8260 I-DATA has a 20-byte fixed header. Parse only stable
            # identifiers needed to report unsupported interleaving safely.
            if chunk_length < 20:
                diagnostics.append("SCTP I-DATA chunk is shorter than its fixed fields")
                chunk["status"] = "malformed"
            else:
                chunk.update({
                    "status": "unsupported_interleaving",
                    "tsn": int.from_bytes(payload[offset + 4:offset + 8], "big"),
                    "stream_id": int.from_bytes(payload[offset + 8:offset + 10], "big"),
                    "message_id": int.from_bytes(payload[offset + 12:offset + 16], "big"),
                    "ppid_or_fsn": int.from_bytes(payload[offset + 16:offset + 20], "big"),
                    "beginning": bool(flags & 0x02),
                    "ending": bool(flags & 0x01),
                    "unordered": bool(flags & 0x04),
                    "data_length": chunk_length - 20,
                })
        elif chunk_type == 3:
            if chunk_length < 16:
                diagnostics.append("SCTP SACK chunk is shorter than its fixed fields")
                chunk["status"] = "malformed"
            else:
                gap_count = int.from_bytes(payload[offset + 12:offset + 14], "big")
                duplicate_count = int.from_bytes(payload[offset + 14:offset + 16], "big")
                expected = 16 + gap_count * 4 + duplicate_count * 4
                if expected > chunk_length:
                    diagnostics.append("SCTP SACK block counts exceed chunk length")
                    chunk["status"] = "malformed"
                else:
                    gaps = []
                    pos = offset + 16
                    for _ in range(gap_count):
                        gaps.append((
                            int.from_bytes(payload[pos:pos + 2], "big"),
                            int.from_bytes(payload[pos + 2:pos + 4], "big"),
                        ))
                        pos += 4
                    duplicates = [
                        int.from_bytes(payload[pos + i * 4:pos + (i + 1) * 4], "big")
                        for i in range(duplicate_count)
                    ]
                    chunk.update({"cumulative_tsn_ack": int.from_bytes(payload[offset + 4:offset + 8], "big"),
                                  "advertised_receiver_window": int.from_bytes(payload[offset + 8:offset + 12], "big"),
                                  "gap_blocks": gaps, "duplicate_tsns": duplicates})
        chunks.append(chunk)
        offset += (chunk_length + 3) & ~3
        if offset > len(payload):
            diagnostics.append("SCTP chunk padding exceeds packet boundary")
            break
    return {
        "status": "malformed" if diagnostics else "parsed",
        "src_port": src_port,
        "dst_port": dst_port,
        "verification_tag": verification_tag,
        "checksum": checksum,
        "checksum_status": "not_verified",
        "chunk_count": len(chunks),
        "chunks": chunks,
        "diagnostics": diagnostics[:32],
    }
