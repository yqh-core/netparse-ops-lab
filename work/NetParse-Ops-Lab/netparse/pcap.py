from __future__ import annotations
import struct
from pathlib import Path
from .models import CapturePacket

class CaptureError(ValueError):
    pass

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


def iter_capture(data, observation=None):
    """Yield packets from bytes or a seekable binary file without loading the capture.

    File-like inputs are rewound to byte zero for parsing and their original
    cursor is restored when iteration completes or is closed.
    """
    if hasattr(data, "read") and hasattr(data, "seek"):
        yield from _iter_capture_stream(data, observation=observation)
        return
    if len(data) < 4:
        raise CaptureError("File is too small to be a PCAP/PCAPNG capture")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(data, observation=observation)
        return
    if data[:4] in PCAP_MAGICS:
        yield from _iter_pcap(data, observation=observation)
        return
    raise CaptureError("Unrecognized capture format. Expected classic PCAP or PCAPNG.")


def read_capture(data: bytes) -> list[CapturePacket]:
    """Backward-compatible list API; service code should prefer iter_capture()."""
    return list(iter_capture(data))


def read_capture_file(path: str | Path) -> list[CapturePacket]:
    return read_capture(Path(path).read_bytes())


def _iter_pcap(data: bytes):
    endian, resolution = PCAP_MAGICS[data[:4]]
    if len(data) < 24:
        raise CaptureError("Truncated classic PCAP global header")
    major, minor, thiszone, sigfigs, snaplen, network_info = struct.unpack(endian + "HHiiII", data[4:24])
    network = network_info & 0xFFFF  # LinkType occupies the low 16 bits; upper bits carry additional information.
    if major != 2:
        raise CaptureError(f"Unsupported PCAP major version: {major}")
    _notify_observation(observation, "set_capture_header", {
        "format": "pcap",
        "byte_order": "little" if endian == "<" else "big",
        "version_major": major,
        "version_minor": minor,
        "global_snaplen": snaplen,
        "link_type": network,
        "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_source": "classic_pcap_magic",
        "timezone_correction_raw_seconds": thiszone,
        "sigfigs_raw": sigfigs,
        "metadata_status": "observed",
    })
    _notify_observation(observation, "add_interface", {
        "section_index": 0, "interface_id": None, "link_type": network,
        "snaplen": snaplen, "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_source": "classic_pcap_magic",
        "timestamp_offset_seconds": 0, "interface_name": None,
        "metadata_status": "observed",
        "capture_filter": {"present": False, "type_code": None, "expression_redacted": True},
    })
    offset, idx = 24, 1
    while offset < len(data):
        if len(data) - offset < 16:
            raise CaptureError(f"Truncated PCAP packet header at packet {idx}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset+16])
        offset += 16
        if incl_len > len(data) - offset:
            raise CaptureError(f"Truncated PCAP packet data at packet {idx}: expected {incl_len} bytes")
        frame_offset = offset
        frame = data[offset:offset+incl_len]
        offset += incl_len
        packet = CapturePacket(
            idx, ts_sec + ts_frac * resolution, incl_len, orig_len, network, frame,
            data_offset=frame_offset, section_index=0,
        )
        if observation is not None:
            observation.observe_packet(packet)
        yield packet
        idx += 1


def _iter_pcapng(data: bytes, observation=None):
    offset, endian, interfaces, idx, section_index = 0, None, [], 1, -1
    while offset + 12 <= len(data):
        block_type_raw = data[offset:offset+4]
        if block_type_raw == b"\\x0a\\x0d\\x0d\\x0a":
            if offset + 28 > len(data):
                raise CaptureError("Truncated PCAPNG section header block")
            bom = data[offset+8:offset+12]
            if bom == b"\\x4d\\x3c\\x2b\\x1a":
                endian = "<"
            elif bom == b"\\x1a\\x2b\\x3c\\x4d":
                endian = ">"
            else:
                raise CaptureError("Invalid PCAPNG byte-order magic")
        if endian is None:
            raise CaptureError("PCAPNG section header missing")
        block_type, block_len = struct.unpack(endian + "II", data[offset:offset+8])
        if block_len < 12 or offset + block_len > len(data):
            raise CaptureError(f"Invalid/truncated PCAPNG block at offset {offset}")
        block = data[offset:offset+block_len]
        if struct.unpack(endian + "I", block[-4:])[0] != block_len:
            raise CaptureError(f"PCAPNG block length trailer mismatch at offset {offset}")
        body = block[8:-4]
        if block_type == 0x0A0D0D0A:
            section_index += 1
            interfaces = []
            section = _pcapng_section_metadata(body, endian, section_index)
            if observation is not None:
                if section_index == 0:
                    observation.set_capture_header({"format": "pcapng", "metadata_status": "observed"})
                observation.add_section(section)
        elif block_type == 1:
            interface = _pcapng_interface_metadata(body, endian, section_index, len(interfaces))
            interfaces.append(interface)
            _notify_observation(observation, "add_interface", interface)
        elif block_type == 6:
            if len(body) < 20:
                raise CaptureError("Malformed PCAPNG enhanced packet block")
            iface, tsh, tsl, caplen, origlen = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(interfaces):
                raise CaptureError(f"PCAPNG packet references missing interface {iface}")
            padded = (caplen + 3) & ~3
            if 20 + padded > len(body):
                raise CaptureError("Truncated PCAPNG enhanced packet data")
            frame = body[20:20+caplen]
            interface = interfaces[iface]
            timestamp_units = (tsh << 32) | tsl
            timestamp = (
                timestamp_units * interface["timestamp_resolution_seconds"]
                + interface["timestamp_offset_seconds"]
            )
            packet_flags, packet_direction, packet_dropcount = _pcapng_epb_metadata(
                body[20+padded:], endian
            )
            packet = CapturePacket(
                idx, timestamp, caplen, origlen, interface["link_type"], frame, iface,
                data_offset=offset+28, section_index=section_index,
                timestamp_available=True, packet_direction=packet_direction,
                packet_dropcount=packet_dropcount, packet_flags=packet_flags or None,
            )
            if observation is not None:
                observation.observe_packet(packet)
            yield packet
            idx += 1
        elif block_type == 3:
            if len(body) >= 4 and interfaces:
                origlen = struct.unpack(endian + "I", body[:4])[0]
                interface = interfaces[0]
                snaplen = int(interface.get("snaplen") or origlen)
                caplen = min(origlen, snaplen, max(0, len(body)-4))
                packet = CapturePacket(
                    idx, 0.0, caplen, origlen, interface["link_type"], body[4:4+caplen], 0,
                    ["PCAPNG Simple Packet Block has no timestamp"],
                    data_offset=offset+12, section_index=section_index,
                    timestamp_available=False,
                )
                if observation is not None:
                    observation.observe_packet(packet)
                yield packet
                idx += 1
        elif block_type == 5:
            statistics = _pcapng_isb_metadata(body, endian, section_index, interfaces)
            _notify_observation(observation, "add_interface_statistics", statistics)
        offset += block_len


def _iter_capture_stream(stream, observation=None):
    """Read classic PCAP/PCAPNG one block at a time from a seekable file.

    Some upload-backed file objects implement working seek/tell operations
    without reporting seekable() truthfully; capability is established by the
    actual cursor operations below instead of trusting that advisory flag.
    """
    original_position = None
    try:
        original_position = stream.tell()
        stream.seek(0)
        peek = getattr(stream, "peek", None)
        if callable(peek):
            magic = peek(4)[:4]
        else:
            magic = stream.read(4)
            stream.seek(0)
        if len(magic) < 4:
            raise CaptureError("File is too small to be a PCAP/PCAPNG capture")
        if magic in PCAP_MAGICS:
            yield from _iter_pcap_stream(stream, observation=observation)
            return
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _iter_pcapng_stream(stream, observation=observation)
            return
        raise CaptureError("Unrecognized capture format. Expected classic PCAP or PCAPNG.")
    finally:
        if original_position is not None:
            stream.seek(original_position)


def _iter_pcap_stream(stream, observation=None):
    header = stream.read(24)
    if len(header) < 24:
        raise CaptureError("Truncated classic PCAP global header")
    endian, resolution = PCAP_MAGICS[header[:4]]
    major, minor, thiszone, sigfigs, snaplen, network_info = struct.unpack(endian + "HHiiII", header[4:24])
    network = network_info & 0xFFFF
    if major != 2:
        raise CaptureError(f"Unsupported PCAP major version: {major}")
    _notify_observation(observation, "set_capture_header", {
        "format": "pcap",
        "byte_order": "little" if endian == "<" else "big",
        "version_major": major,
        "version_minor": minor,
        "global_snaplen": snaplen,
        "link_type": network,
        "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_source": "classic_pcap_magic",
        "timezone_correction_raw_seconds": thiszone,
        "sigfigs_raw": sigfigs,
        "metadata_status": "observed",
    })
    _notify_observation(observation, "add_interface", {
        "section_index": 0, "interface_id": None, "link_type": network,
        "snaplen": snaplen, "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_source": "classic_pcap_magic",
        "timestamp_offset_seconds": 0, "interface_name": None,
        "metadata_status": "observed",
        "capture_filter": {"present": False, "type_code": None, "expression_redacted": True},
    })
    idx = 1
    while True:
        packet_header = stream.read(16)
        if not packet_header:
            return
        if len(packet_header) < 16:
            raise CaptureError(f"Truncated PCAP packet header at packet {idx}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", packet_header)
        frame_offset = stream.tell()
        frame = stream.read(incl_len)
        if len(frame) < incl_len:
            raise CaptureError(f"Truncated PCAP packet data at packet {idx}: expected {incl_len} bytes")
        packet = CapturePacket(
            idx, ts_sec + ts_frac * resolution, incl_len, orig_len, network, frame,
            data_offset=frame_offset, section_index=0,
        )
        if observation is not None:
            observation.observe_packet(packet)
        yield packet
        idx += 1


def _iter_pcapng_stream(stream, observation=None):
    offset, endian, interfaces, idx, section_index = 0, None, [], 1, -1
    while True:
        header = stream.read(8)
        if not header:
            return
        if len(header) < 8:
            raise CaptureError(f"Truncated PCAPNG block header at offset {offset}")
        block_type_raw = header[:4]
        bom = b""
        if block_type_raw == b"\\x0a\\x0d\\x0d\\x0a":
            bom = stream.read(4)
            if len(bom) < 4:
                raise CaptureError("Truncated PCAPNG section header block")
            if bom == b"\\x4d\\x3c\\x2b\\x1a":
                endian = "<"
            elif bom == b"\\x1a\\x2b\\x3c\\x4d":
                endian = ">"
            else:
                raise CaptureError("Invalid PCAPNG byte-order magic")
            block_len = struct.unpack(endian + "I", header[4:8])[0]
            if block_len < 28:
                raise CaptureError(f"Invalid PCAPNG section header block length at offset {offset}")
            remainder = stream.read(block_len - 12)
            block = header + bom + remainder
        else:
            if endian is None:
                raise CaptureError("PCAPNG section header missing")
            block_len = struct.unpack(endian + "I", header[4:8])[0]
            if block_len < 12:
                raise CaptureError(f"Invalid PCAPNG block at offset {offset}")
            remainder = stream.read(block_len - 8)
            block = header + remainder
        if len(block) != block_len:
            raise CaptureError(f"Invalid/truncated PCAPNG block at offset {offset}")
        if struct.unpack(endian + "I", block[-4:])[0] != block_len:
            raise CaptureError(f"PCAPNG block length trailer mismatch at offset {offset}")
        block_type = struct.unpack(endian + "I", block[:4])[0]
        body = block[8:-4]
        if block_type == 0x0A0D0D0A:
            section_index += 1
            interfaces = []
            section = _pcapng_section_metadata(body, endian, section_index)
            if observation is not None:
                if section_index == 0:
                    observation.set_capture_header({"format": "pcapng", "metadata_status": "observed"})
                observation.add_section(section)
        elif block_type == 1:
            interface = _pcapng_interface_metadata(body, endian, section_index, len(interfaces))
            interfaces.append(interface)
            _notify_observation(observation, "add_interface", interface)
        elif block_type == 6:
            if len(body) < 20:
                raise CaptureError("Malformed PCAPNG enhanced packet block")
            iface, tsh, tsl, caplen, origlen = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(interfaces):
                raise CaptureError(f"PCAPNG packet references missing interface {iface}")
            padded = (caplen + 3) & ~3
            if 20 + padded > len(body):
                raise CaptureError("Truncated PCAPNG enhanced packet data")
            frame = body[20:20 + caplen]
            interface = interfaces[iface]
            timestamp_units = (tsh << 32) | tsl
            timestamp = (
                timestamp_units * interface["timestamp_resolution_seconds"]
                + interface["timestamp_offset_seconds"]
            )
            packet_flags, packet_direction, packet_dropcount = _pcapng_epb_metadata(
                body[20+padded:], endian
            )
            packet = CapturePacket(
                idx, timestamp, caplen, origlen, interface["link_type"], frame, iface,
                data_offset=offset + 28, section_index=section_index,
                timestamp_available=True, packet_direction=packet_direction,
                packet_dropcount=packet_dropcount, packet_flags=packet_flags or None,
            )
            if observation is not None:
                observation.observe_packet(packet)
            yield packet
            idx += 1
        elif block_type == 3:
            if len(body) >= 4 and interfaces:
                origlen = struct.unpack(endian + "I", body[:4])[0]
                interface = interfaces[0]
                snaplen = int(interface.get("snaplen") or origlen)
                caplen = min(origlen, snaplen, max(0, len(body)-4))
                packet = CapturePacket(
                    idx, 0.0, caplen, origlen, interface["link_type"], body[4:4+caplen], 0,
                    ["PCAPNG Simple Packet Block has no timestamp"],
                    data_offset=offset + 12, section_index=section_index,
                    timestamp_available=False,
                )
                if observation is not None:
                    observation.observe_packet(packet)
                yield packet
                idx += 1
        elif block_type == 5:
            statistics = _pcapng_isb_metadata(body, endian, section_index, interfaces)
            _notify_observation(observation, "add_interface_statistics", statistics)
        offset += block_len


def _ng_options(data: bytes, endian: str):
    off = 0
    while off + 4 <= len(data):
        code, length = struct.unpack(endian + "HH", data[off:off+4]); off += 4
        if code == 0: break
        padded = (length + 3) & ~3
        if off + padded > len(data): break
        yield code, data[off:off+length]
        off += padded
