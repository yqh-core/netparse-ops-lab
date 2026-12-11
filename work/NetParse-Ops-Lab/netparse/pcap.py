from __future__ import annotations

import struct
from pathlib import Path

from .models import CapturePacket


class CaptureError(ValueError):
    pass


PCAP_MAGICS = {
    bytes.fromhex("d4c3b2a1"): ("<", 1e-6),
    bytes.fromhex("a1b2c3d4"): (">", 1e-6),
    bytes.fromhex("4d3cb2a1"): ("<", 1e-9),
    bytes.fromhex("a1b23c4d"): (">", 1e-9),
}
PCAPNG_SECTION_MAGIC = bytes.fromhex("0a0d0d0a")


def iter_capture(data, observation=None):
    """Yield packets while optionally collecting capture/interface provenance.

    File-like inputs are consumed in a streaming pass. The optional observation
    collector receives header/section/interface/statistics events and each
    CapturePacket before it is yielded; callers that do not request observation
    retain the original iterator contract.
    """
    if hasattr(data, "read") and hasattr(data, "seek"):
        yield from _iter_capture_stream(data, observation=observation)
        return
    if len(data) < 4:
        raise CaptureError("File is too small to be a PCAP/PCAPNG capture")
    if data[:4] == PCAPNG_SECTION_MAGIC:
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


def _notify_observation(observation, method: str, metadata: dict) -> None:
    if observation is None:
        return
    callback = getattr(observation, method, None)
    if callable(callback):
        callback(metadata)


def _observe_packet(observation, packet: CapturePacket) -> CapturePacket:
    if observation is not None:
        observation.observe_packet(packet)
    return packet


def _iter_pcap(data, observation=None):
    endian, resolution = PCAP_MAGICS[data[:4]]
    if len(data) < 24:
        raise CaptureError("Truncated classic PCAP global header")
    major, minor, thiszone, sigfigs, snaplen, network_info = struct.unpack(endian + "HHiiII", data[4:24])
    network = network_info & 0xFFFF  # LinkType is the low 16 bits; upper bits carry additional information.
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
        "section_index": 0,
        "interface_id": None,
        "link_type": network,
        "snaplen": snaplen,
        "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_source": "classic_pcap_magic",
        "timestamp_offset_seconds": 0,
        "interface_name": None,
        "metadata_status": "observed",
        "capture_filter": {"present": None, "type_code": None, "metadata_status": "not_recorded", "expression_redacted": True},
    })
    offset, index = 24, 1
    while offset < len(data):
        if len(data) - offset < 16:
            raise CaptureError(f"Truncated PCAP packet header at packet {index}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if incl_len > len(data) - offset:
            raise CaptureError(f"Truncated PCAP packet data at packet {index}: expected {incl_len} bytes")
        frame_offset = offset
        frame = data[offset:offset + incl_len]
        offset += incl_len
        packet = CapturePacket(
            index, ts_sec + ts_frac * resolution, incl_len, orig_len, network, frame,
            data_offset=frame_offset, section_index=0,
        )
        yield _observe_packet(observation, packet)
        index += 1


def _iter_pcapng(data: bytes, observation=None):
    offset, endian, interfaces, index, section_index = 0, None, [], 1, -1
    while offset + 12 <= len(data):
        block_type_raw = data[offset:offset + 4]
        if block_type_raw == PCAPNG_SECTION_MAGIC:
            if offset + 28 > len(data):
                raise CaptureError("Truncated PCAPNG section header block")
            byte_order_magic = data[offset + 8:offset + 12]
            if byte_order_magic == bytes.fromhex("4d3c2b1a"):
                endian = "<"
            elif byte_order_magic == bytes.fromhex("1a2b3c4d"):
                endian = ">"
            else:
                raise CaptureError("Invalid PCAPNG byte-order magic")
        if endian is None:
            raise CaptureError("PCAPNG section header missing")
        block_type, block_len = struct.unpack(endian + "II", data[offset:offset + 8])
        if block_len < 12 or offset + block_len > len(data):
            raise CaptureError(f"Invalid/truncated PCAPNG block at offset {offset}")
        block = data[offset:offset + block_len]
        if struct.unpack(endian + "I", block[-4:])[0] != block_len:
            raise CaptureError(f"PCAPNG block length trailer mismatch at offset {offset}")
        body = block[8:-4]
        if block_type == 0x0A0D0D0A:
            section_index += 1
            interfaces = []
            section = _pcapng_section_metadata(body, endian, section_index)
            if section_index == 0:
                _notify_observation(observation, "set_capture_header", {
                    "format": "pcapng",
                    "metadata_status": "observed",
                })
            _notify_observation(observation, "add_section", section)
        elif block_type == 1:
            interface = _pcapng_interface_metadata(body, endian, section_index, len(interfaces))
            interfaces.append(interface)
            _notify_observation(observation, "add_interface", interface)
        elif block_type == 6:
            if len(body) < 20:
                raise CaptureError("Malformed PCAPNG enhanced packet block")
            interface_id, ts_high, ts_low, caplen, origlen = struct.unpack(endian + "IIIII", body[:20])
            if interface_id >= len(interfaces):
                raise CaptureError(f"PCAPNG packet references missing interface {interface_id}")
            padded = (caplen + 3) & ~3
            if 20 + padded > len(body):
                raise CaptureError("Truncated PCAPNG enhanced packet data")
            interface = interfaces[interface_id]
            timestamp_units = (ts_high << 32) | ts_low
            timestamp = timestamp_units * interface["timestamp_resolution_seconds"] + interface["timestamp_offset_seconds"]
            packet_flags, packet_direction, packet_dropcount = _pcapng_epb_metadata(
                body[20 + padded:], endian
            )
            packet = CapturePacket(
                index, timestamp, caplen, origlen, interface["link_type"], body[20:20 + caplen],
                interface_id, data_offset=offset + 28, section_index=section_index,
                timestamp_available=True, packet_direction=packet_direction,
                packet_dropcount=packet_dropcount, packet_flags=packet_flags or None,
            )
            yield _observe_packet(observation, packet)
            index += 1
        elif block_type == 3:
            if len(body) >= 4 and interfaces:
                # SPB has no timestamp and implicitly refers to interface zero.
                origlen = struct.unpack(endian + "I", body[:4])[0]
                interface = interfaces[0]
                snaplen = int(interface.get("snaplen") or origlen)
                caplen = min(origlen, snaplen, max(0, len(body) - 4))
                packet = CapturePacket(
                    index, 0.0, caplen, origlen, interface["link_type"], body[4:4 + caplen], 0,
                    ["PCAPNG Simple Packet Block has no timestamp"],
                    data_offset=offset + 12, section_index=section_index,
                    timestamp_available=False,
                )
                yield _observe_packet(observation, packet)
                index += 1
        elif block_type == 5:
            statistics = _pcapng_isb_metadata(body, endian, section_index, interfaces)
            _notify_observation(observation, "add_interface_statistics", statistics)
        offset += block_len


def _iter_capture_stream(stream, observation=None):
    """Read classic PCAP/PCAPNG one block at a time from a seekable file.

    Some upload-backed file objects implement working seek/tell operations
    without reporting seekable() truthfully; establish support using cursor
    operations rather than trusting the advisory seekable() flag.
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
        if magic == PCAPNG_SECTION_MAGIC:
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
        "section_index": 0,
        "interface_id": None,
        "link_type": network,
        "snaplen": snaplen,
        "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_source": "classic_pcap_magic",
        "timestamp_offset_seconds": 0,
        "interface_name": None,
        "metadata_status": "observed",
        "capture_filter": {"present": None, "type_code": None, "metadata_status": "not_recorded", "expression_redacted": True},
    })
    index = 1
    while True:
        packet_header = stream.read(16)
        if not packet_header:
            return
        if len(packet_header) < 16:
            raise CaptureError(f"Truncated PCAP packet header at packet {index}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", packet_header)
        frame_offset = stream.tell()
        frame = stream.read(incl_len)
        if len(frame) < incl_len:
            raise CaptureError(f"Truncated PCAP packet data at packet {index}: expected {incl_len} bytes")
        packet = CapturePacket(
            index, ts_sec + ts_frac * resolution, incl_len, orig_len, network, frame,
            data_offset=frame_offset, section_index=0,
        )
        yield _observe_packet(observation, packet)
        index += 1


def _iter_pcapng_stream(stream, observation=None):
    offset, endian, interfaces, index, section_index = 0, None, [], 1, -1
    while True:
        header = stream.read(8)
        if not header:
            return
        if len(header) < 8:
            raise CaptureError(f"Truncated PCAPNG block header at offset {offset}")
        block_type_raw = header[:4]
        bom = b""
        if block_type_raw == PCAPNG_SECTION_MAGIC:
            bom = stream.read(4)
            if len(bom) < 4:
                raise CaptureError("Truncated PCAPNG section header block")
            if bom == bytes.fromhex("4d3c2b1a"):
                endian = "<"
            elif bom == bytes.fromhex("1a2b3c4d"):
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
            if section_index == 0:
                _notify_observation(observation, "set_capture_header", {
                    "format": "pcapng", "metadata_status": "observed",
                })
            _notify_observation(observation, "add_section", section)
        elif block_type == 1:
            interface = _pcapng_interface_metadata(body, endian, section_index, len(interfaces))
            interfaces.append(interface)
            _notify_observation(observation, "add_interface", interface)
        elif block_type == 6:
            if len(body) < 20:
                raise CaptureError("Malformed PCAPNG enhanced packet block")
            interface_id, ts_high, ts_low, caplen, origlen = struct.unpack(endian + "IIIII", body[:20])
            if interface_id >= len(interfaces):
                raise CaptureError(f"PCAPNG packet references missing interface {interface_id}")
            padded = (caplen + 3) & ~3
            if 20 + padded > len(body):
                raise CaptureError("Truncated PCAPNG enhanced packet data")
            interface = interfaces[interface_id]
            timestamp_units = (ts_high << 32) | ts_low
            timestamp = timestamp_units * interface["timestamp_resolution_seconds"] + interface["timestamp_offset_seconds"]
            packet_flags, packet_direction, packet_dropcount = _pcapng_epb_metadata(
                body[20 + padded:], endian
            )
            packet = CapturePacket(
                index, timestamp, caplen, origlen, interface["link_type"], body[20:20 + caplen],
                interface_id, data_offset=offset + 28, section_index=section_index,
                timestamp_available=True, packet_direction=packet_direction,
                packet_dropcount=packet_dropcount, packet_flags=packet_flags or None,
            )
            yield _observe_packet(observation, packet)
            index += 1
        elif block_type == 3:
            if len(body) >= 4 and interfaces:
                origlen = struct.unpack(endian + "I", body[:4])[0]
                interface = interfaces[0]
                snaplen = int(interface.get("snaplen") or origlen)
                caplen = min(origlen, snaplen, max(0, len(body) - 4))
                packet = CapturePacket(
                    index, 0.0, caplen, origlen, interface["link_type"], body[4:4 + caplen], 0,
                    ["PCAPNG Simple Packet Block has no timestamp"],
                    data_offset=offset + 12, section_index=section_index,
                    timestamp_available=False,
                )
                yield _observe_packet(observation, packet)
                index += 1
        elif block_type == 5:
            statistics = _pcapng_isb_metadata(body, endian, section_index, interfaces)
            _notify_observation(observation, "add_interface_statistics", statistics)
        offset += block_len


def _ng_options(data: bytes, endian: str):
    off = 0
    while off + 4 <= len(data):
        code, length = struct.unpack(endian + "HH", data[off:off + 4])
        off += 4
        if code == 0:
            break
        padded = (length + 3) & ~3
        if off + padded > len(data):
            break
        yield code, data[off:off + length]
        off += padded


def _option_text(value: bytes) -> str:
    return value.rstrip(bytes([0])).decode("utf-8", errors="replace")


def _ng_option_map(data: bytes, endian: str) -> dict[int, list[bytes]]:
    values: dict[int, list[bytes]] = {}
    for code, value in _ng_options(data, endian):
        values.setdefault(code, []).append(value)
    return values


def _pcapng_section_metadata(body: bytes, endian: str, section_index: int) -> dict:
    if len(body) < 16:
        raise CaptureError("Malformed PCAPNG section header block")
    major, minor = struct.unpack(endian + "HH", body[4:8])
    section_length = struct.unpack(endian + "q", body[8:16])[0]
    options = _ng_option_map(body[16:], endian)

    def text_option(code):
        values = options.get(code, [])
        return _option_text(values[-1]) if values else None

    return {
        "section_index": section_index,
        "byte_order": "little" if endian == "<" else "big",
        "version_major": major,
        "version_minor": minor,
        "section_length": None if section_length == -1 else section_length,
        "hardware": text_option(2),
        "operating_system": text_option(3),
        "user_application": text_option(4),
        "metadata_status": "observed",
    }


def _pcapng_interface_metadata(body: bytes, endian: str, section_index: int, interface_id: int) -> dict:
    if len(body) < 8:
        raise CaptureError("Malformed PCAPNG interface block")
    link_type, reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
    options = _ng_option_map(body[8:], endian)

    def last(code):
        values = options.get(code, [])
        return values[-1] if values else None

    ts_value = last(9)
    if ts_value:
        raw_resolution = ts_value[0]
        resolution = (2.0 ** -(raw_resolution & 0x7f)) if raw_resolution & 0x80 else (10.0 ** -raw_resolution)
        resolution_source = "pcapng_if_tsresol"
    else:
        raw_resolution = None
        resolution = 1e-6
        resolution_source = "pcapng_default_10^-6"
    offset_value = last(14)
    ts_offset = struct.unpack(endian + "q", offset_value)[0] if offset_value and len(offset_value) == 8 else 0
    filter_value = last(11)
    filter_metadata = {
        "present": True if filter_value else None,
        "type_code": int(filter_value[0]) if filter_value else None,
        "metadata_status": "observed" if filter_value else "not_recorded",
        "expression_redacted": True,
    }
    speed_value = last(8)
    return {
        "section_index": section_index,
        "interface_id": interface_id,
        "link_type": link_type,
        "snaplen": snaplen,
        "interface_name": _option_text(last(2)) if last(2) is not None else None,
        "interface_description": _option_text(last(3)) if last(3) is not None else None,
        "interface_speed_bits_per_second": struct.unpack(endian + "Q", speed_value)[0] if speed_value and len(speed_value) == 8 else None,
        "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_raw": raw_resolution,
        "timestamp_resolution_source": resolution_source,
        "timestamp_offset_seconds": ts_offset,
        "capture_filter": filter_metadata,
        "operating_system": _option_text(last(12)) if last(12) is not None else None,
        "hardware": _option_text(last(15)) if last(15) is not None else None,
        "fcs_length_bytes": last(13)[0] if last(13) else None,
        "metadata_status": "observed",
    }


def _pcapng_epb_metadata(options_data: bytes, endian: str) -> tuple[dict, str | None, int | None]:
    options = _ng_option_map(options_data, endian)
    flags_value = options.get(2, [])
    flags = struct.unpack(endian + "I", flags_value[-1])[0] if flags_value and len(flags_value[-1]) == 4 else None
    direction_bits = (flags & 0x3) if flags is not None else 0
    direction = "inbound" if direction_bits == 1 else "outbound" if direction_bits == 2 else None
    reception_bits = ((flags >> 2) & 0x7) if flags is not None else None
    packet_flags = None
    if flags is not None:
        packet_flags = {
            "raw": flags,
            "direction": direction or "not_available",
            "direction_bits": direction_bits,
            "reception_type": {
                1: "unicast", 2: "multicast", 3: "broadcast", 4: "promiscuous",
            }.get(reception_bits, "not_specified"),
            "fcs_length_bytes": (flags >> 5) & 0x0f,
            "checksum_not_ready": bool(flags & (1 << 9)),
            "checksum_valid": bool(flags & (1 << 10)),
            "tcp_segmentation_offloaded": bool(flags & (1 << 11)),
            "reserved_bits": (flags >> 12) & 0x0f,
            "link_layer_error_bits": (flags >> 16) & 0xffff,
        }
    drop_values = options.get(4, [])
    dropcount = struct.unpack(endian + "Q", drop_values[-1])[0] if drop_values and len(drop_values[-1]) == 8 else None
    return packet_flags or {}, direction, dropcount


def _pcapng_isb_metadata(body: bytes, endian: str, section_index: int, interfaces: list[dict]) -> dict:
    if len(body) < 12:
        raise CaptureError("Malformed PCAPNG interface statistics block")
    interface_id, timestamp_high, timestamp_low = struct.unpack(endian + "III", body[:12])
    if interface_id >= len(interfaces):
        raise CaptureError(f"PCAPNG statistics reference missing interface {interface_id}")
    interface = interfaces[interface_id]
    timestamp_units = (timestamp_high << 32) | timestamp_low
    resolution = interface["timestamp_resolution_seconds"]
    timestamp = timestamp_units * resolution + interface["timestamp_offset_seconds"]
    options = _ng_option_map(body[12:], endian)
    names = {
        2: "capture_start_timestamp", 3: "capture_end_timestamp",
        4: "interface_received", 5: "interface_dropped",
        6: "filter_accepted", 7: "os_dropped", 8: "user_delivered",
    }
    values = {}
    for code, name in names.items():
        raw_values = options.get(code, [])
        if not raw_values or len(raw_values[-1]) != 8:
            continue
        number = struct.unpack(endian + "Q", raw_values[-1])[0]
        values[name] = number * resolution + interface["timestamp_offset_seconds"] if code in (2, 3) else number
    return {
        "section_index": section_index,
        "interface_id": interface_id,
        "statistics_timestamp": timestamp,
        "counters": values,
        "metadata_status": "observed",
    }
