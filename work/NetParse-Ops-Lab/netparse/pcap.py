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


def iter_capture(data):
    """Yield packets from bytes or a seekable binary file without loading the capture.

    File-like inputs are rewound to byte zero for parsing and their original
    cursor is restored when iteration completes or is closed.
    """
    if hasattr(data, "read") and hasattr(data, "seek"):
        yield from _iter_capture_stream(data)
        return
    if len(data) < 4:
        raise CaptureError("File is too small to be a PCAP/PCAPNG capture")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(data)
        return
    if data[:4] in PCAP_MAGICS:
        yield from _iter_pcap(data)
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
        yield CapturePacket(idx, ts_sec + ts_frac * resolution, incl_len, orig_len, network, frame, data_offset=frame_offset)
        idx += 1


def _iter_pcapng(data: bytes):
    offset, endian, interfaces, idx = 0, None, [], 1
    while offset + 12 <= len(data):
        block_type_raw = data[offset:offset+4]
        if block_type_raw == b"\x0a\x0d\x0d\x0a":
            if offset + 28 > len(data):
                raise CaptureError("Truncated PCAPNG section header block")
            bom = data[offset+8:offset+12]
            if bom == b"\x4d\x3c\x2b\x1a": endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d": endian = ">"
            else: raise CaptureError("Invalid PCAPNG byte-order magic")
        if endian is None:
            raise CaptureError("PCAPNG section header missing")
        block_type, block_len = struct.unpack(endian + "II", data[offset:offset+8])
        if block_len < 12 or offset + block_len > len(data):
            raise CaptureError(f"Invalid/truncated PCAPNG block at offset {offset}")
        block = data[offset:offset+block_len]
        if struct.unpack(endian + "I", block[-4:])[0] != block_len:
            raise CaptureError(f"PCAPNG block length trailer mismatch at offset {offset}")
        body = block[8:-4]
        if block_type == 0x0A0D0D0A:  # Section Header Block
            interfaces = []
        elif block_type == 1:  # Interface Description Block
            if len(body) < 8: raise CaptureError("Malformed PCAPNG interface block")
            link_type, reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
            ts_resolution = 1e-6
            ts_offset = 0
            for code, val in _ng_options(body[8:], endian):
                if code == 9 and val:  # if_tsresol
                    b = val[0]
                    ts_resolution = (2.0 ** -(b & 0x7f)) if b & 0x80 else (10.0 ** -b)
                elif code == 14 and len(val) == 8:  # if_tsoffset
                    ts_offset = struct.unpack(endian + "q", val)[0]
            interfaces.append((link_type, ts_resolution, ts_offset))
        elif block_type == 6:  # Enhanced Packet Block
            if len(body) < 20: raise CaptureError("Malformed PCAPNG enhanced packet block")
            iface, tsh, tsl, caplen, origlen = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(interfaces): raise CaptureError(f"PCAPNG packet references missing interface {iface}")
            padded = (caplen + 3) & ~3
            if 20 + padded > len(body): raise CaptureError("Truncated PCAPNG enhanced packet data")
            frame = body[20:20+caplen]
            link_type, res, tso = interfaces[iface]
            ts = ((tsh << 32) | tsl) * res + tso
            yield CapturePacket(idx, ts, caplen, origlen, link_type, frame, iface, data_offset=offset+28)
            idx += 1
        elif block_type == 3:  # Simple Packet Block; no timestamp
            if len(body) >= 4 and interfaces:
                origlen = struct.unpack(endian + "I", body[:4])[0]
                caplen = min(origlen, len(body)-4)
                link_type, _, _ = interfaces[0]
                yield CapturePacket(idx, 0.0, caplen, origlen, link_type, body[4:4+caplen], 0, ["PCAPNG Simple Packet Block has no timestamp; timestamp shown as 0"], data_offset=offset+12)
                idx += 1
        offset += block_len




def _iter_capture_stream(stream):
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
            yield from _iter_pcap_stream(stream)
            return
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _iter_pcapng_stream(stream)
            return
        raise CaptureError("Unrecognized capture format. Expected classic PCAP or PCAPNG.")
    finally:
        if original_position is not None:
            stream.seek(original_position)


def _iter_pcap_stream(stream):
    header = stream.read(24)
    if len(header) < 24:
        raise CaptureError("Truncated classic PCAP global header")
    endian, resolution = PCAP_MAGICS[header[:4]]
    major, minor, thiszone, sigfigs, snaplen, network_info = struct.unpack(endian + "HHiiII", header[4:24])
    network = network_info & 0xFFFF
    if major != 2:
        raise CaptureError(f"Unsupported PCAP major version: {major}")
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
        yield CapturePacket(idx, ts_sec + ts_frac * resolution, incl_len, orig_len,
                            network, frame, data_offset=frame_offset)
        idx += 1


def _iter_pcapng_stream(stream):
    offset, endian, interfaces, idx = 0, None, [], 1
    while True:
        header = stream.read(8)
        if not header:
            return
        if len(header) < 8:
            raise CaptureError(f"Truncated PCAPNG block header at offset {offset}")
        block_type_raw = header[:4]
        bom = b""
        if block_type_raw == b"\x0a\x0d\x0d\x0a":
            bom = stream.read(4)
            if len(bom) < 4:
                raise CaptureError("Truncated PCAPNG section header block")
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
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
            interfaces = []
        elif block_type == 1:
            if len(body) < 8:
                raise CaptureError("Malformed PCAPNG interface block")
            link_type, reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
            ts_resolution = 1e-6
            ts_offset = 0
            for code, val in _ng_options(body[8:], endian):
                if code == 9 and val:
                    value = val[0]
                    ts_resolution = (2.0 ** -(value & 0x7f)) if value & 0x80 else (10.0 ** -value)
                elif code == 14 and len(val) == 8:
                    ts_offset = struct.unpack(endian + "q", val)[0]
            interfaces.append((link_type, ts_resolution, ts_offset))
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
            link_type, resolution, ts_offset = interfaces[iface]
            timestamp = ((tsh << 32) | tsl) * resolution + ts_offset
            yield CapturePacket(idx, timestamp, caplen, origlen, link_type, frame,
                                iface, data_offset=offset + 28)
            idx += 1
        elif block_type == 3:
            if len(body) >= 4 and interfaces:
                origlen = struct.unpack(endian + "I", body[:4])[0]
                caplen = min(origlen, len(body) - 4)
                link_type, _, _ = interfaces[0]
                frame = body[4:4 + caplen]
                yield CapturePacket(idx, 0.0, caplen, origlen, link_type, frame, 0,
                                    ["PCAPNG Simple Packet Block has no timestamp; timestamp shown as 0"],
                                    data_offset=offset + 12)
                idx += 1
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
