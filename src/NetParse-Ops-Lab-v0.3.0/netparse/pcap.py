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


def read_capture(data: bytes) -> list[CapturePacket]:
    if len(data) < 4:
        raise CaptureError("File is too small to be a PCAP/PCAPNG capture")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data)
    if data[:4] in PCAP_MAGICS:
        return _read_pcap(data)
    raise CaptureError("Unrecognized capture format. Expected classic PCAP or PCAPNG.")


def read_capture_file(path: str | Path) -> list[CapturePacket]:
    return read_capture(Path(path).read_bytes())


def _read_pcap(data: bytes) -> list[CapturePacket]:
    endian, resolution = PCAP_MAGICS[data[:4]]
    if len(data) < 24:
        raise CaptureError("Truncated classic PCAP global header")
    major, minor, thiszone, sigfigs, snaplen, network_info = struct.unpack(endian + "HHiiII", data[4:24])
    network = network_info & 0xFFFF  # LinkType occupies the low 16 bits; upper bits carry additional information.
    if major != 2:
        raise CaptureError(f"Unsupported PCAP major version: {major}")
    offset, idx, packets = 24, 1, []
    while offset < len(data):
        if len(data) - offset < 16:
            raise CaptureError(f"Truncated PCAP packet header at packet {idx}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset+16])
        offset += 16
        if incl_len > len(data) - offset:
            raise CaptureError(f"Truncated PCAP packet data at packet {idx}: expected {incl_len} bytes")
        frame = data[offset:offset+incl_len]
        offset += incl_len
        packets.append(CapturePacket(idx, ts_sec + ts_frac * resolution, incl_len, orig_len, network, frame))
        idx += 1
    return packets


def _read_pcapng(data: bytes) -> list[CapturePacket]:
    offset, endian, interfaces, packets, idx = 0, None, [], [], 1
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
            packets.append(CapturePacket(idx, ts, caplen, origlen, link_type, frame, iface))
            idx += 1
        elif block_type == 3:  # Simple Packet Block; no timestamp
            if len(body) >= 4 and interfaces:
                origlen = struct.unpack(endian + "I", body[:4])[0]
                caplen = min(origlen, len(body)-4)
                link_type, _, _ = interfaces[0]
                packets.append(CapturePacket(idx, 0.0, caplen, origlen, link_type, body[4:4+caplen], 0, ["PCAPNG Simple Packet Block has no timestamp; timestamp shown as 0"]))
                idx += 1
        offset += block_len
    return packets


def _ng_options(data: bytes, endian: str):
    off = 0
    while off + 4 <= len(data):
        code, length = struct.unpack(endian + "HH", data[off:off+4]); off += 4
        if code == 0: break
        padded = (length + 3) & ~3
        if off + padded > len(data): break
        yield code, data[off:off+length]
        off += padded
