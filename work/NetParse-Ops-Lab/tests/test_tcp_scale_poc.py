from pathlib import Path

from netparse.decoder import decode_packet
from netparse.pcap import read_capture
from netparse.sessions import analyze_sessions
from tools.tcp_scale_poc import scenarios, tcp_frame, write_pcap


def test_synthetic_tcp_frame_has_valid_ipv4_and_tcp_headers():
    frame = tcp_frame("192.0.2.1", "198.51.100.2", 12345, 443,
                      1000, 0, 0x18, b"hello", 1)
    packet = read_capture(
        b"\xd4\xc3\xb2\xa1" +
        (2).to_bytes(2, "little") + (4).to_bytes(2, "little") +
        bytes(8) + (65535).to_bytes(4, "little") + (1).to_bytes(4, "little") +
        (1).to_bytes(4, "little") + bytes(4) +
        len(frame).to_bytes(4, "little") + len(frame).to_bytes(4, "little") + frame
    )[0]
    parsed = decode_packet(packet)
    assert parsed.tcp is not None
    assert parsed.tcp["payload_length"] == 5
    assert parsed.ip["src"] == "192.0.2.1"
    assert "IPV4_CHECKSUM_MISMATCH" not in [d.code for d in parsed.diagnostics]


def test_edge_case_prelude_contains_fin_before_later_sequence_payload():
    items = scenarios()
    fin = next(i for i, item in enumerate(items) if item[6] == 0x11)
    later_payload = next(i for i, item in enumerate(items)
                         if i > fin and item[6] == 0x18 and item[4] == 1193)
    assert fin < later_payload
    assert items[fin][4] == items[later_payload][4]


def test_generated_capture_is_deterministic_and_decodable(tmp_path: Path):
    first = tmp_path / "first.pcap"
    second = tmp_path / "second.pcap"
    a = write_pcap(first, 32 * 1024, payload_size=256)
    b = write_pcap(second, 32 * 1024, payload_size=256)
    assert a["sha256"] == b["sha256"]
    assert a["packets"] == b["packets"]
    packets = read_capture(first.read_bytes())
    assert len(packets) == a["packets"]
    parsed = [decode_packet(packet) for packet in packets]
    assert all(packet.tcp is not None for packet in parsed)
    sessions = analyze_sessions(parsed)
    assert sessions
    assert any(len(session["findings"]) for session in sessions)
