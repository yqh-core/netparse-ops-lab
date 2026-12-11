from __future__ import annotations

from io import BytesIO
import hashlib
import struct
from pathlib import Path

from netparse.capture_observation import CaptureObservationBuilder
from netparse.decoder import decode_packet
from netparse.models import PacketSessionFact
from netparse.service import _build_scoped_communication_analysis, _packet_summary_dict
from netparse.pcap import iter_capture, read_capture
from types import SimpleNamespace


def _block(block_type: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def _option(code: int, value: bytes) -> bytes:
    padded_length = (len(value) + 3) & ~3
    return (
        struct.pack("<HH", code, len(value))
        + value
        + (b"\x00" * (padded_length - len(value)))
    )


def _option_end() -> bytes:
    return struct.pack("<HH", 0, 0)


def _pcapng_with_observation_metadata(
    direction_flags: int = 1,
    include_spb: bool = True,
    include_filter: bool = True,
) -> bytes:
    # Section Header Block.
    shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)

    # Interface Description Block: Ethernet, snaplen 64, nanosecond clock,
    # +2-second timestamp offset, interface name and optional capture filter.
    idb_options = [
        _option(2, b"eth-mirror0"),
        _option(9, b"\x09"),
        _option(14, struct.pack("<q", 2)),
    ]
    if include_filter:
        idb_options.append(_option(11, b"\x00udp port 5060"))
    idb_options.append(_option_end())
    idb = struct.pack("<HHI", 1, 0, 64) + b"".join(idb_options)

    frame = b"0123456789AB"
    padded_frame = frame + (b"\x00" * ((-len(frame)) % 4))
    epb_options = b"".join([
        _option(2, struct.pack("<I", direction_flags)),
        _option(4, struct.pack("<Q", 3)),
        _option_end(),
    ])
    epb = (
        struct.pack("<IIIII", 0, 0, 3_000_000_000, len(frame), 20)
        + padded_frame
        + epb_options
    )

    # SPB has no timestamp. Its original length and IDB snaplen determine
    # the captured packet length; it must not be counted as timestamp zero.
    spb_frame = b"abcdefghijkl"
    spb = struct.pack("<I", len(spb_frame)) + spb_frame

    # Interface Statistics Block: IFDROP=2, OSDROP=1, IFRECV=10.
    isb_options = b"".join([
        _option(4, struct.pack("<Q", 10)),
        _option(5, struct.pack("<Q", 2)),
        _option(6, struct.pack("<Q", 9)),
        _option(7, struct.pack("<Q", 1)),
        _option(8, struct.pack("<Q", 9)),
        _option_end(),
    ])
    isb = struct.pack("<III", 0, 0, 4_000_000_000) + isb_options

    blocks = [
        _block(0x0A0D0D0A, shb),
        _block(1, idb),
        _block(6, epb),
    ]
    if include_spb:
        blocks.append(_block(3, spb))
    blocks.append(_block(5, isb))
    return b"".join(blocks)

def _builder(filename: str, data: bytes, point: str = "SIPAG", role: str = "mirror"):
    return CaptureObservationBuilder(
        filename=filename,
        file_size_bytes=len(data),
        capture_point=point,
        capture_role=role,
    )


def test_pcapng_observation_preserves_sections_interface_packet_and_drop_facts():
    data = _pcapng_with_observation_metadata()
    builder = _builder(r"C:\\sensitive\\private\\capture.pcapng", data)
    packets = list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert len(packets) == 2
    assert packets[0].timestamp == 5.0  # 3 seconds at 1 ns + 2 seconds offset
    assert packets[0].captured_len == 12
    assert packets[0].original_len == 20
    assert packets[0].interface_id == 0
    assert packets[0].section_index == 0
    assert packets[0].packet_direction == "inbound"
    assert packets[0].packet_dropcount == 3
    assert packets[1].timestamp_available is False
    assert packets[1].interface_id == 0

    assert observation["schema_version"] == "capture-observation-1"
    assert observation["capture_format"] == "pcapng"
    assert observation["source_filename"] == "capture.pcapng"
    assert observation["input_sha256"] == hashlib.sha256(data).hexdigest()
    assert observation["capture_id"] == hashlib.sha256(data).hexdigest()[:16]
    assert observation["observation_context"]["capture_point_source"] == "user_input"
    assert observation["observation_context"]["capture_role_source"] == "user_input"

    assert len(observation["sections"]) == 1
    assert observation["sections"][0]["version_major"] == 1
    assert len(observation["interfaces"]) == 1
    interface = observation["interfaces"][0]
    assert interface["interface_id"] == 0
    assert interface["interface_name"] == "eth-mirror0"
    assert interface["link_type"] == 1
    assert interface["snaplen"] == 64
    assert interface["timestamp_resolution_seconds"] == 1e-9
    assert interface["timestamp_offset_seconds"] == 2
    assert interface["capture_filter"]["present"] is True
    assert interface["capture_filter"]["expression_redacted"] is True
    assert "udp port 5060" not in str(observation)

    stats = observation["packet_statistics"]
    assert stats["packet_count"] == 2
    assert stats["truncated_packet_count"] == 1
    assert stats["timestamp_missing_count"] == 1
    assert stats["epb_dropcount_total"] == 3
    assert stats["direction_counts"] == {"inbound": 1, "outbound": 0, "unknown": 1}
    assert stats["direction_metadata_coverage"] == "partial"
    assert observation["metadata_availability"]["interface_drop_counters"] == "observed"
    assert observation["metadata_availability"]["packet_dropcount"] == "observed"
    assert observation["metadata_availability"]["packet_direction"] == "observed"

    codes = {finding["code"] for finding in observation["quality_findings"]}
    assert "CAPTURE_TRUNCATED" in codes
    assert "CAPTURE_DROP_COUNTERS_NONZERO" in codes
    assert "CAPTURE_TIMESTAMP_MISSING" in codes
    # One known inbound packet plus an SPB packet with no direction metadata is
    # partial coverage, not enough evidence for a one-direction conclusion.
    assert "CAPTURE_ONE_DIRECTION_OBSERVED" not in codes


def test_pcapng_bytes_and_file_stream_observation_paths_are_equivalent():
    data = _pcapng_with_observation_metadata()
    bytes_builder = _builder("same.pcapng", data)
    stream_builder = _builder("same.pcapng", data)

    bytes_packets = list(iter_capture(data, observation=bytes_builder))
    stream = BytesIO(data)
    stream.seek(7)
    stream_packets = list(iter_capture(stream, observation=stream_builder))

    assert [(p.timestamp, p.captured_len, p.original_len, p.interface_id, p.timestamp_available)
            for p in bytes_packets] == [
                (p.timestamp, p.captured_len, p.original_len, p.interface_id, p.timestamp_available)
                for p in stream_packets
            ]
    assert stream.tell() == 7  # reader restores the caller's original file cursor
    assert bytes_builder.build("a" * 64) == stream_builder.build("a" * 64)


def test_classic_pcap_observation_keeps_global_header_and_unknown_direction_unknown():
    frame = bytes.fromhex("00112233445566778899aabb0800")
    global_header = (
        bytes.fromhex("d4c3b2a1")
        + struct.pack("<HHiiII", 2, 4, 3600, 0, 96, 1)
    )
    packet_header = struct.pack("<IIII", 10, 250_000, len(frame), len(frame))
    data = global_header + packet_header + frame
    builder = _builder("classic.pcap", data, point="host-NIC", role="host")

    packets = list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert len(packets) == 1
    assert packets[0].timestamp == 10.25
    assert observation["capture_header"]["global_snaplen"] == 96
    assert observation["capture_header"]["link_type"] == 1
    assert observation["capture_header"]["timestamp_resolution_seconds"] == 1e-6
    assert observation["capture_header"]["timezone_correction_raw_seconds"] == 3600
    assert observation["interfaces"][0]["snaplen"] == 96
    assert observation["interfaces"][0]["direction_counts"] == {
        "inbound": 0, "outbound": 0, "unknown": 1,
    }
    assert observation["packet_statistics"]["direction_metadata_coverage"] == "not_encoded_or_unavailable"
    assert observation["metadata_availability"]["packet_direction"] == "not_recorded"
    assert observation["metadata_availability"]["interface_drop_counters"] == "not_recorded"
    assert observation["metadata_availability"]["packet_dropcount"] == "not_recorded"
    assert observation["metadata_availability"]["capture_filter"] == "not_recorded"
    assert observation["interfaces"][0]["capture_filter"]["present"] is None
    assert "unknown, not zero" in observation["quality_scope_note"]
    assert observation["quality_status"] == "no_issue_observed_in_available_metadata"
    assert not observation["quality_findings"]


def test_capture_service_report_exposes_observation_for_file_backed_input():
    from netparse.service import analyze_capture

    sample = Path(__file__).resolve().parents[1] / "samples" / "tcp_ops_lab.pcap"
    data = sample.read_bytes()
    report = analyze_capture(
        BytesIO(data),
        filename=r"C:\\private\\uploads\\sample.pcap",
        capture_point="authorized-TAP-A",
        capture_role="tap",
    )

    observation = report["capture_observation"]
    assert observation["capture_format"] == "pcap"
    assert observation["input_sha256"] == hashlib.sha256(data).hexdigest()
    assert observation["file_size_bytes"] == len(data)
    assert observation["source_filename"] == "sample.pcap"
    assert observation["observation_context"] == {
        "capture_point": "authorized-TAP-A",
        "capture_point_source": "user_input",
        "capture_role": "tap",
        "capture_role_source": "user_input",
    }
    assert observation["packet_statistics"]["packet_count"] == report["packet_count"]


def test_direction_flags_present_but_unknown_are_not_treated_as_one_direction():
    data = _pcapng_with_observation_metadata(
        direction_flags=0, include_spb=False, include_filter=False
    )
    builder = _builder("direction-unknown.pcapng", data)
    list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert observation["packet_statistics"]["direction_metadata_observations"] == 1
    assert observation["packet_statistics"]["direction_metadata_coverage"] == "partial"
    assert observation["metadata_availability"]["packet_direction"] == "observed"
    assert observation["metadata_availability"]["capture_filter"] == "not_recorded"
    assert observation["interfaces"][0]["capture_filter"]["present"] is None
    assert "CAPTURE_ONE_DIRECTION_OBSERVED" not in {
        item["code"] for item in observation["quality_findings"]
    }


def test_complete_one_direction_metadata_creates_caveated_capture_finding():
    data = _pcapng_with_observation_metadata(direction_flags=1, include_spb=False)
    builder = _builder("one-direction.pcapng", data)
    list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert observation["packet_statistics"]["direction_metadata_coverage"] == "complete"
    finding = next(
        item for item in observation["quality_findings"]
        if item["code"] == "CAPTURE_ONE_DIRECTION_OBSERVED"
    )
    assert finding["observed"]["observed_direction"] == "inbound"
    assert "does not prove" in finding["caveat"]



def test_spb_timestamp_availability_and_section_scope_survive_decode_and_compaction():
    raw = _pcapng_with_observation_metadata()
    capture_packets = list(iter_capture(raw))
    assert len(capture_packets) == 2

    decoded = [decode_packet(packet) for packet in capture_packets]
    assert decoded[0].timestamp_available is True
    assert decoded[1].timestamp_available is False
    assert decoded[0].section_index == 0
    assert decoded[1].section_index == 0

    compact = PacketSessionFact.from_parsed(decoded[1])
    assert compact.timestamp_available is False
    assert compact.section_index == 0
    assert compact.interface_id == decoded[1].interface_id

    full_dict = decoded[1].to_dict()
    assert full_dict["timestamp"] is None
    assert full_dict["timestamp_available"] is False
    assert full_dict["section_index"] == 0

    compact_summary = _packet_summary_dict(compact)
    assert compact_summary["timestamp"] is None
    assert compact_summary["timestamp_available"] is False
    assert compact_summary["section_index"] == 0


def test_communication_analysis_is_partitioned_by_section_and_blocks_untimed_scopes():
    packets = [
        SimpleNamespace(index=1, timestamp=0.0, timestamp_available=False, section_index=0, interface_id=0),
        SimpleNamespace(index=2, timestamp=0.0, timestamp_available=False, section_index=1, interface_id=0),
    ]
    result = _build_scoped_communication_analysis(
        packets, [], capture_id="capture-scope-test", tcp_mode="diagnostics_only",
    )

    assert result["status"] == "scope_partitioned"
    assert result["observation_count"] == 2
    assert result["cross_scope_correlation"]["status"] == "not_performed"
    assert {
        item["observation_scope"]["section_index"] for item in result["observations"]
    } == {0, 1}
    assert all(item["analysis"]["status"] == "timing_unavailable" for item in result["observations"])
