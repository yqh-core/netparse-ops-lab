from types import SimpleNamespace

import pytest

from netparse.capture_observation import CaptureObservationBuilder


def _packet(index, section, interface, timestamp=None, timestamp_available=True):
    return SimpleNamespace(
        index=index,
        section_index=section,
        interface_id=interface,
        captured_len=64,
        original_len=64,
        link_type=1,
        timestamp_available=timestamp_available,
        timestamp=timestamp,
        packet_flags=None,
        packet_direction="unknown",
        packet_dropcount=None,
    )


def _builder():
    builder = CaptureObservationBuilder(
        filename="multi-section.pcapng",
        file_size_bytes=256,
        capture_point="SBC mirror",
        capture_role="sbc",
    )
    for section in (0, 1):
        builder.add_interface({
            "section_index": section,
            "interface_id": 0,
            "interface_name": f"eth{section}",
            "link_type": 1,
            "metadata_status": "observed",
            "timestamp_resolution_seconds": 0.000001,
        })
    return builder


def test_legacy_capture_observation_does_not_include_timeline_or_frame_markers():
    builder = _builder()
    builder.observe_packet(_packet(1, 0, 0, 10.0))
    observation = builder.build("a" * 64)

    assert "observation_timeline" not in observation
    assert all("first_frame_number" not in row for row in observation["interfaces"])
    assert all("last_frame_number" not in row for row in observation["interfaces"])


def test_timeline_keeps_same_interface_ids_in_different_sections_independent():
    builder = _builder()
    builder.observe_packet(_packet(1, 0, 0, 10.0))
    builder.observe_packet(_packet(2, 1, 0, 10.0))

    observation = builder.build("a" * 64, include_timeline=True)
    timeline = observation["observation_timeline"]
    tracks = timeline["tracks"]

    assert timeline["schema_version"] == "observation-timeline-1"
    assert timeline["time_basis"] == "raw_capture_timestamp"
    assert timeline["scope_policy"] == "capture_section_interface_isolated"
    assert timeline["cross_capture_comparison"] == "not_performed"
    assert timeline["normalization_applied"] is False
    assert len(tracks) == 2
    assert {track["scope_key"] for track in tracks} == {
        "section:0/interface:0",
        "section:1/interface:0",
    }
    assert len({track["track_id"] for track in tracks}) == 2
    assert tracks[0]["timestamp_min_observed_raw"] == 10.0
    assert tracks[1]["timestamp_min_observed_raw"] == 10.0
    assert all(track["clock_validity"] == "unknown" for track in tracks)
    assert all(track["time_alignment"] == "independent_raw" for track in tracks)
    assert all(track["normalization_applied"] is False for track in tracks)


def test_timeline_preserves_record_order_frames_missing_and_non_monotonic_timestamps():
    builder = _builder()
    builder.observe_packet(_packet(1, 0, 0, 100.0))
    builder.observe_packet(_packet(2, 0, 0, 95.0))
    builder.observe_packet(_packet(3, 0, 0, timestamp_available=False))

    observation = builder.build("b" * 64, include_timeline=True)
    track = observation["observation_timeline"]["tracks"][0]

    assert track["packet_count"] == 3
    assert track["first_frame_number"] == 1
    assert track["last_frame_number"] == 3
    assert track["first_frame_timestamp_raw"] == 100.0
    assert track["last_frame_timestamp_raw"] is None
    assert track["timestamp_first_observed_raw"] == 100.0
    assert track["timestamp_last_observed_raw"] == 95.0
    assert track["timestamp_min_observed_raw"] == 95.0
    assert track["timestamp_max_observed_raw"] == 100.0
    assert track["timestamp_missing_count"] == 1
    assert track["timestamp_non_monotonic_count"] == 1
    assert track["markers"] == [
        {"event_type": "first_recorded_packet", "frame_number": 1, "timestamp_raw": 100.0},
        {"event_type": "last_recorded_packet", "frame_number": 3, "timestamp_raw": None},
    ]


def test_classic_capture_uses_explicit_implicit_interface_scope():
    builder = CaptureObservationBuilder(
        filename="classic.pcap",
        file_size_bytes=64,
        capture_point="host",
        capture_role="client",
    )
    builder.observe_packet(_packet(1, 0, None, 42.0))
    observation = builder.build("c" * 64, include_timeline=True)

    track = observation["observation_timeline"]["tracks"][0]
    assert track["scope_key"] == "section:0/interface:implicit"
    assert track["interface_id"] is None
    assert track["first_frame_number"] == 1
    assert track["last_frame_number"] == 1
    assert track["markers"] == [
        {"event_type": "first_recorded_packet", "frame_number": 1, "timestamp_raw": 42.0}
    ]
