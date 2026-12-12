from __future__ import annotations

from typing import Any


def build_observation_timeline(
    capture_observation: dict[str, Any], observation_index: int = 0,
) -> dict[str, Any]:
    """Build independent raw-time tracks for each capture Section/interface.

    This view intentionally performs no cross-capture alignment or correlation.
    """
    observation_context = capture_observation.get("observation_context") or {}
    capture_context = observation_context.get("capture_context") or {}
    clock = capture_context.get("clock") or {}
    capture_id = capture_observation.get("capture_id") or "unknown-capture"
    capture_point = observation_context.get("capture_point", "Unknown")
    capture_role = observation_context.get("capture_role", "unknown")
    role_source = observation_context.get("capture_role_source", "unknown")
    sensor_id = capture_context.get("sensor_id")
    sensor_role = capture_context.get("sensor_role") or capture_role
    tracks: list[dict[str, Any]] = []

    for interface in capture_observation.get("interfaces", []):
        section_index = int(interface.get("section_index", 0) or 0)
        interface_id = interface.get("interface_id")
        interface_token = "implicit" if interface_id is None else str(int(interface_id))
        scope_key = f"section:{section_index}/interface:{interface_token}"
        first_frame = interface.get("first_frame_number")
        last_frame = interface.get("last_frame_number")
        first_frame_timestamp = interface.get("first_frame_timestamp_raw")
        last_frame_timestamp = interface.get("last_frame_timestamp_raw")

        markers = []
        if first_frame is not None:
            markers.append({
                "event_type": "first_recorded_packet",
                "frame_number": int(first_frame),
                "timestamp_raw": first_frame_timestamp,
            })
        if last_frame is not None and last_frame != first_frame:
            markers.append({
                "event_type": "last_recorded_packet",
                "frame_number": int(last_frame),
                "timestamp_raw": last_frame_timestamp,
            })

        tracks.append({
            "track_id": f"{capture_id}:observation:{int(observation_index)}:{scope_key}",
            "capture_id": capture_id,
            "observation_index": int(observation_index),
            "section_index": section_index,
            "interface_id": interface_id,
            "scope_key": scope_key,
            "interface_name": interface.get("interface_name"),
            "link_type": interface.get("link_type"),
            "timestamp_resolution_seconds": interface.get("timestamp_resolution_seconds"),
            "capture_point": capture_point,
            "capture_role": capture_role,
            "role_source": role_source,
            "sensor_id": sensor_id,
            "sensor_role": sensor_role,
            "packet_count": int(interface.get("packet_count", 0) or 0),
            "first_frame_number": first_frame,
            "last_frame_number": last_frame,
            "first_frame_timestamp_raw": first_frame_timestamp,
            "last_frame_timestamp_raw": last_frame_timestamp,
            "timestamp_first_observed_raw": interface.get("timestamp_first_observed"),
            "timestamp_last_observed_raw": interface.get("timestamp_last_observed"),
            "timestamp_min_observed_raw": interface.get("timestamp_min_observed"),
            "timestamp_max_observed_raw": interface.get("timestamp_max_observed"),
            "timestamp_missing_count": int(interface.get("timestamp_missing_count", 0) or 0),
            "timestamp_non_monotonic_count": int(interface.get("timestamp_non_monotonic_count", 0) or 0),
            "clock_validity": clock.get("validity", "unknown"),
            "clock_id": clock.get("clock_id"),
            "time_alignment": "independent_raw",
            "normalization_applied": False,
            "markers": markers,
        })

    tracks.sort(key=lambda item: (
        item["section_index"],
        -1 if item["interface_id"] is None else int(item["interface_id"]),
    ))
    return {
        "schema_version": "observation-timeline-1",
        "observation_index": int(observation_index),
        "time_basis": "raw_capture_timestamp",
        "scope_policy": "capture_section_interface_isolated",
        "cross_capture_comparison": "not_performed",
        "normalization_applied": False,
        "tracks": tracks,
    }
