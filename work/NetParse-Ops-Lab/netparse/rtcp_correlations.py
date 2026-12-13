from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from itertools import combinations
import json
from math import isfinite
from typing import Any

from .observation_context import ClockEvidence


_MAX_CANDIDATE_EDGES = 2000
_MAX_TOTAL_CANDIDATE_EVIDENCE_REFS = 40000
_REPORT_VALUE_FIELDS = (
    "fraction_lost",
    "cumulative_packets_lost",
    "highest_sequence",
    "interarrival_jitter",
    "lsr",
    "dlsr",
)
_CLOCK_FIELDS = {
    "clock_id",
    "source",
    "reference_clock_id",
    "timezone",
    "time_scale",
    "reference_time_scale",
    "timestamp_resolution_seconds",
    "offset_seconds",
    "uncertainty_seconds",
    "sync_method",
    "evidence_refs",
    "valid_from",
    "valid_until",
    "validity",
}


def _scope_analyses(communication: Any):
    if not isinstance(communication, dict):
        return
    scoped = communication.get("observations")
    if communication.get("status") == "scope_partitioned" and isinstance(scoped, list):
        for item in scoped:
            if isinstance(item, dict) and isinstance(item.get("analysis"), dict):
                yield item["analysis"]
        return
    yield communication


def _fingerprint(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    return sha256(payload.encode("utf-8")).hexdigest()[:20]


def _capture_observation(report: dict[str, Any]) -> dict[str, Any]:
    value = report.get("capture_observation")
    return value if isinstance(value, dict) else {}


def _capture_context(report: dict[str, Any]) -> dict[str, Any]:
    observation_context = _capture_observation(report).get("observation_context")
    if not isinstance(observation_context, dict):
        return {}
    value = observation_context.get("capture_context")
    return value if isinstance(value, dict) else {}


def _clock_from_report(report: dict[str, Any]) -> ClockEvidence | None:
    raw = _capture_context(report).get("clock")
    if not isinstance(raw, dict):
        return None
    values = {key: raw[key] for key in _CLOCK_FIELDS if key in raw}
    evidence_refs = values.get("evidence_refs", ())
    if not isinstance(evidence_refs, (list, tuple)):
        return None
    values["evidence_refs"] = tuple(evidence_refs)
    try:
        return ClockEvidence(**values)
    except (TypeError, ValueError):
        return None


def _report_identity(report: dict[str, Any]) -> tuple[Any, ...] | None:
    report_type = report.get("report_type")
    if report_type not in {"SR", "RR"}:
        return None

    identity_fields = ("reporter_ssrc", "report_target_ssrc", *_REPORT_VALUE_FIELDS)
    values = []
    for name in identity_fields:
        value = report.get(name)
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        values.append(value)
    return (report_type, *values)


def _read_capture_timestamp(location: dict[str, Any]) -> tuple[float | None, str | None]:
    timestamp = location.get("capture_timestamp")
    if not isinstance(timestamp, dict) or timestamp.get("available") is not True:
        return None, "unavailable"
    value = timestamp.get("value")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None, "invalid"
    result = float(value)
    if not isfinite(result):
        return None, "invalid"
    return result, None


def _timestamp_iso8601(value: float) -> str | None:
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _clock_unusable_reason(clock: ClockEvidence, timestamp_text: str) -> str:
    if clock.validity == "expired":
        return "CLOCK_EVIDENCE_EXPIRED"
    try:
        instant = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
        start = datetime.fromisoformat(clock.valid_from.replace("Z", "+00:00")) if clock.valid_from else None
        end = datetime.fromisoformat(clock.valid_until.replace("Z", "+00:00")) if clock.valid_until else None
        if start is not None and instant < start:
            return "CLOCK_EVIDENCE_OUTSIDE_VALIDITY_WINDOW"
        if end is not None and instant > end:
            return "CLOCK_EVIDENCE_OUTSIDE_VALIDITY_WINDOW"
    except (AttributeError, TypeError, ValueError):
        pass
    return "CLOCK_EVIDENCE_UNUSABLE"


def _time_comparability(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    left_timestamp = left.get("_raw_timestamp")
    right_timestamp = right.get("_raw_timestamp")
    left_clock = left.get("_clock")
    right_clock = right.get("_clock")
    reasons: list[str] = []
    left_at = _timestamp_iso8601(left_timestamp) if left_timestamp is not None else None
    right_at = _timestamp_iso8601(right_timestamp) if right_timestamp is not None else None

    if left_timestamp is None:
        reasons.append(
            "LEFT_TIMESTAMP_INVALID"
            if left.get("_timestamp_status") == "invalid"
            else "LEFT_TIMESTAMP_UNAVAILABLE"
        )
    elif left_at is None:
        reasons.append("LEFT_TIMESTAMP_INVALID")

    if right_timestamp is None:
        reasons.append(
            "RIGHT_TIMESTAMP_INVALID"
            if right.get("_timestamp_status") == "invalid"
            else "RIGHT_TIMESTAMP_UNAVAILABLE"
        )
    elif right_at is None:
        reasons.append("RIGHT_TIMESTAMP_INVALID")

    normalized_left = None
    normalized_right = None
    if left_timestamp is not None and left_at is not None:
        if left_clock is None:
            reasons.append("LEFT_CLOCK_EVIDENCE_MISSING")
        elif not left_clock.is_usable(left_at):
            reasons.append("LEFT_" + _clock_unusable_reason(left_clock, left_at))
        elif left_clock.timestamp_resolution_seconds is None:
            reasons.append("LEFT_TIMESTAMP_RESOLUTION_UNKNOWN")

    if right_timestamp is not None and right_at is not None:
        if right_clock is None:
            reasons.append("RIGHT_CLOCK_EVIDENCE_MISSING")
        elif not right_clock.is_usable(right_at):
            reasons.append("RIGHT_" + _clock_unusable_reason(right_clock, right_at))
        elif right_clock.timestamp_resolution_seconds is None:
            reasons.append("RIGHT_TIMESTAMP_RESOLUTION_UNKNOWN")

    both_clocks_usable = (
        left_timestamp is not None
        and right_timestamp is not None
        and left_at is not None
        and right_at is not None
        and left_clock is not None
        and right_clock is not None
        and left_clock.is_usable(left_at)
        and right_clock.is_usable(right_at)
        and left_clock.timestamp_resolution_seconds is not None
        and right_clock.timestamp_resolution_seconds is not None
    )
    reference_clock_id = None
    time_scale = None
    combined_uncertainty = None
    ordering = "unknown"
    status = "NOT_COMPARABLE"

    if both_clocks_usable:
        if left_clock.reference_clock_id != right_clock.reference_clock_id:
            reasons.append("REFERENCE_CLOCK_MISMATCH")
        elif (
            left_clock.time_scale != right_clock.time_scale
            or left_clock.reference_time_scale != right_clock.reference_time_scale
        ):
            reasons.append("TIME_SCALE_MISMATCH")
        else:
            normalized_left = left_clock.to_reference_time(left_timestamp, left_at)
            normalized_right = right_clock.to_reference_time(right_timestamp, right_at)
            if normalized_left is None or normalized_right is None:
                reasons.append("CLOCK_NORMALIZATION_FAILED")
            else:
                reference_clock_id = left_clock.reference_clock_id
                time_scale = left_clock.reference_time_scale
                assert left_clock.uncertainty_seconds is not None
                assert right_clock.uncertainty_seconds is not None
                # Clock offsets are bounded by their uncertainty values.
                # Capture timestamp quantization contributes up to half a tick
                # on each side when the source supplies its resolution.
                combined_uncertainty = (
                    left_clock.uncertainty_seconds
                    + right_clock.uncertainty_seconds
                    + (left_clock.timestamp_resolution_seconds or 0.0) / 2.0
                    + (right_clock.timestamp_resolution_seconds or 0.0) / 2.0
                )
                delta = normalized_right - normalized_left
                if abs(delta) <= combined_uncertainty:
                    status = "NORMALIZED_ORDER_AMBIGUOUS"
                else:
                    status = "NORMALIZED_ORDERABLE"
                    ordering = "left_before_right" if delta > 0 else "right_before_left"

    return {
        "status": status,
        "reason_codes": sorted(set(reasons)),
        "reference_clock_domain_id": reference_clock_id,
        "time_scale": time_scale,
        "left_normalized_timestamp": normalized_left,
        "right_normalized_timestamp": normalized_right,
        "combined_uncertainty_seconds": combined_uncertainty,
        "ordering": ordering,
        "clock_model": {
            "model": "fixed_offset" if reference_clock_id is not None else "not_applied",
            "drift_status": "NOT_MODELED",
        },
        "delay_seconds": None,
        "jitter_seconds": None,
    }


def _duplicate_uploads_have_distinct_scope(left: dict[str, Any], right: dict[str, Any]) -> bool:
    if not left.get("_input_sha256") or left.get("_input_sha256") != right.get("_input_sha256"):
        return True
    left_sensor, right_sensor = left.get("sensor_id"), right.get("sensor_id")
    if left_sensor and right_sensor and left_sensor != right_sensor:
        return True
    left_observation = left.get("observation_id")
    right_observation = right.get("observation_id")
    if left_observation and right_observation and left_observation != right_observation:
        return True
    return False


def _capture_quality_summary(scoped_analysis: dict[str, Any]) -> dict[str, Any]:
    raw = scoped_analysis.get("capture_completeness")
    if not isinstance(raw, dict):
        return {
            "status": "unknown",
            "completeness_claim": "not_proven",
            "metadata_status": "capture_completeness_unavailable",
            "degradation_signals": [],
            "caveats": ["Capture completeness metadata is unavailable for this observation scope."],
        }
    time_window = raw.get("capture_time_window")
    if not isinstance(time_window, dict):
        time_window = {}
    caveats = raw.get("caveats")
    if not isinstance(caveats, list):
        caveats = []
    signals = raw.get("degradation_signals")
    if not isinstance(signals, list):
        signals = []
    return {
        "status": raw.get("status", "unknown"),
        "completeness_claim": raw.get("completeness_claim", "not_proven"),
        "metadata_status": raw.get("metadata_status", "unknown"),
        "packet_count": raw.get("packet_count"),
        "link_type": raw.get("link_type"),
        "snaplen": raw.get("snaplen"),
        "truncated_packet_count": raw.get("truncated_packet_count"),
        "timestamp_missing_count": raw.get("timestamp_missing_count"),
        "timestamp_invalid_count": raw.get("timestamp_invalid_count"),
        "timestamp_completeness": time_window.get("timestamp_completeness", "unknown"),
        "direction_metadata_coverage": raw.get("direction_metadata_coverage", "unknown"),
        "packet_dropcount_total": raw.get("packet_dropcount_total"),
        "drop_counter_status": raw.get("drop_counter_status", "not_recorded"),
        "capture_filter_present": raw.get("capture_filter_present"),
        "degradation_signals": [str(value) for value in signals[:16]],
        "caveats": [str(value) for value in caveats[:4]],
    }


def _public_side(side: dict[str, Any]) -> dict[str, Any]:
    return {
        "observation_index": side["observation_index"],
        "capture_id": side.get("capture_id"),
        "capture_scope_id": side.get("capture_scope_id"),
        "capture_point": side.get("capture_point"),
        "capture_role": side.get("capture_role"),
        "sensor_id": side.get("sensor_id"),
        "sensor_role": side.get("sensor_role"),
        "observation_id": side.get("observation_id"),
        "section_index": side.get("section_index"),
        "interface_id": side.get("interface_id"),
        "report_type": side["report_type"],
        "reporter_ssrc": side["reporter_ssrc"],
        "report_target_ssrc": side["report_target_ssrc"],
        "report_values": side["report_values"],
        "frame": side["frame"],
        "raw_capture_timestamp": side.get("_raw_timestamp"),
        "capture_completeness": side["capture_completeness"],
        "evidence_location": side["evidence_location"],
    }


def _make_edge(identity: tuple[Any, ...], left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    identity_fingerprint = _fingerprint(identity)
    edge_material = [
        identity_fingerprint,
        left["observation_index"],
        right["observation_index"],
        left.get("capture_scope_id"),
        right.get("capture_scope_id"),
        left["evidence_location"]["id"],
        right["evidence_location"]["id"],
    ]
    edge_id = "rtcp-rb-" + _fingerprint(edge_material)
    return {
        "edge_id": edge_id,
        "schema_version": "rtcp-report-block-correlation-1",
        "entity_type": "rtcp_report_block",
        "method": "rtcp_report_block_exact_fields",
        "status": "candidate",
        "confidence": "medium",
        "identity_basis": {
            "fingerprint": identity_fingerprint,
            "report_type": identity[0],
            "reporter_ssrc": identity[1],
            "report_target_ssrc": identity[2],
            "matched_fields": ["report_type", "reporter_ssrc", "report_target_ssrc", *_REPORT_VALUE_FIELDS],
            "match": "exact_report_block_fields",
        },
        "left": _public_side(left),
        "right": _public_side(right),
        "time_comparability": _time_comparability(left, right),
        "limitations": [
            "An exact RTCP report-block match is a cross-observation candidate, not proof of a common physical path or a confirmed media leg.",
            "Repeated identical report blocks within one capture observation are ambiguous and are not selected by timestamp or frame order.",
            "RTCP report values describe the reporter's sampled reception state; they are not a direct measurement of one-way network delay.",
            "Interarrival jitter remains in the RTP timestamp clock units; this projection does not convert it to milliseconds.",
            "A missing report or packet at one observation point is not proof of packet loss or remote transmission failure.",
            "Clock drift is not modeled. Time comparison is limited to the supplied fixed offset, uncertainty and validity window.",
        ],
        "rule_version": "d2.4.3-b3-4",
    }


def _entry_from_report(
    report: dict[str, Any],
    scoped_analysis: dict[str, Any],
    report_row: dict[str, Any],
    location: dict[str, Any],
    observation_index: int,
    clock: ClockEvidence | None,
) -> tuple[dict[str, Any] | None, str | None]:
    identity = _report_identity(report_row)
    if identity is None:
        return None, "report_identity_or_values_incomplete"

    observation = _capture_observation(report)
    observation_context = observation.get("observation_context")
    if not isinstance(observation_context, dict):
        observation_context = {}
    context = _capture_context(report)
    scope = scoped_analysis.get("observation_scope")
    if not isinstance(scope, dict):
        return None, "observation_scope_missing"

    capture_location = location.get("capture")
    frame_location = location.get("frame")
    report_location = location.get("report_block")
    if not all(isinstance(value, dict) for value in (
        capture_location, frame_location, report_location,
    )):
        return None, "evidence_location_incomplete"

    try:
        frame = report_row.get("frame")
        location_frame = frame_location.get("index")
        report_index = report_row.get("report_block_index")
        location_report_index = report_location.get("index")
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (
            frame, location_frame, report_index, location_report_index,
        )):
            return None, "evidence_location_identity_invalid"
        if frame != location_frame or report_index != location_report_index:
            return None, "evidence_location_identity_mismatch"
    except (TypeError, ValueError):
        return None, "evidence_location_identity_invalid"

    if (
        capture_location.get("section_index") != scope.get("section_index")
        or capture_location.get("interface_id") != scope.get("interface_id")
    ):
        return None, "evidence_location_scope_mismatch"

    capture_scope_id = capture_location.get("capture_id")
    location_id = location.get("id")
    if not isinstance(capture_scope_id, str) or not capture_scope_id:
        return None, "evidence_location_capture_identity_missing"
    if not isinstance(location_id, str) or not location_id:
        return None, "evidence_location_id_missing"

    timestamp, timestamp_status = _read_capture_timestamp(location)
    report_values = {name: report_row[name] for name in _REPORT_VALUE_FIELDS}
    transport = location.get("transport")
    if not isinstance(transport, dict):
        transport = {}
    return {
        "observation_index": observation_index,
        "capture_id": observation.get("capture_id"),
        "capture_scope_id": capture_scope_id,
        "capture_point": report.get("capture_point") or observation_context.get("capture_point"),
        "capture_role": report.get("capture_role") or observation_context.get("capture_role") or "unknown",
        "sensor_id": context.get("sensor_id"),
        "sensor_role": context.get("sensor_role"),
        "observation_id": context.get("observation_id"),
        "section_index": capture_location.get("section_index"),
        "interface_id": capture_location.get("interface_id"),
        "report_type": report_row.get("report_type"),
        "reporter_ssrc": identity[1],
        "report_target_ssrc": identity[2],
        "report_values": report_values,
        "capture_completeness": _capture_quality_summary(scoped_analysis),
        "frame": frame,
        "_raw_timestamp": timestamp,
        "_timestamp_status": timestamp_status,
        "_clock": clock,
        "_input_sha256": observation.get("input_sha256") or report.get("capture_sha256"),
        "evidence_location": {
            "id": location_id,
            "kind": location.get("kind"),
            "frame_byte_span": location.get("frame_byte_span"),
            "capture_file_byte_span": location.get("capture_file_byte_span"),
            "rtcp_subpacket": location.get("rtcp_subpacket"),
            "report_block": report_location,
            "transport": transport,
            "capture_timestamp": location.get("capture_timestamp"),
        },
    }, None


def build_rtcp_report_block_correlations(capture_reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Build bounded, candidate-only RTCP report-block links across observations.

    Identity matching uses the reporter/target SSRC direction and every parsed
    reception-report value. Clock normalization is a separate, optional result;
    missing or incompatible clocks never suppress an otherwise valid candidate.
    """
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    skipped = Counter()

    for observation_index, report in enumerate(capture_reports):
        if not isinstance(report, dict):
            skipped["invalid_capture_report"] += 1
            continue
        communication = report.get("communication_analysis")
        clock = _clock_from_report(report)
        found_any = False
        for scoped_analysis in _scope_analyses(communication) or ():
            if not isinstance(scoped_analysis, dict):
                continue
            media = scoped_analysis.get("media")
            if not isinstance(media, dict):
                continue
            rows = media.get("rtcp_report_blocks")
            locations = media.get("rtcp_evidence_locations")
            if not isinstance(rows, list) or not isinstance(locations, list):
                continue

            locations_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for location in locations:
                if isinstance(location, dict) and isinstance(location.get("id"), str):
                    locations_by_id[location["id"]].append(location)

            for row in rows:
                if not isinstance(row, dict):
                    skipped["invalid_report_block_row"] += 1
                    continue
                location_id = row.get("evidence_location_id")
                if row.get("evidence_location_status") != "available" or not isinstance(location_id, str):
                    skipped["source_evidence_location_unavailable"] += 1
                    continue
                matching_locations = locations_by_id.get(location_id, [])
                if len(matching_locations) != 1:
                    skipped["source_evidence_location_missing_or_ambiguous"] += 1
                    continue
                entry, reason = _entry_from_report(
                    report, scoped_analysis, row, matching_locations[0],
                    observation_index, clock,
                )
                if reason:
                    skipped[reason] += 1
                    continue
                if entry is None:
                    skipped["report_block_not_eligible"] += 1
                    continue
                identity = _report_identity(row)
                if identity is None:
                    skipped["report_identity_or_values_incomplete"] += 1
                    continue
                groups[identity].append(entry)
                found_any = True

        if not found_any:
            skipped["capture_observations_without_eligible_report_blocks"] += 1

    edges = []
    ambiguous_owner_count = 0
    emitted_evidence_refs = 0
    for identity, entries in sorted(
        groups.items(),
        key=lambda item: _fingerprint(item[0]),
    ):
        by_observation: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for entry in entries:
            by_observation[int(entry["observation_index"])].append(entry)

        ambiguous = {
            index for index, owners in by_observation.items() if len(owners) != 1
        }
        if ambiguous:
            ambiguous_owner_count += len(ambiguous)
            skipped["ambiguous_identity_within_capture_observation"] += len(ambiguous)

        eligible = [
            owners[0] for index, owners in sorted(by_observation.items())
            if index not in ambiguous
        ]
        if len(eligible) < 2:
            continue

        for left, right in combinations(eligible, 2):
            if not _duplicate_uploads_have_distinct_scope(left, right):
                skipped["same_content_without_distinct_sensor_or_observation_id"] += 1
                continue
            if len(edges) >= _MAX_CANDIDATE_EDGES:
                skipped["candidate_edge_output_limit"] += 1
                continue
            if emitted_evidence_refs + 2 > _MAX_TOTAL_CANDIDATE_EVIDENCE_REFS:
                skipped["candidate_evidence_output_limit"] += 1
                continue
            if left["observation_index"] > right["observation_index"]:
                left, right = right, left
            edges.append(_make_edge(identity, left, right))
            emitted_evidence_refs += 2

    edges.sort(key=lambda item: (
        item["left"]["observation_index"],
        item["right"]["observation_index"],
        item["edge_id"],
    ))
    return {
        "schema_version": "rtcp-report-block-correlation-1",
        "status": "candidate_edges_only",
        "edge_count": len(edges),
        "ambiguous_observation_owner_count": ambiguous_owner_count,
        "edges": edges,
        "emitted_evidence_ref_count": emitted_evidence_refs,
        "output_limits": {
            "candidate_edges": _MAX_CANDIDATE_EDGES,
            "total_candidate_evidence_refs": _MAX_TOTAL_CANDIDATE_EVIDENCE_REFS,
        },
        "skipped_counts": dict(sorted(skipped.items())),
        "limitations": [
            "Only exact SR/RR reporter SSRC, target SSRC and complete report-block values are eligible.",
            "Each side must resolve to one original capture/Section/interface/frame/byte-span evidence location.",
            "Repeated identical report blocks within one capture observation are ambiguous; no first-frame or nearest-time choice is made.",
            "Identical capture bytes are not treated as independent observations without distinct sensor_id or observation_id metadata.",
            "All links remain candidate-only. Time comparability is evaluated separately and never establishes packet identity.",
            "No one-way delay, network-loss root cause, MOS or RTP-jitter millisecond conversion is produced.",
            "Clock drift is not modeled or extrapolated.",
        ],
    }
