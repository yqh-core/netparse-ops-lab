from __future__ import annotations
from collections import defaultdict
from dataclasses import replace
from typing import Any
from .pcap import iter_capture
from .decoder import decode_packet
from .sessions import analyze_sessions
from .transport_findings import project_tcp_session_findings, transport_capture_completeness
from .transport_findings import project_udp_datagram_findings
from .transport_findings import project_sctp_packet_findings, project_sctp_reassembly_findings
from .transport_findings import project_rtp_stop_findings
from .transport_findings import apply_transport_finding_budget, aggregate_transport_finding_budgets
from .triage import scenario_catalog
import hashlib
import math
from . import __version__
from .field_schema import TCP_FIELD_SCHEMA_VERSION
from .models import CapturePacket, FieldNode, PacketSessionFact
from .resource_budget import ReassemblyBudgetLedger, DEFAULT_BATCH_LIMITS
from .communications import build_communication_report
from .communication_lifecycle import build_communication_lifecycle
from .communication_media_lifecycle import build_per_dialog_media_lifecycle
from .ip_fragments import analyze_ip_fragments
from .capture_observation import CaptureObservationBuilder
from .observation_context import capture_context_from_metadata
from .rtp_stop import assess_rtp_stop_candidate
from .rtp_stop_service import RtpStopTrustRuntime, resolve_rtp_stop_trust_inputs
from .capture_clock_trust import resolve_trusted_capture_clock

MAX_CAPTURE_BYTES=100*1024*1024
MAX_PACKETS=100_000
MAX_BATCH_FILES=8
MAX_BATCH_BYTES=200*1024*1024
MAX_BATCH_PACKETS=150_000
MAX_PACKET_FRAME_BYTES=4*1024*1024



def _capture_size(source) -> int:
    """Return capture bytes without materializing a file-backed upload."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        return len(source)
    if not hasattr(source, "seek") or not hasattr(source, "tell"):
        raise ValueError("Capture input must be bytes or a seekable binary file")
    try:
        position = source.tell()
        source.seek(0, 2)
        size = source.tell()
        source.seek(position)
        return int(size)
    except (OSError, ValueError) as exc:
        raise ValueError("Capture input must be a seekable binary file") from exc


class _HashingReader:
    """Transparent file reader that hashes bytes during the parser's one read pass."""
    def __init__(self, source):
        self.source = source
        self.digest = hashlib.sha256()

    def read(self, size=-1):
        chunk = self.source.read(size)
        if chunk:
            self.digest.update(chunk)
        return chunk

    def peek(self, size=4):
        """Inspect the file signature without including probe bytes in the digest."""
        position = self.source.tell()
        try:
            return self.source.read(size)
        finally:
            self.source.seek(position)

    def tell(self):
        return self.source.tell()

    def seek(self, offset, whence=0):
        return self.source.seek(offset, whence)

    def hexdigest(self) -> str:
        return self.digest.hexdigest()


def _packet_summary_dict(packet) -> dict:
    """Build a compact list row; on-demand facts donate their dictionaries in place."""
    def pick(source, keys):
        if not source:
            return None
        return {key: source[key] for key in keys if key in source}

    def retain_in_place(source, keys):
        if not source:
            return None
        allowed = set(keys)
        for key in tuple(source):
            if key not in allowed:
                del source[key]
        return source

    is_fact = isinstance(packet, PacketSessionFact)
    diagnostic_counts = {}
    capture_warnings = []
    for item in packet.diagnostics:
        diagnostic_counts[item.severity] = diagnostic_counts.get(item.severity, 0) + 1
        if item.code == "CAPTURE_METADATA":
            capture_warnings.append(item.detail)

    tcp_keys = (
        "src_port", "dst_port", "seq", "ack", "flags", "window_raw",
        "window_effective", "window_scale_shift", "payload_length",
        "checksum_status", "header_length",
    )
    ip_keys = (
        "src", "dst", "version", "ttl", "protocol", "total_length",
        "header_length", "flags", "fragment_offset",
    )
    transport_keys = ("src_port", "dst_port", "length", "payload_length", "checksum_status")
    # TCP decoder intentionally aliases packet.transport to packet.tcp. Build the
    # smaller transport projection before trimming the retained TCP dictionary;
    # otherwise in-place TCP compaction would erase the transport-only length.
    transport_summary = pick(packet.transport, transport_keys)
    tcp_summary = retain_in_place(packet.tcp, tcp_keys) if is_fact else pick(packet.tcp, tcp_keys)
    timestamp_available = bool(getattr(packet, "timestamp_available", True))
    section_index = getattr(packet, "section_index", None)
    summary = {
        "index": packet.index,
        "timestamp": packet.timestamp if timestamp_available else None,
        "captured_len": packet.captured_len, "original_len": packet.original_len,
        "link_type": packet.link_type, "interface_id": packet.interface_id,
        "data_offset": packet.data_offset,
        "protocol_stack": packet.protocol_stack if is_fact else list(packet.protocol_stack),
        "summary": packet.summary,
        "fields": [], "diagnostics": [],
        "diagnostics_count": len(packet.diagnostics),
        "diagnostics_by_severity": diagnostic_counts,
        "tcp": tcp_summary,
        "ip": retain_in_place(packet.ip, ip_keys) if is_fact else pick(packet.ip, ip_keys),
        "transport": transport_summary,
        "payload_hex": "", "frame_hex": "", "frame_hex_truncated": True,
        "error": packet.error, "capture_warnings": capture_warnings,
        "detail_available": True, "details_loaded": False,
    }
    # These are the compact serialization defaults: a non-null timestamp
    # means it is available, and PCAP/PCAPNG Section 0 is the default scope.
    # Emit only exceptional values to avoid repeating them in every large report.
    if not timestamp_available:
        summary["timestamp_available"] = False
    if section_index != 0:
        summary["section_index"] = section_index

    # Link metadata is sparse (SLL/SLL2 only); avoid adding null metadata to
    # every Ethernet/TCP row in large PCAP reports.
    link_metadata = getattr(packet, "link_metadata", None)
    if link_metadata:
        summary["link_metadata"] = link_metadata

    # Application facts are sparse. Do not serialize an explicit null for every
    # non-application packet: on large TCP-only captures that adds avoidable
    # report bytes and memory. Keep the field when a decoder produced real facts.
    application = getattr(packet, "application", None)
    if isinstance(application, dict) and application:
        summary["application"] = application
    return summary





def _packet_observation_scope(packet):
    return (
        getattr(packet, "section_index", None),
        getattr(packet, "interface_id", None),
    )


def _scope_report_identity(scope, capture_id):
    return {
        "capture_id": capture_id,
        "section_index": scope[0],
        "interface_id": scope[1],
    }


def _opaque_media_reference(prefix: str, *parts: Any) -> str:
    """Create a deterministic opaque reference without serializing source identifiers."""
    digest = hashlib.sha256(repr(tuple(parts)).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}-{digest}"


def _finite_capture_timestamp(value: Any) -> float | None:
    """Return a finite raw capture timestamp, never a frame-order fallback."""
    if value is None:
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if math.isfinite(result) else None


def _capture_scope_evidence(
    capture_observation: dict[str, Any] | None,
    scope: tuple[int | None, int | None],
    capture_id: str,
) -> dict[str, Any]:
    """Return compact, scope-local capture quality facts for a MediaLeg.

    Absence of degradation metadata never proves that the capture is complete.
    This projection exposes evidence and unknowns, not a binary complete claim.
    """
    scope_identity = {
        "capture_id": capture_id,
        "section_index": scope[0],
        "interface_id": scope[1],
    }
    interfaces = (
        capture_observation.get("interfaces", [])
        if isinstance(capture_observation, dict) else []
    )
    interface = next(
        (
            item for item in interfaces
            if isinstance(item, dict)
            and item.get("section_index", 0) == (scope[0] if scope[0] is not None else 0)
            and item.get("interface_id") == scope[1]
        ),
        None,
    )
    if interface is None:
        return {
            "scope": scope_identity,
            "status": "unknown",
            "completeness_claim": "not_proven",
            "metadata_status": "not_available_for_scope",
            "capture_time_window": {
                "status": "unknown",
                "time_basis": "raw_capture_timestamp",
                "timestamp_completeness": "unknown",
                "continuity_claim": "not_proven",
                "caveat": "No matching Section/interface timestamp metadata is available.",
            },
            "degradation_signals": [],
            "caveats": [
                "No matching interface metadata row was available for this Section/interface scope.",
                "Missing capture metadata is unknown; it does not establish zero drops or a complete capture.",
            ],
        }

    statistics = interface.get("statistics_snapshots")
    if not isinstance(statistics, list):
        statistics = []
    interface_dropped_values = [
        snapshot.get("counters", {}).get("interface_dropped")
        for snapshot in statistics
        if isinstance(snapshot, dict)
        and isinstance(snapshot.get("counters"), dict)
        and snapshot.get("counters", {}).get("interface_dropped") is not None
    ]
    os_dropped_values = [
        snapshot.get("counters", {}).get("os_dropped")
        for snapshot in statistics
        if isinstance(snapshot, dict)
        and isinstance(snapshot.get("counters"), dict)
        and snapshot.get("counters", {}).get("os_dropped") is not None
    ]
    packet_dropcount_total = int(interface.get("packet_dropcount_total") or 0)
    truncated_packet_count = int(interface.get("truncated_packet_count") or 0)
    interface_dropped_max = max(interface_dropped_values) if interface_dropped_values else None
    os_dropped_max = max(os_dropped_values) if os_dropped_values else None
    counter_values = [
        value for value in (
            packet_dropcount_total if int(interface.get("packet_dropcount_observations") or 0) else None,
            interface_dropped_max,
            os_dropped_max,
        )
        if value is not None
    ]
    drop_counter_status = (
        "nonzero" if any(float(value) > 0 for value in counter_values)
        else "observed_zero" if counter_values
        else "not_recorded"
    )
    degradation_signals = []
    if truncated_packet_count:
        degradation_signals.append("truncated_packet_records")
    if packet_dropcount_total:
        degradation_signals.append("pcapng_packet_dropcount_nonzero")
    if interface_dropped_max is not None and float(interface_dropped_max) > 0:
        degradation_signals.append("interface_dropped_counter_nonzero")
    if os_dropped_max is not None and float(os_dropped_max) > 0:
        degradation_signals.append("os_dropped_counter_nonzero")

    capture_filter = interface.get("capture_filter")
    if not isinstance(capture_filter, dict):
        capture_filter = {}

    timestamp_missing_count = int(interface.get("timestamp_missing_count") or 0)
    timestamp_invalid_count = int(interface.get("timestamp_invalid_count") or 0)
    timestamp_non_monotonic_count = int(interface.get("timestamp_non_monotonic_count") or 0)
    first_timestamp = _finite_capture_timestamp(interface.get("timestamp_first_observed"))
    last_timestamp = _finite_capture_timestamp(interface.get("timestamp_last_observed"))
    minimum_timestamp = _finite_capture_timestamp(interface.get("timestamp_min_observed"))
    maximum_timestamp = _finite_capture_timestamp(interface.get("timestamp_max_observed"))
    timestamp_counts_available = (
        "timestamp_missing_count" in interface
        and "timestamp_invalid_count" in interface
    )
    if minimum_timestamp is None or maximum_timestamp is None:
        timestamp_completeness = "unavailable"
    elif timestamp_missing_count or timestamp_invalid_count:
        timestamp_completeness = "partial"
    elif timestamp_counts_available:
        timestamp_completeness = "complete"
    else:
        timestamp_completeness = "unknown"
    observed_timestamp_span = (
        round(maximum_timestamp - minimum_timestamp, 6)
        if minimum_timestamp is not None and maximum_timestamp is not None
        else None
    )
    capture_time_window = {
        "schema_version": "capture-window-evidence-1",
        "status": "observed" if observed_timestamp_span is not None else "unknown",
        "time_basis": "raw_capture_timestamp",
        "scope": scope_identity,
        "first_observed_timestamp": first_timestamp,
        "last_observed_timestamp": last_timestamp,
        "min_observed_timestamp": minimum_timestamp,
        "max_observed_timestamp": maximum_timestamp,
        "observed_timestamp_span_seconds": observed_timestamp_span,
        "timestamp_completeness": timestamp_completeness,
        "timestamp_missing_count": timestamp_missing_count,
        "timestamp_invalid_count": (
            timestamp_invalid_count if "timestamp_invalid_count" in interface else None
        ),
        "timestamp_non_monotonic_count": (
            timestamp_non_monotonic_count
            if "timestamp_non_monotonic_count" in interface else None
        ),
        "frame_order_timestamp_status": (
            "non_monotonic_observed" if timestamp_non_monotonic_count
            else "no_non_monotonic_observation"
            if "timestamp_non_monotonic_count" in interface
            else "not_recorded"
        ),
        "continuity_claim": "not_proven",
        "caveat": (
            "This window describes raw timestamps recorded within this one PCAPNG Section/interface. "
            "It does not prove uninterrupted capture, complete packet visibility or bidirectional coverage."
        ),
    }
    return {
        "scope": scope_identity,
        "status": "degraded_observed" if degradation_signals else "not_proven_complete",
        "completeness_claim": "not_proven",
        "metadata_status": interface.get("metadata_status", "unknown"),
        "packet_count": int(interface.get("packet_count") or 0),
        "link_type": interface.get("link_type"),
        "snaplen": interface.get("snaplen"),
        "truncated_packet_count": truncated_packet_count,
        "timestamp_missing_count": timestamp_missing_count,
        "timestamp_invalid_count": (
            timestamp_invalid_count if "timestamp_invalid_count" in interface else None
        ),
        "capture_time_window": capture_time_window,
        "direction_metadata_coverage": interface.get("direction_metadata_coverage", "unknown"),
        "direction_counts": interface.get("direction_counts"),
        "packet_dropcount_total": packet_dropcount_total,
        "packet_dropcount_observations": int(interface.get("packet_dropcount_observations") or 0),
        "interface_statistics_snapshot_count": len(statistics),
        "interface_dropped_max_observed": interface_dropped_max,
        "os_dropped_max_observed": os_dropped_max,
        "drop_counter_status": drop_counter_status,
        "capture_filter_present": capture_filter.get("present"),
        "capture_filter_metadata_status": capture_filter.get("metadata_status", "not_recorded"),
        "degradation_signals": degradation_signals,
        "caveats": [
            "This is capture-file/interface evidence only; it does not locate where a packet was lost.",
            "No observed truncation or non-zero drop counter does not prove end-to-end capture completeness.",
            "Capture-filter expression is intentionally not copied into MediaLeg output.",
        ],
    }


def _capture_quality_with_verified_continuity(
    capture_quality: dict[str, Any] | None,
    continuity_evidence: dict[str, Any] | None,
) -> dict[str, Any]:
    """Allow a verified, exact-scope signed manifest to fill only missing capture metadata.

    This does not override a filter observed in the PCAPNG metadata, a non-zero
    drop counter, or any observed truncation. It only records independent signed
    proof when the file itself did not carry a capture-filter or drop-counter
    option. The caller must invoke this after signature, clock, collector and
    continuity verification have all succeeded.
    """
    quality = dict(capture_quality) if isinstance(capture_quality, dict) else {}
    attestation = continuity_evidence if isinstance(continuity_evidence, dict) else {}
    if attestation.get("status") != "verified":
        return quality
    if not isinstance(quality.get("scope"), dict) or quality.get("scope") != attestation.get("scope"):
        return quality

    if (
        quality.get("capture_filter_present") is None
        and attestation.get("filter_applied") is False
    ):
        quality["capture_filter_absence_verified"] = True

    if (
        quality.get("drop_counter_status") == "not_recorded"
        and attestation.get("dropped_packet_count") == 0
        and attestation.get("truncated_packet_count") == 0
    ):
        quality["capture_drop_zero_verified"] = True

    return quality


def _annotate_findings_with_capture_quality(
    analysis: dict[str, Any],
    capture_scope_evidence: dict[str, Any],
) -> None:
    """Attach scope-local capture quality without overstating completeness.

    A positive truncation/drop signal makes evidence completeness partial.
    Absence of a recorded degradation signal remains unknown, never complete.
    Business impact severity and the existing technical alert level are kept
    unchanged.
    """
    status = str(capture_scope_evidence.get("status") or "unknown")
    degradation_signals = list(capture_scope_evidence.get("degradation_signals") or [])
    evidence_completeness = (
        "partial" if status == "degraded_observed" or degradation_signals
        else "unknown"
    )
    coverage_limitations = []
    if int(capture_scope_evidence.get("truncated_packet_count") or 0):
        coverage_limitations.append("packet_truncation_observed")
    if int(capture_scope_evidence.get("timestamp_missing_count") or 0):
        coverage_limitations.append("capture_timestamps_missing")
    if int(capture_scope_evidence.get("timestamp_invalid_count") or 0):
        coverage_limitations.append("capture_timestamps_invalid")
    if (
        capture_scope_evidence.get("capture_filter_present") is True
    ):
        coverage_limitations.append("capture_filter_applied")
    if capture_scope_evidence.get("direction_metadata_coverage") != "complete":
        coverage_limitations.append("packet_direction_metadata_incomplete_or_unknown")
    if capture_scope_evidence.get("drop_counter_status") == "not_recorded":
        coverage_limitations.append("capture_drop_counters_not_recorded")
    quality_summary = {
        "scope": capture_scope_evidence.get("scope"),
        "status": status,
        "completeness_claim": "not_proven",
        "evidence_completeness": evidence_completeness,
        "degradation_signals": degradation_signals,
        "coverage_limitations": coverage_limitations,
    }
    diagnostics = analysis.get("diagnostics")
    if not isinstance(diagnostics, list):
        return
    for finding in diagnostics:
        if not isinstance(finding, dict):
            continue
        finding["capture_quality"] = dict(quality_summary)
        knowledge = finding.get("knowledge")
        if isinstance(knowledge, dict):
            knowledge["evidence_completeness"] = evidence_completeness
            knowledge["capture_quality_status"] = status
            knowledge["capture_quality_limitations"] = list(coverage_limitations)


def _attach_rtp_media_legs(
    analysis: dict[str, Any],
    capture_scope_evidence: dict[str, Any] | None = None,
) -> None:
    """Project SDP-confirmed RTP flows into bounded, observation-scoped MediaLegs.

    A MediaLeg is local to one capture/Section/interface and one negotiated
    MediaSection, direction, endpoint pair and RTP SSRC/PT epoch. It never
    joins separate observations and never serializes Call-ID or dialog tags.
    """
    media = analysis.get("media")
    if not isinstance(media, dict):
        return
    flows = media.get("rtp_flows")
    if not isinstance(flows, list):
        return
    scope = analysis.get("observation_scope")
    if not isinstance(scope, dict):
        scope = {}
    if not isinstance(capture_scope_evidence, dict):
        capture_scope_evidence = {
            "scope": {
                "capture_id": scope.get("capture_id"),
                "section_index": scope.get("section_index"),
                "interface_id": scope.get("interface_id"),
            },
            "status": "unknown",
            "completeness_claim": "not_proven",
            "metadata_status": "capture_observation_not_supplied",
            "degradation_signals": [],
            "caveats": ["Capture completeness cannot be established without scope-matched capture metadata."],
        }
    analysis["capture_completeness"] = capture_scope_evidence

    media_legs: list[dict[str, Any]] = []
    for flow_index, flow in enumerate(flows):
        if not isinstance(flow, dict):
            continue
        media_match = flow.get("media_match")
        if not isinstance(media_match, dict):
            continue
        frame_preview = flow.get("evidence_frames")
        if not isinstance(frame_preview, list):
            frame_preview = []
        try:
            packet_count = max(int(flow.get("packet_count") or 0), len(frame_preview))
        except (TypeError, ValueError, OverflowError):
            packet_count = len(frame_preview)
        evidence_truncated = packet_count > len(frame_preview)
        flow["evidence_frame_count"] = packet_count
        flow["evidence_frames_truncated"] = evidence_truncated

        # The opaque epoch reference binds both SDP revisions and the exact
        # Section/interface observation. The raw Call-ID and negotiation ID
        # contribute only to the digest and are not returned in the MediaLeg.
        epoch_parts = (
            scope.get("capture_id"), scope.get("section_index"), scope.get("interface_id"),
            flow.get("call_id"), flow.get("negotiation_id"),
            flow.get("media_index"), flow.get("mid"),
            media_match.get("offer_frame"), media_match.get("answer_frame"),
        )
        media_epoch_id = _opaque_media_reference("epoch", *epoch_parts)
        leg_parts = epoch_parts + (
            media_match.get("rtp_direction"),
            flow.get("src_ip"), flow.get("src_port"),
            flow.get("dst_ip"), flow.get("dst_port"),
            flow.get("ssrc"), flow.get("payload_type"),
            flow.get("codec"), flow.get("clock_rate"),
        )
        media_leg_id = _opaque_media_reference("leg", *leg_parts)
        flow["media_epoch_id"] = media_epoch_id
        flow["media_leg_id"] = media_leg_id

        media_leg = {
            "media_leg_id": media_leg_id,
            "media_epoch_id": media_epoch_id,
            "relation_state": "matched_local_sdp",
            "observation_scope": {
                "capture_id": scope.get("capture_id"),
                "section_index": scope.get("section_index"),
                "interface_id": scope.get("interface_id"),
            },
            "capture_completeness": capture_scope_evidence,
            "media_section": {
                "media_index": flow.get("media_index"),
                "mid": flow.get("mid"),
            },
            "negotiation": {
                "offer_frame": media_match.get("offer_frame"),
                "answer_frame": media_match.get("answer_frame"),
                "effective_from": media_match.get("effective_from"),
                "effective_until": media_match.get("effective_until"),
            },
            "rtp_direction": media_match.get("rtp_direction"),
            "packet_direction": "source_to_destination",
            "sender_endpoint": {
                "ip": flow.get("src_ip"),
                "port": flow.get("src_port"),
            },
            "receiver_endpoint": {
                "ip": flow.get("dst_ip"),
                "port": flow.get("dst_port"),
            },
            "ssrc": flow.get("ssrc"),
            "payload_type": flow.get("payload_type"),
            "codec": flow.get("codec"),
            "clock_rate": flow.get("clock_rate"),
            "packet_count": packet_count,
            "rtp_datagram_byte_count": flow.get("rtp_datagram_byte_count"),
            "rtp_payload_byte_count": flow.get("rtp_payload_byte_count"),
            "unique_sequence_count": flow.get("unique_sequence_count"),
            "duplicate_sequence_candidates": flow.get("duplicate_sequence_candidates"),
            "sequence_gap_candidates": flow.get("sequence_gap_candidates"),
            "out_of_order_candidates": flow.get("out_of_order_candidates"),
            "first_sequence": flow.get("first_sequence"),
            "last_sequence": flow.get("last_sequence"),
            "timestamp_completeness": flow.get("timestamp_completeness"),
            "timing_metrics_status": flow.get("timing_metrics_status"),
            "timestamp_frame_count": flow.get("timestamp_frame_count", packet_count),
            "timestamp_available_count": flow.get("timestamp_available_count"),
            "timestamp_missing_count": flow.get("timestamp_missing_count"),
            "timing_evidence_frame_count": flow.get("timing_evidence_frame_count", 0),
            "first_timestamp": flow.get("first_timestamp"),
            "last_timestamp": flow.get("last_timestamp"),
            "first_packet_frame": flow.get("first_packet_frame"),
            "last_packet_frame": flow.get("last_packet_frame"),
            "median_interarrival_ms": flow.get("median_interarrival_ms"),
            "evidence": {
                "frame_count": packet_count,
                "preview_frames": list(frame_preview[:32]),
                "truncated": evidence_truncated,
            },
            "rtp_flow_index": flow_index,
        }
        media_leg["rtp_stop_assessment"] = assess_rtp_stop_candidate(
            media_leg=media_leg,
            capture_quality=capture_scope_evidence,
        )
        media_legs.append(media_leg)

    total_flow_count = media.get("rtp_flow_count")
    try:
        total_flow_count = max(int(total_flow_count), len(media_legs))
    except (TypeError, ValueError, OverflowError):
        total_flow_count = len(media_legs)
    media["media_leg_count"] = total_flow_count
    media["media_legs"] = media_legs[:1000]
    media["media_legs_truncated"] = total_flow_count > len(media["media_legs"])


def _rtp_stop_binding_key(scope: Any, identity: Any) -> tuple[Any, ...] | None:
    if not isinstance(scope, dict) or not isinstance(identity, dict):
        return None
    capture_id = scope.get("capture_id")
    section_index = scope.get("section_index")
    interface_id = scope.get("interface_id")
    call_id = identity.get("call_id")
    negotiation_id = identity.get("negotiation_id")
    media_index = identity.get("media_index")
    mid = identity.get("mid")
    offer_frame = identity.get("offer_frame")
    answer_frame = identity.get("answer_frame")
    if not isinstance(capture_id, str) or not capture_id:
        return None
    if isinstance(section_index, bool) or not isinstance(section_index, int) or section_index < 0:
        return None
    if isinstance(interface_id, bool) or not isinstance(interface_id, int) or interface_id < 0:
        return None
    if not isinstance(call_id, str) or not call_id or not isinstance(negotiation_id, str) or not negotiation_id:
        return None
    if isinstance(media_index, bool) or not isinstance(media_index, int) or not 0 <= media_index <= 65535:
        return None
    if mid is not None and (not isinstance(mid, str) or not mid):
        return None
    for frame in (offer_frame, answer_frame):
        if isinstance(frame, bool) or not isinstance(frame, int) or frame <= 0:
            return None
    return (
        capture_id, section_index, interface_id, call_id, negotiation_id,
        media_index, mid, offer_frame, answer_frame,
    )


def _safe_rtp_stop_reason_codes(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return [
        item for item in values
        if isinstance(item, str)
        and 1 <= len(item) <= 96
        and item.isascii()
        and all(char.islower() or char.isdigit() or char == "_" for char in item)
    ][:16]


def _apply_rtp_stop_trust_runtime(
    analysis: dict[str, Any],
    *,
    capture_observation: dict[str, Any] | None,
    media_lifecycle: dict[str, Any],
    internal_contexts: list[dict[str, Any]],
    runtime: RtpStopTrustRuntime,
) -> None:
    """Resolve trusted policy/clock/continuity only for one unique Dialog/MediaLeg binding.

    The side-channel contexts contain raw SIP identity only in process memory.
    They are never attached to the analysis/report. Missing or ambiguous
    bindings, providers or evidence stay not_assessed.
    """
    media = analysis.get("media")
    if not isinstance(media, dict):
        return
    media_legs = media.get("media_legs")
    flows = media.get("rtp_flows")
    if not isinstance(media_legs, list) or not isinstance(flows, list):
        return

    contexts_by_key: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for context in internal_contexts:
        if not isinstance(context, dict) or context.get("association_status", "DERIVED") != "DERIVED":
            continue
        key = _rtp_stop_binding_key(
            context.get("observation_scope"),
            context.get("media_leg_identity"),
        )
        if key is not None:
            contexts_by_key[key].append(context)

    for leg in media_legs:
        if not isinstance(leg, dict):
            continue
        flow_index = leg.get("rtp_flow_index")
        if isinstance(flow_index, bool) or not isinstance(flow_index, int) or not 0 <= flow_index < len(flows):
            continue
        flow = flows[flow_index]
        if not isinstance(flow, dict):
            continue
        match = flow.get("media_match")
        if not isinstance(match, dict):
            continue
        identity = {
            "call_id": flow.get("call_id"),
            "negotiation_id": flow.get("negotiation_id"),
            "media_index": flow.get("media_index"),
            "mid": flow.get("mid"),
            "offer_frame": match.get("offer_frame"),
            "answer_frame": match.get("answer_frame"),
        }
        key = _rtp_stop_binding_key(leg.get("observation_scope"), identity)
        matches = contexts_by_key.get(key, []) if key is not None else []
        if len(matches) != 1:
            continue
        context = matches[0]
        contract = context.get("media_contract")
        dialog_state = context.get("dialog_state")
        if not isinstance(contract, dict) or not isinstance(dialog_state, dict):
            continue

        allowed_directions = contract.get("rtp_allowed_directions")
        expected_rtp_direction = match.get("rtp_direction")
        if (
            not isinstance(allowed_directions, list)
            or expected_rtp_direction not in allowed_directions
        ):
            assessment = assess_rtp_stop_candidate(
                media_leg=leg, capture_quality=leg.get("capture_completeness") or {},
            )
            assessment["reason_codes"] = ["rtp_stop_media_direction_not_allowed_by_effective_sdp"]
            leg["rtp_stop_assessment"] = assessment
            continue

        capture_quality = leg.get("capture_completeness")
        time_window = capture_quality.get("capture_time_window") if isinstance(capture_quality, dict) else None
        raw_start = time_window.get("min_observed_timestamp") if isinstance(time_window, dict) else None
        raw_end = time_window.get("max_observed_timestamp") if isinstance(time_window, dict) else None
        clock_result = resolve_trusted_capture_clock(
            time_source=runtime.time_source,
            provider=runtime.clock_provider,
            key_resolver=runtime.key_resolver,
            collector_registry=runtime.collector_registry,
            capture_observation=capture_observation,
            capture_scope=leg.get("observation_scope") or {},
            expected_collector_id=None,
            expected_sensor_id=None,
            trusted_site_id=runtime.trusted_site_id,
            raw_observation_start_timestamp=raw_start,
            raw_observation_end_timestamp=raw_end,
            max_host_uncertainty_seconds=runtime.max_host_uncertainty_seconds,
        )
        now_timestamp = clock_result.pop("_host_now_timestamp", None)
        clock_result.pop("_trusted_utc_reading", None)
        if clock_result.get("status") != "verified" or _finite_capture_timestamp(now_timestamp) is None:
            assessment = assess_rtp_stop_candidate(
                media_leg=leg, capture_quality=capture_quality or {},
            )
            assessment["reason_codes"] = _safe_rtp_stop_reason_codes(clock_result.get("reason_codes")) or [
                "trusted_capture_clock_unavailable"
            ]
            leg["rtp_stop_assessment"] = assessment
            continue

        trust_result = resolve_rtp_stop_trust_inputs(
            provider=runtime.provider,
            capture_observation=capture_observation,
            policy_scope=runtime.policy_scope,
            capture_scope=leg.get("observation_scope") or {},
            media_leg_identity=identity,
            dialog_state=dialog_state,
            expected_rtp_direction=expected_rtp_direction,
            expected_packet_direction=leg.get("packet_direction") or "source_to_destination",
            assessment_time_utc=clock_result.get("assessment_time_utc"),
            last_rtp_timestamp=leg.get("last_timestamp"),
            observation_end_timestamp=raw_end,
            now_timestamp=float(now_timestamp),
            key_resolver=runtime.key_resolver,
            collector_registry=runtime.collector_registry,
        )
        if trust_result.get("trust_status") != "verified":
            assessment = assess_rtp_stop_candidate(
                media_leg=leg, capture_quality=capture_quality or {},
            )
            assessment["reason_codes"] = _safe_rtp_stop_reason_codes(trust_result.get("reason_codes")) or [
                "trusted_rtp_stop_inputs_unavailable"
            ]
            leg["rtp_stop_assessment"] = assessment
            continue

        verified_capture_quality = _capture_quality_with_verified_continuity(
            capture_quality,
            trust_result.get("continuity_evidence"),
        )
        leg["rtp_stop_assessment"] = assess_rtp_stop_candidate(
            media_leg=leg,
            capture_quality=verified_capture_quality,
            expected_media_policy=trust_result.get("expected_media_policy"),
            continuity_evidence=trust_result.get("continuity_evidence"),
            dialog_state=dialog_state,
        )



def _attach_rtcp_report_block_evidence_locations(
    analysis: dict[str, Any],
    packets: list[Any],
    scope: tuple[int | None, int | None],
    capture_id: str | None,
) -> None:
    """Attach one compact, capture-scoped location per surfaced SR/RR report block.

    The report arrays may project the same block more than once. They therefore
    carry only an opaque location ID; the canonical source span is stored once
    in media.rtcp_evidence_locations.
    """
    media = analysis.get("media")
    if not isinstance(media, dict):
        return
    report_blocks = media.get("rtcp_report_blocks")
    if not isinstance(report_blocks, list) or not report_blocks:
        return

    packets_by_frame: dict[int, list[Any]] = defaultdict(list)
    for packet in packets:
        try:
            frame = int(getattr(packet, "index"))
        except (AttributeError, TypeError, ValueError, OverflowError):
            continue
        packets_by_frame[frame].append(packet)

    locations: list[dict[str, Any]] = []
    unavailable = 0
    section_index, interface_id = scope

    for report in report_blocks:
        if not isinstance(report, dict):
            unavailable += 1
            continue
        report["evidence_location_id"] = None
        report["evidence_location_status"] = "unavailable"
        try:
            frame = int(report.get("frame"))
        except (TypeError, ValueError, OverflowError):
            report["evidence_location_status"] = "frame_identity_missing"
            unavailable += 1
            continue

        frame_packets = packets_by_frame.get(frame, [])
        if len(frame_packets) != 1:
            report["evidence_location_status"] = (
                "ambiguous_frame_identity" if frame_packets else "source_frame_not_found"
            )
            unavailable += 1
            continue
        packet = frame_packets[0]
        application = getattr(packet, "application", None)
        if not isinstance(application, dict):
            report["evidence_location_status"] = "application_source_missing"
            unavailable += 1
            continue
        rtcp = application.get("rtcp")
        if not isinstance(rtcp, dict):
            report["evidence_location_status"] = "rtcp_source_missing"
            unavailable += 1
            continue

        try:
            udp_payload_frame_offset = int(rtcp["udp_payload_frame_offset"])
            rtcp_packet_offset = int(report["rtcp_packet_offset"])
            rtcp_packet_length = int(report["rtcp_packet_length"])
            report_block_index = int(report["report_block_index"])
            report_block_offset = int(report["report_block_offset"])
            report_block_length = int(report["report_block_length"])
        except (KeyError, TypeError, ValueError, OverflowError):
            report["evidence_location_status"] = "byte_span_metadata_missing"
            unavailable += 1
            continue

        report_block_end = report_block_offset + report_block_length
        rtcp_packet_end = rtcp_packet_offset + rtcp_packet_length
        frame_byte_start = udp_payload_frame_offset + report_block_offset
        frame_byte_end = udp_payload_frame_offset + report_block_end
        try:
            captured_len = int(getattr(packet, "captured_len"))
        except (AttributeError, TypeError, ValueError, OverflowError):
            captured_len = None

        if (
            not capture_id
            or udp_payload_frame_offset < 0
            or rtcp_packet_offset < 0
            or rtcp_packet_length <= 0
            or report_block_index < 0
            or report_block_length <= 0
            or report_block_offset < rtcp_packet_offset
            or report_block_end > rtcp_packet_end
            or frame_byte_start < 0
            or (captured_len is not None and frame_byte_end > captured_len)
        ):
            report["evidence_location_status"] = "invalid_or_unscoped_byte_span"
            unavailable += 1
            continue

        ip = getattr(packet, "ip", None) or {}
        transport = getattr(packet, "transport", None) or {}
        source_endpoint = {
            "ip": ip.get("src") if isinstance(ip, dict) else None,
            "port": transport.get("src_port") if isinstance(transport, dict) else None,
        }
        destination_endpoint = {
            "ip": ip.get("dst") if isinstance(ip, dict) else None,
            "port": transport.get("dst_port") if isinstance(transport, dict) else None,
        }
        timestamp_available = report.get("timestamp_available", True) is not False
        raw_timestamp = report.get("wall_timestamp") if timestamp_available else None

        location_id = _opaque_media_reference(
            "rtcp-rb",
            capture_id, section_index, interface_id, frame,
            source_endpoint["ip"], source_endpoint["port"],
            destination_endpoint["ip"], destination_endpoint["port"],
            rtcp_packet_offset, rtcp_packet_length,
            report_block_index, report_block_offset, report_block_length,
        )
        location: dict[str, Any] = {
            "id": location_id,
            "kind": "rtcp_report_block",
            "capture": {
                "capture_id": capture_id,
                "section_index": section_index,
                "interface_id": interface_id,
            },
            "frame": {
                "index": frame,
                "captured_length": captured_len,
                "data_offset": getattr(packet, "data_offset", None),
            },
            "transport": {
                "protocol": "UDP",
                "source_endpoint": source_endpoint,
                "destination_endpoint": destination_endpoint,
                "udp_payload_frame_offset": udp_payload_frame_offset,
            },
            "rtcp_subpacket": {
                "offset_from_udp_payload": rtcp_packet_offset,
                "length": rtcp_packet_length,
            },
            "report_block": {
                "index": report_block_index,
                "offset_from_udp_payload": report_block_offset,
                "length": report_block_length,
            },
            "frame_byte_span": {
                "start": frame_byte_start,
                "end_exclusive": frame_byte_end,
            },
            "capture_timestamp": {
                "available": timestamp_available,
                "value": raw_timestamp,
                "semantics": "raw_capture_timestamp",
            },
            "capture_completeness_ref": "analysis.capture_completeness",
        }
        try:
            data_offset = int(getattr(packet, "data_offset"))
        except (AttributeError, TypeError, ValueError, OverflowError):
            data_offset = None
        if data_offset is not None and data_offset >= 0:
            location["capture_file_byte_span"] = {
                "start": data_offset + frame_byte_start,
                "end_exclusive": data_offset + frame_byte_end,
            }

        locations.append(location)
        report["evidence_location_id"] = location_id
        report["evidence_location_status"] = "available"

    media["rtcp_evidence_locations"] = locations
    media["rtcp_evidence_location_count"] = len(locations)
    media["rtcp_evidence_location_unavailable_count"] = unavailable


def _build_scoped_communication_analysis(
    packets, sessions, *, capture_id, tcp_mode,
    capture_observation: dict[str, Any] | None = None,
    include_sip_evidence_locations: bool = False,
    rtp_stop_trust_runtime: RtpStopTrustRuntime | None = None,
):
    """Build communication analysis independently for each Section/interface scope."""
    groups = defaultdict(list)
    for packet in packets:
        groups[_packet_observation_scope(packet)].append(packet)

    observations = []
    for scope in sorted(
        groups,
        key=lambda value: (
            value[0] is None, value[0] if value[0] is not None else -1,
            value[1] is None, value[1] if value[1] is not None else -1,
        ),
    ):
        scoped_packets = groups[scope]
        scoped_sessions = [
            session for session in sessions
            if (
                (session.get("observation_scope") or {}).get("section_index"),
                (session.get("observation_scope") or {}).get("interface_id"),
            ) == scope
        ]
        analysis = build_communication_report(
            scoped_packets, sessions=scoped_sessions, tcp_mode=tcp_mode,
        )
        if isinstance(analysis, dict):
            if include_sip_evidence_locations:
                packet_by_frame = {int(packet.index): packet for packet in scoped_packets}
                sip_section = analysis.get("sip")
                if isinstance(sip_section, dict):
                    for message in sip_section.get("messages", []):
                        if not isinstance(message, dict):
                            continue
                        message_frame = message.get("frame")
                        contributing_frames = message.get("frame_indices") or (
                            [message_frame] if message_frame is not None else []
                        )
                        locations = []
                        for frame_number in contributing_frames[:256]:
                            try:
                                frame_number = int(frame_number)
                            except (TypeError, ValueError):
                                continue
                            packet = packet_by_frame.get(frame_number)
                            if packet is None:
                                continue
                            ip = getattr(packet, "ip", None) or {}
                            transport = getattr(packet, "transport", None) or {}
                            locations.append({
                                "message_frame": message_frame,
                                "frame": frame_number,
                                "section_index": scope[0],
                                "interface_id": scope[1],
                                "transport": message.get("transport") or (
                                    "TCP" if getattr(packet, "tcp", None) else
                                    "UDP" if transport else "unknown"
                                ),
                                "source_ip": ip.get("src"),
                                "destination_ip": ip.get("dst"),
                                "source_port": transport.get("src_port"),
                                "destination_port": transport.get("dst_port"),
                                "direction": "packet_source_to_destination",
                            })
                        message["evidence_locations"] = locations
            analysis["observation_scope"] = _scope_report_identity(scope, capture_id)
            capture_scope_evidence = _capture_scope_evidence(
                capture_observation, scope, capture_id,
            )
            analysis["capture_completeness"] = capture_scope_evidence
            analysis["communication_lifecycle"] = build_communication_lifecycle(
                analysis,
                observation_scope=analysis["observation_scope"],
                capture_completeness=capture_scope_evidence,
            )
            sctp_section = analysis.get("sctp")
            if isinstance(sctp_section, dict):
                reassembly_findings = project_sctp_reassembly_findings(
                    sctp_section,
                    capture_id,
                    scope[0],
                    scope[1],
                    capture_completeness=transport_capture_completeness(capture_scope_evidence),
                )
                if reassembly_findings:
                    sctp_section["transport_findings"] = reassembly_findings
            _attach_rtcp_report_block_evidence_locations(
                analysis, scoped_packets, scope, capture_id,
            )
            _annotate_findings_with_capture_quality(
                analysis, capture_scope_evidence,
            )
            _attach_rtp_media_legs(analysis, capture_scope_evidence)
            lifecycle_projection = analysis.get("communication_lifecycle")
            if isinstance(lifecycle_projection, dict):
                internal_rtp_stop_contexts: list[dict[str, Any]] = []
                media_lifecycle = build_per_dialog_media_lifecycle(
                    analysis,
                    observation_scope=analysis["observation_scope"],
                    communication_lifecycle=lifecycle_projection,
                    internal_rtp_stop_context_sink=internal_rtp_stop_contexts,
                )
                # Host-only runtime is optional and never sourced from upload
                # metadata. The internal binding sink is discarded after use.
                if rtp_stop_trust_runtime is not None:
                    _apply_rtp_stop_trust_runtime(
                        analysis,
                        capture_observation=capture_observation,
                        media_lifecycle=media_lifecycle,
                        internal_contexts=internal_rtp_stop_contexts,
                        runtime=rtp_stop_trust_runtime,
                    )
                    # Rebuild the public projection from the now-updated legs.
                    # MediaLeg/epoch IDs remain private; the public report schema
                    # stays byte-compatible when no trusted runtime is configured.
                    media_lifecycle = build_per_dialog_media_lifecycle(
                        analysis,
                        observation_scope=analysis["observation_scope"],
                        communication_lifecycle=lifecycle_projection,
                    )
                # Only fully trusted candidate assessments become a normalized
                # local Finding. Unknown/not_assessed/not_triggered remain non-alerts.
                media_findings = project_rtp_stop_findings(
                    media_lifecycle,
                    capture_completeness=transport_capture_completeness(capture_scope_evidence),
                )
                if media_findings:
                    media_lifecycle["transport_findings"] = media_findings
                lifecycle_projection["media_lifecycle"] = media_lifecycle
                internal_rtp_stop_contexts.clear()
        observations.append({
            "observation_scope": _scope_report_identity(scope, capture_id),
            "packet_count": len(scoped_packets),
            "analysis": analysis,
        })

    if not observations:
        return None
    if len(observations) == 1:
        return observations[0]["analysis"]
    return {
        "status": "scope_partitioned",
        "observation_count": len(observations),
        "observations": observations,
        "cross_scope_correlation": {
            "status": "not_performed",
            "reason": "Different PCAPNG Section/interface observations remain separate. Matching tuples, Call-IDs, SSRCs or timestamp proximity are insufficient evidence to merge them.",
        },
    }


def analyze_capture(
    data: bytes, filename: str="upload.pcap",
    capture_point: str="Unspecified observation point", capture_role: str="unknown",
    tcp_mode: str="full", packet_detail_mode: str="inline", packet_summary_sink=None,
    batch_resource_ledger=None, capture_index: int = 0,
    capture_context: dict[str, Any] | None = None,
    include_observation_timeline: bool = False,
    include_sip_evidence_locations: bool = False,
    rtp_stop_trust_runtime: RtpStopTrustRuntime | None = None,
) -> dict:
    if tcp_mode not in {"full", "diagnostics_only"}:
        raise ValueError("tcp_mode must be 'full' or 'diagnostics_only'")
    if packet_detail_mode not in {"inline", "on_demand"}:
        raise ValueError("packet_detail_mode must be 'inline' or 'on_demand'")
    capture_context_template = capture_context_from_metadata(
        "pending", capture_context, capture_point, capture_role,
    )
    capture_size = _capture_size(data)
    if capture_size > MAX_CAPTURE_BYTES:
        raise ValueError(f"Capture exceeds the {MAX_CAPTURE_BYTES//(1024*1024)} MB per-file prototype limit")
    # Bytes already have an in-memory digest; file-backed input is hashed while
    # the PCAP/PCAPNG reader consumes the file, avoiding an extra full-file pass.
    hashing_reader = None if isinstance(data, (bytes, bytearray, memoryview)) else _HashingReader(data)
    capture_source = data if hashing_reader is None else hashing_reader
    capture_sha256 = hashlib.sha256(data).hexdigest() if hashing_reader is None else None
    # Consume the PCAP/PCAPNG one record at a time. The legacy read_capture()
    # list API remains available to existing callers, but the service does not
    # materialize a second list containing every raw frame.
    frame_preview_bytes = (4096 if tcp_mode == "full" else 256) if packet_detail_mode == "inline" else 0
    observation_builder = CaptureObservationBuilder(
        filename=filename, file_size_bytes=capture_size,
        capture_point=capture_point, capture_role=capture_role,
    )
    parsed=[]
    udp_diagnostic_packets = []
    packet_count=0
    for capture_packet in iter_capture(capture_source, observation=observation_builder):
        packet_count += 1
        if packet_count > MAX_PACKETS:
            raise ValueError(f"Capture contains more than {MAX_PACKETS} packets; narrow the capture before analysis")
        packet = decode_packet(capture_packet, frame_preview_bytes=frame_preview_bytes)
        if tcp_mode == "diagnostics_only":
            packet.payload_bytes = b""
        if packet_detail_mode == "on_demand":
            packet.fields.clear()
            packet.frame_hex = ""
            packet.payload_hex = ""
            packet = PacketSessionFact.from_parsed(packet)
        parsed.append(packet)
        if (getattr(packet, "ip", None) or {}).get("protocol") == 17:
            if any(
                getattr(diagnostic, "code", None) in {
                    "UDP_HEADER_TRUNCATED",
                    "UDP_LENGTH_LT8",
                    "UDP_TRUNCATED",
                    "IP_FRAGMENT_UPPER_LAYER_NOT_DECODED",
                }
                for diagnostic in (getattr(packet, "diagnostics", None) or [])
            ):
                udp_diagnostic_packets.append(packet)
        capture_packet.data = b""

    ip_fragment_analysis=analyze_ip_fragments(parsed,capture_index=capture_index,capture_point=capture_point)

    if hashing_reader is not None:
        capture_sha256 = hashing_reader.hexdigest()
    if capture_context_template is not None:
        observation_builder.set_capture_context(
            replace(capture_context_template, capture_id=capture_sha256[:16])
        )
    capture_observation = observation_builder.build(
        capture_sha256,
        include_timeline=include_observation_timeline,
        observation_index=capture_index,
    )
    missing_timestamp_frames = [
        int(packet.index) for packet in parsed
        if not bool(getattr(packet, "timestamp_available", True))
    ]
    timestamps_complete = not missing_timestamp_frames
    timing_evidence = {
        "timestamp_completeness": "complete" if timestamps_complete else "partial",
        "chronology_source": "capture_timestamp" if timestamps_complete else "capture_frame_order_fallback",
        "timing_metrics_status": "available" if timestamps_complete else "unavailable_or_partial",
        "missing_timestamp_count": len(missing_timestamp_frames),
        "missing_timestamp_frames": missing_timestamp_frames[:256],
        "caveat": (
            "Capture timestamps are available for all decoded frames."
            if timestamps_complete else
            "One or more capture records have no timestamp. Protocol facts remain available; cross-packet ordering falls back to capture-file frame order and wall-clock timing conclusions must be treated as unavailable unless their own evidence frames are all timestamped."
        ),
    }
    capture_scope_id = f"{capture_sha256}:{capture_index}"
    sessions=analyze_sessions(
        parsed, stream_mode=tcp_mode,
        batch_resource_ledger=batch_resource_ledger,
        capture_index=capture_index, capture_point=capture_point,
        capture_id=capture_scope_id,
    )
    # Project existing TCP session findings into the shared transport contract.
    # Reuse the Section/interface-scoped capture evidence; never infer FULL from
    # an offline file that merely contains no recorded degradation signal.
    capture_quality_by_scope = {}
    for session in sessions:
        observation_scope = session.get("observation_scope") or {}
        scope = (
            observation_scope.get("section_index"),
            observation_scope.get("interface_id"),
        )
        if scope not in capture_quality_by_scope:
            capture_quality_by_scope[scope] = _capture_scope_evidence(
                capture_observation, scope, capture_scope_id,
            )
        capture_quality = capture_quality_by_scope[scope]
        completeness = transport_capture_completeness(capture_quality)
        session["capture_completeness"] = completeness
        session["transport_findings"] = project_tcp_session_findings(
            session, capture_completeness=completeness,
        )

    # UDP has no connection/session object. Project only the decoder's direct
    # datagram diagnostics onto their own packet frame and Section/interface.
    # Reuse the same scope-local capture evidence as the TCP adapter.
    udp_findings_by_frame = {}
    for packet in udp_diagnostic_packets:
        scope = _packet_observation_scope(packet)
        if scope not in capture_quality_by_scope:
            capture_quality_by_scope[scope] = _capture_scope_evidence(
                capture_observation, scope, capture_scope_id,
            )
        completeness = transport_capture_completeness(
            capture_quality_by_scope[scope],
        )
        findings = project_udp_datagram_findings(
            packet,
            capture_scope_id,
            capture_completeness=completeness,
            capture_scope_evidence=capture_quality_by_scope[scope],
        )
        if findings:
            udp_findings_by_frame[int(packet.index)] = findings

    # SCTP packet facts remain packet-local and Section/interface-scoped. The
    # association-level reassembly projection is attached by the scoped
    # communication analysis below.
    sctp_findings_by_frame = {}
    for packet in parsed:
        application = getattr(packet, "application", None) or {}
        ip = getattr(packet, "ip", None) or {}
        if ip.get("protocol") != 132 and application.get("protocol") != "SCTP":
            continue
        scope = _packet_observation_scope(packet)
        if scope not in capture_quality_by_scope:
            capture_quality_by_scope[scope] = _capture_scope_evidence(
                capture_observation, scope, capture_scope_id,
            )
        completeness = transport_capture_completeness(capture_quality_by_scope[scope])
        findings = project_sctp_packet_findings(
            packet, capture_scope_id, capture_completeness=completeness,
        )
        if findings:
            sctp_findings_by_frame[int(packet.index)] = findings

    packet_findings_by_frame = None
    if udp_findings_by_frame or sctp_findings_by_frame:
        packet_findings_by_frame = {
            frame: udp_findings_by_frame.get(frame, []) + sctp_findings_by_frame.get(frame, [])
            for frame in sorted(set(udp_findings_by_frame) | set(sctp_findings_by_frame))
        }

    # Keep SIP/SDP/RTP/RTCP association inside one capture Section/interface.
    communication_analysis = _build_scoped_communication_analysis(
        parsed, sessions, capture_id=capture_scope_id, tcp_mode=tcp_mode,
        capture_observation=capture_observation,
        include_sip_evidence_locations=include_sip_evidence_locations,
        rtp_stop_trust_runtime=rtp_stop_trust_runtime,
    )
    # SCTP DATA bytes are needed transiently for association-level reassembly,
    # but must never be serialized inside packet.application or UI/API summaries.
    for packet in parsed:
        application = getattr(packet, "application", None)
        if not isinstance(application, dict):
            continue
        sctp = application.get("sctp")
        if not isinstance(sctp, dict):
            continue
        for chunk in sctp.get("chunks", []):
            if isinstance(chunk, dict):
                chunk.pop("user_data", None)
                chunk.pop("payload_bytes", None)
    if packet_detail_mode == "on_demand":
        # Stream/session/application analysis is complete. Release retained payload
        # bytes before packet-summary projection; facts have no field tree or previews.
        for packet in parsed:
            fields = getattr(packet, "fields", None)
            if fields is not None:
                fields.clear()
            packet.payload_bytes = b""
    for session in sessions:
        session["capture_point"] = capture_point
        session["capture_role"] = capture_role
        session["capture_file"] = filename
    counts={}
    for p in parsed:
        for layer in p.protocol_stack:
            root=layer.split(" (")[0]
            counts[root]=counts.get(root,0)+1
    diagnostic_counts={}
    for p in parsed:
        for d in p.diagnostics:
            diagnostic_counts[d.code]=diagnostic_counts.get(d.code,0)+1
    report = {
        "filename":filename,"capture_point":capture_point,"capture_role":capture_role,
        "capture_sha256":capture_sha256,"parser_engine":"stdlib-reference-decoder","parser_version":__version__,
        "field_schema_version":TCP_FIELD_SCHEMA_VERSION,
        "capture_observation":capture_observation,
        "timing_evidence": timing_evidence,
        "packet_count":packet_count,"session_count":len(sessions),
        "protocol_counts":dict(sorted(counts.items(),key=lambda kv:(-kv[1],kv[0]))),
        "diagnostic_counts":dict(sorted(diagnostic_counts.items(),key=lambda kv:(-kv[1],kv[0]))),
        "sessions":sessions,
        "ip_fragment_analysis": ip_fragment_analysis,
        "communication_analysis": communication_analysis,
        "packet_detail_mode":packet_detail_mode,
        "packet_detail_endpoint":"/api/packet-detail" if packet_detail_mode == "on_demand" else None,
        "packets":[] if packet_summary_sink is not None else ([_packet_summary_dict(p) for p in parsed] if packet_detail_mode == "on_demand" else [p.to_dict() for p in parsed]),
        "capabilities":{"capture_formats":["PCAP","PCAPNG"],"link_types":["Ethernet","Raw IP","Linux SLL","Linux SLL2"],
                        "decoded_protocols":["Ethernet","VLAN","IPv4","IPv6","ARP","TCP","UDP","SCTP","SIP (UDP/TCP)","SDP","RTP header candidates","RTCP compound candidates","Diameter (complete SCTP DATA chunk)"],
                        "identified_not_yet_decoded":["OSPF","DNS","DHCP","SNMP","HTTP","FTP"],
                        "tcp_stream_reassembly":{"status":"phase_1","scope":"TCP sequence-space byte reconstruction per direction and connection generation",
                                                "features":["sequence-number wraparound","SYN-relative or explicitly unknown base","first-captured overlap preservation","gap separation","duplicate/conflicting overlap accounting","out-of-order detection"]},
                        "not_implemented":["SCTP I-DATA interleaving and complete association lifecycle handling","Full grouped/vendor-specific Diameter AVP expansion","IPv4/IPv6 fragment reassembly","DNS/DHCP/SNMP/HTTP application decoding","ICMP PMTU message decoding","TLS/SRTP/IPsec decryption"]},
        "scenarios":scenario_catalog(),
        "capture_limitations":[
            "TCP byte-stream reassembly is available at sequence-space phase 1. SIP/TCP framing is integrated for bounded, contiguous runs with Content-Length; HTTP messages, chunked transfer coding and TLS records are not implemented.",
            "Classic SCTP DATA TSN reassembly and Diameter message framing are implemented with bounded capture/association/user-message budgets. I-DATA interleaving, complete association lifecycle handling and full grouped/vendor AVP expansion are not implemented; missing TSNs, mid-capture starts and incomplete tails remain explicit incomplete evidence.",
            "Retransmission, sequence-gap and persist-probe findings are heuristics and must be checked against both directions and capture-point metadata.",
            "A checksum mismatch in a host-side capture may be caused by checksum offload; verify at a receiving-side TAP/SPAN before concluding corruption.",
            "MSS is a TCP option and is not the same as interface MTU or path MTU; this build does not infer a numeric PMTU from MSS alone."
        ]
    }
    if (packet_summary_sink is None and (udp_findings_by_frame or sctp_findings_by_frame)):
        # Add only findings that exist. Captures without UDP/SCTP Findings retain
        # the legacy packet serializer shape byte-for-byte.
        for packet_output in report["packets"]:
            frame = int(packet_output.get("index") or 0)
            findings = packet_findings_by_frame.get(frame, [])
            if findings:
                packet_output["transport_findings"] = findings

    # Apply the same capture-wide Finding/Evidence allowance to inline reports
    # and the lists that will later be attached to on-demand packet summaries.
    # This runs before report persistence and JSON export serialization.
    apply_transport_finding_budget(report, packet_findings_by_frame)
    if packet_summary_sink is not None:
        if packet_detail_mode != "on_demand":
            raise ValueError("packet_summary_sink requires packet_detail_mode='on_demand'")
        packet_summary_sink_original = packet_summary_sink

        def _sink_with_transport_findings(packet_summary):
            frame = int(packet_summary.get("index") or 0)
            findings = packet_findings_by_frame.get(frame, []) if packet_findings_by_frame else []
            if findings:
                packet_summary["transport_findings"] = findings
            packet_summary_sink_original(packet_summary)

        for packet in parsed:
            _sink_with_transport_findings(_packet_summary_dict(packet))
    resource_events = [
        event
        for session in sessions
        for event in session.get("stream_analysis", {}).get("resource_limit_events", [])
    ]
    if resource_events:
        report["resource_budget"] = {
            "status": "incomplete_resource_limit",
            "scope": "per_capture_analysis",
            "events": resource_events,
        }
    if tcp_mode == "diagnostics_only":
        report["tcp_analysis_mode"] = "diagnostics_only"
        report["capture_limitations"].append(
            "Payload-free TCP sequence diagnostics were performed: sequence gaps, out-of-order arrivals and overlap ranges are available. Payload bytes were not retained or compared, so overlap content is unverified and stream hashes/reconstructed chunks are unavailable. Raw frame preview is limited to 256 bytes."
        )
    return report


def analyze_packet_frame(frame_data: bytes, packet_index: int, timestamp: float | None, original_len: int,
                         link_type: int, tcp_mode: str = "full", interface_id: int | None = None,
                         capture_warnings: list[str] | None = None,
                         window_scale_shift: int | None = None,
                         timestamp_available: bool = True) -> dict:
    """Decode a single selected frame; the API never stores the original capture."""
    if tcp_mode not in {"full", "diagnostics_only"}:
        raise ValueError("tcp_mode must be 'full' or 'diagnostics_only'")
    if not isinstance(packet_index, int) or not 1 <= packet_index <= MAX_PACKETS:
        raise ValueError(f"packet_index must be between 1 and {MAX_PACKETS}")
    if len(frame_data) > MAX_PACKET_FRAME_BYTES:
        raise ValueError(f"Selected frame exceeds {MAX_PACKET_FRAME_BYTES // (1024 * 1024)} MB detail limit")
    if original_len < len(frame_data) or original_len < 0:
        raise ValueError("original_len must be greater than or equal to captured frame length")
    if link_type < 0:
        raise ValueError("link_type must be non-negative")
    if window_scale_shift is not None and not 0 <= int(window_scale_shift) <= 14:
        raise ValueError("window_scale_shift must be between 0 and 14")

    source = CapturePacket(
        index=packet_index, timestamp=float(timestamp or 0.0), captured_len=len(frame_data),
        original_len=original_len, link_type=link_type, data=frame_data,
        interface_id=interface_id, capture_warnings=list(capture_warnings or []),
        timestamp_available=bool(timestamp_available),
    )
    preview_bytes = 4096 if tcp_mode == "full" else 256
    packet = decode_packet(source, frame_preview_bytes=preview_bytes)
    if tcp_mode == "diagnostics_only":
        packet.payload_bytes = b""
    if packet.tcp and window_scale_shift is not None:
        flags = set(packet.tcp.get("flags", []))
        if "SYN" not in flags and "RST" not in flags:
            raw_window = int(packet.tcp["window_raw"])
            shift = int(window_scale_shift)
            packet.tcp["window_effective"] = raw_window << shift
            packet.tcp["window_scale_shift"] = shift
            packet.fields.append(FieldNode(
                id="tcp.session.effective_window", name="Effective Window (derived)",
                layer="TCP Session Context", byte_offset=0, bit_offset=0, bit_length=0,
                raw_hex="", raw_value=raw_window, value=raw_window << shift, unit="bytes",
                description=f"Derived from raw Window {raw_window} × 2^{shift}; both endpoints advertised Window Scale in their SYN-bearing handshake segments.",
                spec="RFC 7323", status="derived", schema_version=TCP_FIELD_SCHEMA_VERSION,
            ))
    return packet.to_dict()


def analyze_capture_batch(
    captures: list[dict], tcp_mode: str = "full",
    packet_detail_mode: str = "inline", packet_summary_sink=None,
    include_sip_correlations: bool = False,
    include_sip_dialog_correlations: bool = False,
    include_rtcp_correlations: bool = False,
) -> dict:
    if tcp_mode not in {"full", "diagnostics_only"}:
        raise ValueError("tcp_mode must be 'full' or 'diagnostics_only'")
    if packet_detail_mode not in {"inline", "on_demand"}:
        raise ValueError("packet_detail_mode must be 'inline' or 'on_demand'")
    if not captures:
        raise ValueError("Select at least one PCAP/PCAPNG capture")
    if len(captures)>MAX_BATCH_FILES:
        raise ValueError(f"At most {MAX_BATCH_FILES} capture files can be compared in one batch")
    total_bytes=sum(_capture_size(x.get("data",b"")) for x in captures)
    if total_bytes>MAX_BATCH_BYTES:
        raise ValueError(f"Combined capture size exceeds {MAX_BATCH_BYTES//(1024*1024)} MB")
    reports=[]
    total_packets=0
    batch_resource_ledger = ReassemblyBudgetLedger("batch", DEFAULT_BATCH_LIMITS)
    for capture_index, item in enumerate(captures):
        sink = None
        if packet_summary_sink is not None:
            if packet_detail_mode != "on_demand":
                raise ValueError("packet_summary_sink requires packet_detail_mode='on_demand'")
            sink = lambda packet, index=capture_index: packet_summary_sink(index, packet)
        report=analyze_capture(
            item["data"], item.get("filename","capture.pcap"),
            item.get("capture_point","Unspecified observation point"),
            item.get("capture_role","unknown"), tcp_mode=tcp_mode,
            packet_detail_mode=packet_detail_mode, packet_summary_sink=sink,
            batch_resource_ledger=batch_resource_ledger, capture_index=capture_index,
            capture_context=item.get("capture_context"),
            include_observation_timeline=bool(item.get("include_observation_timeline", False)),
            include_sip_evidence_locations=(include_sip_correlations or include_sip_dialog_correlations),
        )
        total_packets += report["packet_count"]
        if total_packets>MAX_BATCH_PACKETS:
            raise ValueError(f"Combined captures contain more than {MAX_BATCH_PACKETS} packets; narrow the files before analysis")
        reports.append(report)

    # Keep packet/session evidence independent at every capture point. Correlate
    # full-handshake sessions by 4-tuple + initiator ISN. If a capture starts
    # mid-stream, allow a fallback only when an exact segment fingerprint gives
    # one unambiguous match; never merge two reused 4-tuple generations blindly.
    sessions_by_tuple = {}
    for capture_index, report in enumerate(reports):
        for session in report["sessions"]:
            ea, eb = session["endpoint_a"], session["endpoint_b"]
            endpoint_pair = tuple(sorted(((ea["ip"], int(ea["port"])), (eb["ip"], int(eb["port"])))) )
            base_key = "|".join(f"{ip}:{port}" for ip, port in endpoint_pair)
            observation = {
                "capture_index": capture_index,
                "capture_file": report["filename"],
                "capture_point": report["capture_point"],
                "capture_role": report["capture_role"],
                "endpoint_a": session["endpoint_a"], "endpoint_b": session["endpoint_b"],
                "packets": session["packets"], "first_packet": session["first_packet"],
                "last_packet": session["last_packet"], "duration_seconds": session["duration_seconds"],
                "handshake": session["handshake"], "handshake_rtt_ms": session["handshake_rtt_ms"],
                "connection_generation": session.get("connection_generation", 1),
                "connection_fingerprint": session.get("connection_fingerprint", ""),
                "issues": session["issues"], "findings": session["findings"],
                "directional_counters": session["directional_counters"],
                "packet_signatures": session.get("packet_signatures", []),
            }
            sessions_by_tuple.setdefault(base_key, {}).setdefault(capture_index, []).append(observation)

    grouped_observations = []
    correlation_warnings = []
    for base_key, captures_for_tuple in sessions_by_tuple.items():
        tuple_groups = []
        for capture_index in sorted(captures_for_tuple):
            for observation in captures_for_tuple[capture_index]:
                fingerprint = observation.get("connection_fingerprint", "")
                is_midstream = fingerprint.startswith("midstream-generation=") or not fingerprint
                all_signatures = {x["signature"] for x in observation.get("packet_signatures", [])}
                anchor_signatures = {
                    x["signature"] for x in observation.get("packet_signatures", [])
                    if x.get("anchor_eligible")
                }
                exact_matches = []
                strong_midstream_matches = []
                weak_midstream_matches = []
                for group in tuple_groups:
                    if any(x["capture_index"] == capture_index for x in group):
                        continue
                    anchor = group[0]
                    anchor_fp = anchor.get("connection_fingerprint", "")
                    anchor_midstream = anchor_fp.startswith("midstream-generation=") or not anchor_fp
                    if fingerprint and anchor_fp and fingerprint == anchor_fp:
                        exact_matches.append(group)
                    elif is_midstream or anchor_midstream:
                        anchor_all = {x["signature"] for x in anchor.get("packet_signatures", [])}
                        anchor_eligible = {
                            x["signature"] for x in anchor.get("packet_signatures", [])
                            if x.get("anchor_eligible")
                        }
                        if anchor_signatures & anchor_eligible:
                            strong_midstream_matches.append(group)
                        elif all_signatures & anchor_all:
                            # Pure ACK-only overlap is too common to identify a TCP
                            # connection generation safely. Keep the observations separate.
                            weak_midstream_matches.append(group)

                candidates = exact_matches if exact_matches else strong_midstream_matches
                if len(candidates) == 1:
                    candidates[0].append(observation)
                elif len(candidates) > 1:
                    tuple_groups.append([observation])
                    correlation_warnings.append({
                        "tuple": base_key, "capture_file": observation["capture_file"],
                        "capture_point": observation["capture_point"],
                        "reason": "ambiguous_midstream_match" if not exact_matches else "ambiguous_exact_fingerprint",
                        "candidate_group_count": len(candidates),
                        "message": "The observation matches multiple connection generations; it was not auto-merged.",
                    })
                else:
                    tuple_groups.append([observation])
                    if weak_midstream_matches:
                        correlation_warnings.append({
                            "tuple": base_key, "capture_file": observation["capture_file"],
                            "capture_point": observation["capture_point"],
                            "reason": "insufficient_midstream_anchor",
                            "candidate_group_count": len(weak_midstream_matches),
                            "message": "Only pure ACK fingerprints overlap; payload or SYN/FIN/RST evidence is required for safe mid-stream correlation.",
                        })
        grouped_observations.extend((base_key, group) for group in tuple_groups)

    correlated=[]
    for base_key,observations in grouped_observations:
        points={x["capture_point"] for x in observations}
        signatures={}
        for observation_index, observation in enumerate(observations):
            per_observation={}
            for packet in observation.get("packet_signatures",[]):
                per_observation.setdefault(packet["signature"],[]).append(packet)
            observation["unique_tcp_segment_signatures"] = len(per_observation)
            for signature, packet_occurrences in per_observation.items():
                signatures.setdefault(signature,[]).append({
                    "observation_index":observation_index,
                    "capture_file":observation["capture_file"],
                    "capture_point":observation["capture_point"],
                    "capture_role":observation["capture_role"],
                    "packet_indices":[x["packet_index"] for x in packet_occurrences],
                    # Preserve raw capture-file timestamps as evidence. They are
                    # not normalized across sensors and cannot imply propagation
                    # delay without a trusted clock-domain model.
                    "timestamps":[x.get("timestamp") if x.get("timestamp_available", False) else None for x in packet_occurrences],
                    "timestamp_basis":"raw_capture_timestamp",
                    "timestamp_available":[bool(x.get("timestamp_available", False)) for x in packet_occurrences],
                })
        visibility=[]
        for signature, occurrences in signatures.items():
            if len(occurrences)>1 or len(observations)>1:
                present_indices={x["observation_index"] for x in occurrences}
                visibility.append({
                    "signature":signature,
                    "present_at":[{k:v for k,v in x.items() if k!="observation_index"} for x in occurrences],
                    "missing_from":[{"capture_file":o["capture_file"],"capture_point":o["capture_point"],"capture_role":o["capture_role"]} for i,o in enumerate(observations) if i not in present_indices],
                    # Backwards-compatible legacy field. Raw timestamps from
                    # separate observations are not directly comparable.
                    "timestamp_spread_seconds":None,
                })
        visibility.sort(key=lambda x:(len(x["missing_from"]),-len(x["present_at"]),x["signature"]))
        common_signatures=sum(1 for x in visibility if not x["missing_from"] and len(x["present_at"])>1)
        only_at_counts={}
        for item in visibility:
            if len(item["present_at"])==1:
                point=item["present_at"][0]["capture_point"]
                only_at_counts[point]=only_at_counts.get(point,0)+1
        observed_fingerprints = {x.get("connection_fingerprint", "") for x in observations}
        has_midstream = any(str(x.get("connection_fingerprint", "")).startswith("midstream-generation=") for x in observations)
        if len(observations) == 1:
            correlation_method = "single_observation"
        elif len(observed_fingerprints) == 1 and not has_midstream:
            correlation_method = "exact_4tuple_and_simultaneous_open_syns" if any(str(x).startswith("simultaneous-open=") for x in observed_fingerprints) else "exact_4tuple_and_initial_syn_isn"
        else:
            correlation_method = "midstream_exact_segment_overlap"
        observations_have_complete_timestamps = all(
            bool(packet.get("timestamp_available", False)) and packet.get("timestamp") is not None
            for observation in observations
            for packet in observation.get("packet_signatures", [])
        )
        time_reason_codes = []
        if len(observations) > 1:
            time_reason_codes.extend(["CLOCK_DOMAIN_UNKNOWN", "CLOCK_MODEL_NOT_PROVIDED"])
            if not observations_have_complete_timestamps:
                time_reason_codes.append("TIMESTAMP_UNAVAILABLE")
            time_status = "NOT_COMPARABLE"
        else:
            time_reason_codes.append("SINGLE_OBSERVATION")
            time_status = "NOT_APPLICABLE"

        correlated.append({
            "flow_key":f"{base_key}|{observations[0].get('connection_fingerprint','')}",
            "endpoint_a":observations[0]["endpoint_a"],"endpoint_b":observations[0]["endpoint_b"],
            "observation_count":len(observations),"distinct_capture_points":len(points),
            "same_tuple_seen_at_multiple_points":len(points)>1,
            "time_comparability":{
                "status":time_status,
                "reason_codes":time_reason_codes,
                "reference_clock_domain_id":None,
                "normalized_timestamp_spread_seconds":None,
                "combined_uncertainty_seconds":None,
                "required_tolerance_seconds":None,
            },
            "correlation_method":correlation_method,
            "common_segment_count":common_signatures,
            "segment_visibility_count":len(visibility),
            "segments_seen_at_one_point_only":only_at_counts,
            "segment_visibility":visibility,
            "observations":observations,
        })
    correlated.sort(key=lambda x:(-int(x["same_tuple_seen_at_multiple_points"]),-x["observation_count"],x["flow_key"]))

    if packet_detail_mode == "on_demand":
        # Fingerprints are required while matching observation points, but the
        # final UI consumes the derived segment_visibility, not the raw per-packet
        # signature arrays. Drop duplicate copies from both session and flow
        # observations only after all correlation evidence has been materialized.
        for report in reports:
            for session in report["sessions"]:
                session.pop("packet_signatures", None)
        for flow in correlated:
            for observation in flow.get("observations", []):
                observation.pop("packet_signatures", None)

    batch_resource_events = [
        event for event in batch_resource_ledger.events
    ]
    resource_events = [
        event
        for report in reports
        for session in report.get("sessions", [])
        for event in session.get("stream_analysis", {}).get("resource_limit_events", [])
    ]
    result = {
        "analysis_mode":"multi-point-capture-comparison" if len(reports)>1 else "single-capture-analysis",
        "packet_detail_mode":packet_detail_mode,
        "packet_detail_endpoint":"/api/packet-detail" if packet_detail_mode == "on_demand" else None,
        "field_schema_version":TCP_FIELD_SCHEMA_VERSION,
        "file_count":len(reports),"total_bytes":total_bytes,"total_packets":total_packets,
        "total_sessions_per_capture":sum(x["session_count"] for x in reports),
        "correlated_flow_count":len(correlated),"multi_point_flow_count":sum(1 for x in correlated if x["same_tuple_seen_at_multiple_points"]),
        "captures":reports,"correlated_flows":correlated,"scenarios":scenario_catalog(),
        "transport_finding_budget": aggregate_transport_finding_budgets(reports),
        "correlation_warnings":correlation_warnings,
        "correlation_limitations":[
            "Packets and TCP sessions are analyzed independently per capture point; packet counts are not merged across observation points.",
            "Cross-point matching prefers the same 4-tuple and initial-SYN fingerprint; mid-stream fallback requires a unique exact sequence-bearing segment (payload or SYN/FIN/RST). Pure ACK overlap is insufficient, and ambiguous reused-tuple matches are not merged.",
            "Automatic cross-point correlation requires the same source and destination IP addresses and TCP ports. NAT, proxies and load balancers may change the tuple.",
            "Capture timestamps are not clock-normalized. For latency comparison, synchronize capture clocks (e.g. NTP/PTP) and account for timestamp precision.",
            "Cross-observation raw capture timestamps are preserved as evidence only; time_comparability is NOT_COMPARABLE and timestamp_spread_seconds is null until clock domains, calibration model, validity and uncertainty are verified.",
            "A packet absent from one capture is not proof of a network drop unless capture filters, interface direction, snaplen and capture-drop counters are verified."
        ]
    }
    if include_sip_correlations:
        from .communication_correlations import build_sip_transaction_correlations
        result["sip_transaction_correlations"] = build_sip_transaction_correlations(reports)
    if include_sip_dialog_correlations:
        from .communication_correlations import build_sip_dialog_correlations
        result["sip_dialog_correlations"] = build_sip_dialog_correlations(reports)
    if include_rtcp_correlations:
        from .rtcp_correlations import build_rtcp_report_block_correlations
        result["rtcp_report_block_correlations"] = build_rtcp_report_block_correlations(reports)
    if resource_events:
        result["resource_budget"] = {
            "status": "incomplete_resource_limit",
            "scope": "multi_capture_batch",
            "events": resource_events,
            "batch": batch_resource_ledger.summary(),
        }
    return result
