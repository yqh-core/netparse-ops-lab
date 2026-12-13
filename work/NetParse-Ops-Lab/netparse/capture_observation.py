from __future__ import annotations

from collections import Counter
from typing import Any

from .observation_context import CaptureContext


SUPPORTED_LINK_TYPES = {1, 12, 101, 113, 228, 229, 276}


class CaptureObservationBuilder:
    """Collect capture provenance/coverage while the packet reader streams once.

    D2.3 keeps this manifest capture-scoped; it does not infer cross-sensor loss.

    This records what the file actually contains. Missing metadata remains
    unavailable; the builder never infers network loss or an unseen direction.
    """

    def __init__(
        self,
        filename: str,
        file_size_bytes: int,
        capture_point: str,
        capture_role: str,
    ):
        self.filename = (filename or "capture.pcap").replace(chr(92), "/").rsplit("/", 1)[-1]
        self.file_size_bytes = int(file_size_bytes)
        self.capture_point = capture_point or "Unspecified observation point"
        self.capture_role = capture_role or "unknown"
        self.capture_context: CaptureContext | None = None
        self.capture_header: dict[str, Any] | None = None
        self.sections: list[dict[str, Any]] = []
        self.interfaces: dict[tuple[int, int | None], dict[str, Any]] = {}
        self.interface_statistics: list[dict[str, Any]] = []
        self.packet_count = 0
        self.captured_bytes = 0
        self.original_bytes = 0
        self.truncated_count = 0
        self.truncated_samples: list[dict[str, Any]] = []
        self.original_length_anomaly_count = 0
        self.timestamp_missing_count = 0
        self.timestamp_invalid_count = 0
        self.direction_counts: Counter[str] = Counter()
        self.direction_metadata_observations = 0
        self.epb_dropcount_total = 0
        self.epb_dropcount_observations = 0
        self._interface_epb_dropcount_total: Counter[tuple[int, int | None]] = Counter()
        self._interface_epb_dropcount_observations: Counter[tuple[int, int | None]] = Counter()
        self.epb_dropcount_samples: list[dict[str, Any]] = []
        self.non_monotonic_samples: list[dict[str, Any]] = []
        self._last_timestamp: dict[tuple[int, int | None], float] = {}
        self._interface_packet_count: Counter[tuple[int, int | None]] = Counter()
        self._interface_captured_bytes: Counter[tuple[int, int | None]] = Counter()
        self._interface_original_bytes: Counter[tuple[int, int | None]] = Counter()
        self._interface_truncated: Counter[tuple[int, int | None]] = Counter()
        self._interface_timestamp_missing: Counter[tuple[int, int | None]] = Counter()
        self._interface_timestamp_invalid: Counter[tuple[int, int | None]] = Counter()
        self._interface_direction_counts: dict[tuple[int, int | None], Counter[str]] = {}
        self._interface_direction_metadata_observations: Counter[tuple[int, int | None]] = Counter()
        self._interface_first_timestamp: dict[tuple[int, int | None], float] = {}
        self._interface_first_frame: dict[tuple[int, int | None], int] = {}
        self._interface_last_frame: dict[tuple[int, int | None], int] = {}
        self._interface_first_frame_timestamp: dict[tuple[int, int | None], float | None] = {}
        self._interface_last_frame_timestamp: dict[tuple[int, int | None], float | None] = {}
        self._interface_last_timestamp: dict[tuple[int, int | None], float] = {}
        self._interface_timestamp_min: dict[tuple[int, int | None], float] = {}
        self._interface_timestamp_max: dict[tuple[int, int | None], float] = {}
        self._interface_non_monotonic: Counter[tuple[int, int | None]] = Counter()
        self._interface_unsupported_linktype: Counter[tuple[int, int | None]] = Counter()

    def set_capture_context(self, context: CaptureContext | None) -> None:
        self.capture_context = context

    def set_capture_header(self, metadata: dict[str, Any]) -> None:
        self.capture_header = dict(metadata)

    def add_section(self, metadata: dict[str, Any]) -> None:
        self.sections.append(dict(metadata))

    def add_interface(self, metadata: dict[str, Any]) -> None:
        item = dict(metadata)
        key = (int(item.get("section_index", 0)), item.get("interface_id"))
        self.interfaces[key] = item

    def add_interface_statistics(self, metadata: dict[str, Any]) -> None:
        item = dict(metadata)
        self.interface_statistics.append(item)
        key = (int(item.get("section_index", 0)), item.get("interface_id"))
        current = self.interfaces.get(key)
        if current is not None:
            current.setdefault("statistics_snapshots", []).append(item)

    def observe_packet(self, packet) -> None:
        section_index = int(getattr(packet, "section_index", 0) or 0)
        interface_id = getattr(packet, "interface_id", None)
        key = (section_index, interface_id)
        self.packet_count += 1
        self.captured_bytes += int(packet.captured_len)
        self.original_bytes += int(packet.original_len)
        self._interface_packet_count[key] += 1
        self._interface_captured_bytes[key] += int(packet.captured_len)
        self._interface_original_bytes[key] += int(packet.original_len)
        if packet.original_len > packet.captured_len:
            self.truncated_count += 1
            self._interface_truncated[key] += 1
            if len(self.truncated_samples) < 10:
                self.truncated_samples.append({
                    "frame": packet.index,
                    "section_index": section_index,
                    "interface_id": interface_id,
                    "captured_len": packet.captured_len,
                    "original_len": packet.original_len,
                    "snaplen": (self.interfaces.get(key) or {}).get("snaplen"),
                })
        elif packet.captured_len > packet.original_len:
            self.original_length_anomaly_count += 1

        if packet.link_type not in SUPPORTED_LINK_TYPES:
            self._interface_unsupported_linktype[key] += 1

        frame_timestamp_raw = None
        if getattr(packet, "timestamp_available", True) is False:
            self.timestamp_missing_count += 1
            self._interface_timestamp_missing[key] += 1
        else:
            timestamp = float(packet.timestamp)
            if not (timestamp == timestamp and abs(timestamp) != float("inf")):
                self.timestamp_invalid_count += 1
                self._interface_timestamp_invalid[key] += 1
            else:
                if key not in self._interface_first_timestamp:
                    self._interface_first_timestamp[key] = timestamp
                self._interface_last_timestamp[key] = timestamp
                frame_timestamp_raw = timestamp
                self._interface_timestamp_min[key] = min(
                    timestamp, self._interface_timestamp_min.get(key, timestamp)
                )
                self._interface_timestamp_max[key] = max(
                    timestamp, self._interface_timestamp_max.get(key, timestamp)
                )
                previous = self._last_timestamp.get(key)
                if previous is not None and timestamp < previous:
                    self._interface_non_monotonic[key] += 1
                    if len(self.non_monotonic_samples) < 10:
                        self.non_monotonic_samples.append({
                            "frame": packet.index,
                            "interface_id": interface_id,
                            "section_index": section_index,
                            "previous_timestamp": previous,
                            "timestamp": timestamp,
                        })
                self._last_timestamp[key] = timestamp

        frame_number = int(getattr(packet, "index", 0) or 0)
        if key not in self._interface_first_frame:
            self._interface_first_frame[key] = frame_number
            self._interface_first_frame_timestamp[key] = frame_timestamp_raw
        self._interface_last_frame[key] = frame_number
        self._interface_last_frame_timestamp[key] = frame_timestamp_raw

        packet_flags = getattr(packet, "packet_flags", None)
        if isinstance(packet_flags, dict):
            # Flags can be present while direction bits explicitly say unknown.
            self.direction_metadata_observations += 1
            self._interface_direction_metadata_observations[key] += 1
        direction = getattr(packet, "packet_direction", None)
        if direction not in {"inbound", "outbound"}:
            direction = "unknown"
        self.direction_counts[direction] += 1
        self._interface_direction_counts.setdefault(key, Counter())[direction] += 1

        dropcount = getattr(packet, "packet_dropcount", None)
        if dropcount is not None:
            count = max(0, int(dropcount))
            self.epb_dropcount_total += count
            self.epb_dropcount_observations += 1
            self._interface_epb_dropcount_total[key] += count
            self._interface_epb_dropcount_observations[key] += 1
            if count and len(self.epb_dropcount_samples) < 10:
                self.epb_dropcount_samples.append({
                    "frame": packet.index,
                    "section_index": section_index,
                    "interface_id": interface_id,
                    "dropcount_since_previous_packet": count,
                })

        interface = self.interfaces.get(key)
        if interface is None:
            # Classic PCAP has one implicit interface. A PCAPNG packet without
            # a known IDB should already be rejected by the reader, but preserve
            # an explicit unknown entry if a future format supplies one.
            self.interfaces[key] = {
                "section_index": section_index,
                "interface_id": interface_id,
                "link_type": int(packet.link_type),
                "metadata_status": "not_available",
                "snaplen": None,
                "timestamp_resolution_seconds": None,
                "timestamp_offset_seconds": None,
            }

    def build(
        self, input_sha256: str, include_timeline: bool = False,
        observation_index: int = 0,
    ) -> dict[str, Any]:
        interface_rows = []
        for key, metadata in sorted(
            self.interfaces.items(),
            key=lambda item: (item[0][0], -1 if item[0][1] is None else int(item[0][1])),
        ):
            section_index, interface_id = key
            directions = self._interface_direction_counts.get(key, Counter())
            packet_count = self._interface_packet_count.get(key, 0)
            known_direction_count = directions.get("inbound", 0) + directions.get("outbound", 0)
            direction_metadata_observations = self._interface_direction_metadata_observations.get(key, 0)
            row = dict(metadata)
            row.update({
                "packet_count": packet_count,
                "captured_bytes": self._interface_captured_bytes.get(key, 0),
                "original_bytes": self._interface_original_bytes.get(key, 0),
                "truncated_packet_count": self._interface_truncated.get(key, 0),
                "timestamp_missing_count": self._interface_timestamp_missing.get(key, 0),
                "timestamp_invalid_count": self._interface_timestamp_invalid.get(key, 0),
                "packet_dropcount_total": self._interface_epb_dropcount_total.get(key, 0),
                "packet_dropcount_observations": self._interface_epb_dropcount_observations.get(key, 0),
                "timestamp_first_observed": self._interface_first_timestamp.get(key),
                "timestamp_last_observed": self._interface_last_timestamp.get(key),
                "timestamp_min_observed": self._interface_timestamp_min.get(key),
                "timestamp_max_observed": self._interface_timestamp_max.get(key),
                "timestamp_non_monotonic_count": self._interface_non_monotonic.get(key, 0),
                "unsupported_linktype_packet_count": self._interface_unsupported_linktype.get(key, 0),
                "direction_counts": {
                    "inbound": directions.get("inbound", 0),
                    "outbound": directions.get("outbound", 0),
                    "unknown": directions.get("unknown", 0),
                },
                "direction_metadata_coverage": (
                    "complete" if packet_count and known_direction_count == packet_count
                    else "partial" if direction_metadata_observations or known_direction_count
                    else "not_encoded_or_unavailable"
                ),
            })
            if include_timeline:
                row.update({
                    "first_frame_number": self._interface_first_frame.get(key),
                    "last_frame_number": self._interface_last_frame.get(key),
                    "first_frame_timestamp_raw": self._interface_first_frame_timestamp.get(key),
                    "last_frame_timestamp_raw": self._interface_last_frame_timestamp.get(key),
                })
            interface_rows.append(row)

        known_direction_count = self.direction_counts["inbound"] + self.direction_counts["outbound"]
        direction_coverage = (
            "complete" if self.packet_count and known_direction_count == self.packet_count
            else "partial" if self.direction_metadata_observations or known_direction_count
            else "not_encoded_or_unavailable"
        )
        interface_drop_snapshots = []
        for snapshot in self.interface_statistics:
            counters = snapshot.get("counters", {})
            if any(counters.get(name, 0) not in (None, 0) for name in ("interface_dropped", "os_dropped")):
                interface_drop_snapshots.append(snapshot)

        findings = self._quality_findings(
            interface_drop_snapshots=interface_drop_snapshots,
            known_direction_count=known_direction_count,
            direction_coverage=direction_coverage,
        )
        capture_format = (self.capture_header or {}).get("format", "unknown")
        capture_point_provided = self.capture_point != "Unspecified observation point"
        capture_role_provided = self.capture_role != "unknown"
        observation_context = {
            "capture_point": self.capture_point,
            "capture_point_source": "user_input" if capture_point_provided else "default_unknown",
            "capture_role": self.capture_role,
            "capture_role_source": "user_input" if capture_role_provided else "default_unknown",
        }
        if self.capture_context is not None:
            observation_context["capture_context"] = self.capture_context.to_dict()
        result = {
            "schema_version": "capture-observation-1",
            "capture_id": input_sha256[:16] if input_sha256 else None,
            "input_sha256": input_sha256,
            "source_filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "capture_format": capture_format,
            "capture_header": self.capture_header,
            "sections": self.sections,
            "interfaces": interface_rows,
            "interface_statistics": self.interface_statistics,
            "observation_context": observation_context,
            "packet_statistics": {
                "packet_count": self.packet_count,
                "captured_bytes": self.captured_bytes,
                "original_bytes": self.original_bytes,
                "truncated_packet_count": self.truncated_count,
                "captured_length_exceeds_original_count": self.original_length_anomaly_count,
                "timestamp_missing_count": self.timestamp_missing_count,
                "timestamp_invalid_count": self.timestamp_invalid_count,
                "timestamp_first_observed": min(self._interface_first_timestamp.values()) if self._interface_first_timestamp else None,
                "timestamp_last_observed": max(self._interface_last_timestamp.values()) if self._interface_last_timestamp else None,
                "timestamp_accuracy": "not_encoded_by_standard_capture_metadata",
                "direction_counts": {
                    "inbound": self.direction_counts["inbound"],
                    "outbound": self.direction_counts["outbound"],
                    "unknown": self.direction_counts["unknown"],
                },
                "direction_metadata_coverage": direction_coverage,
                "direction_metadata_observations": self.direction_metadata_observations,
                "epb_dropcount_total": self.epb_dropcount_total,
                "epb_dropcount_observations": self.epb_dropcount_observations,
                "epb_dropcount_samples": self.epb_dropcount_samples,
                "timestamp_non_monotonic_count": sum(self._interface_non_monotonic.values()),
                "timestamp_non_monotonic_samples": self.non_monotonic_samples,
                "unsupported_linktype_packet_count": sum(self._interface_unsupported_linktype.values()),
            },
            "metadata_availability": {
                "capture_point": "provided" if capture_point_provided else "not_provided",
                "capture_role": "provided" if capture_role_provided else "not_provided",
                "interface_metadata": "observed" if any(x.get("metadata_status") == "observed" for x in interface_rows) else "partially_available_or_not_recorded",
                "snaplen": "observed" if any("snaplen" in x and x.get("snaplen") is not None for x in interface_rows) else "not_recorded",
                "capture_filter": "observed" if any(x.get("capture_filter", {}).get("present") for x in interface_rows) else "not_recorded",
                "interface_drop_counters": "observed" if any(
                    "interface_dropped" in snapshot.get("counters", {})
                    or "os_dropped" in snapshot.get("counters", {})
                    for snapshot in self.interface_statistics
                ) else "not_recorded",
                "packet_dropcount": "observed" if self.epb_dropcount_observations else "not_recorded",
                "packet_direction": "observed" if self.direction_metadata_observations else "not_recorded",
                "timestamp_resolution": "observed" if any("timestamp_resolution_seconds" in x for x in interface_rows) else "not_recorded",
                "timestamp_accuracy": "not_encoded",
                "capture_filter_expression": "redacted_from_report",
            },
            "quality_findings": findings,
            "quality_status": "issues_observed" if findings else "no_issue_observed_in_available_metadata",
            "quality_scope_note": "This summary only evaluates evidence actually recorded in this file. Unrecorded counters, filters, direction flags or clock accuracy remain unknown, not zero. No finding from a single capture proves end-to-end network loss or proves that an unseen packet was never sent.",
        }
        if include_timeline:
            from .observation_timeline import build_observation_timeline
            result["observation_timeline"] = build_observation_timeline(
                result, observation_index=observation_index,
            )
        return result

    def _quality_findings(
        self,
        interface_drop_snapshots: list[dict[str, Any]],
        known_direction_count: int,
        direction_coverage: str,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []

        if self.truncated_count:
            findings.append({
                "code": "CAPTURE_TRUNCATED",
                "severity": "warning",
                "confidence": "high",
                "observed": {
                    "truncated_packet_count": self.truncated_count,
                    "frame_samples": self.truncated_samples,
                },
                "meaning": "Some captured records contain fewer bytes than their recorded original packet length.",
                "caveat": "This establishes truncation in the saved capture, not where it occurred and not network packet loss.",
                "next_checks": [
                    "Compare interface snaplen with the required protocol and media packet sizes.",
                    "Check capture software truncation limits and the original capture configuration.",
                    "Verify the observation point and packet counters before interpreting missing payload fields.",
                ],
            })

        if interface_drop_snapshots or self.epb_dropcount_total:
            findings.append({
                "code": "CAPTURE_DROP_COUNTERS_NONZERO",
                "severity": "warning",
                "confidence": "high",
                "observed": {
                    "interface_statistics_snapshots": interface_drop_snapshots,
                    "epb_dropcount_total": self.epb_dropcount_total,
                    "epb_dropcount_samples": self.epb_dropcount_samples,
                },
                "meaning": "The capture metadata contains non-zero packet-drop counters.",
                "caveat": "Counter scope is specific to the interface/capture pipeline and does not identify loss on a particular network segment.",
                "next_checks": [
                    "Identify which interface and capture process produced the counters.",
                    "Compare interface, operating-system and capture-application drop counters.",
                    "Repeat or cross-check at another authorized observation point.",
                ],
            })

        if self.packet_count and direction_coverage == "complete":
            has_inbound = self.direction_counts["inbound"] > 0
            has_outbound = self.direction_counts["outbound"] > 0
            if has_inbound != has_outbound:
                observed_direction = "inbound" if has_inbound else "outbound"
                findings.append({
                    "code": "CAPTURE_ONE_DIRECTION_OBSERVED",
                    "severity": "warning",
                    "confidence": "high",
                    "observed": {
                        "direction_metadata_source": "PCAPNG EPB flags",
                        "observed_direction": observed_direction,
                        "direction_counts": {
                            "inbound": self.direction_counts["inbound"],
                            "outbound": self.direction_counts["outbound"],
                        },
                    },
                    "meaning": "All packets with direction metadata in this file are marked as one interface-relative direction.",
                    "caveat": "This does not prove that the opposite direction was absent on the network; the capture point or mirror configuration may be one-sided.",
                    "next_checks": [
                        "Check SPAN/TAP ingress and egress mirror configuration.",
                        "Confirm which physical/logical interface the capture represents.",
                        "Compare with a second authorized observation point when available.",
                    ],
                })

        if self.timestamp_missing_count:
            findings.append({
                "code": "CAPTURE_TIMESTAMP_MISSING",
                "severity": "info",
                "confidence": "high",
                "observed": {"timestamp_missing_count": self.timestamp_missing_count},
                "meaning": "Some packet records do not carry a timestamp (for example, PCAPNG Simple Packet Blocks).",
                "caveat": "Those packet records cannot be used for packet-level latency or cross-point timing conclusions.",
                "next_checks": [
                    "Prefer timestamped packet blocks for latency-sensitive capture work.",
                    "Keep packets without timestamps visible but exclude them from timing comparisons.",
                ],
            })

        non_monotonic_count = sum(self._interface_non_monotonic.values())
        if non_monotonic_count:
            findings.append({
                "code": "CAPTURE_TIMESTAMP_NON_MONOTONIC",
                "severity": "warning",
                "confidence": "medium",
                "observed": {
                    "non_monotonic_packet_count": non_monotonic_count,
                    "frame_samples": self.non_monotonic_samples,
                },
                "meaning": "Packet timestamps move backwards within at least one capture interface.",
                "caveat": "This may reflect capture reordering, timestamp source behavior or clock adjustment; it is not proof of network reordering.",
                "next_checks": [
                    "Check the capture host timestamp source and clock adjustments.",
                    "Compare timestamp order separately for each PCAPNG interface.",
                    "Avoid deriving one-way latency until timestamp provenance is understood.",
                ],
            })

        if self.original_length_anomaly_count:
            findings.append({
                "code": "CAPTURE_LENGTH_METADATA_INCONSISTENT",
                "severity": "warning",
                "confidence": "medium",
                "observed": {"captured_length_exceeds_original_count": self.original_length_anomaly_count},
                "meaning": "Some records report a captured length larger than the recorded original length.",
                "caveat": "Some tools preserve this mismatch when rewriting an imported trace; it may be an inherited file fact.",
                "next_checks": [
                    "Inspect the affected capture records and their source tool.",
                    "Compare the raw packet blocks with another reader before relying on byte-length statistics.",
                ],
            })
        return findings
