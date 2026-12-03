"""Explicit TCP reassembly resource budgets.

These limits bound retained TCP stream-detail state. They do not bound the
earlier ParsedPacket working set, report storage, API serialization, or total
process RSS. Limit-triggered omissions are reported as incomplete evidence.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

MIB = 1024 * 1024


@dataclass(frozen=True)
class TCPResourceLimits:
    """Initial guardrails; values are configurable and require corpus validation."""
    max_stream_generations_per_analysis: int = 20_000
    max_stream_generations_per_batch: int = 40_000
    max_segments_per_flow: int = 20_000
    max_segments_per_analysis: int = 100_000
    max_segments_per_batch: int = 150_000
    max_payload_bytes_per_flow: int = 32 * MIB
    max_payload_bytes_per_analysis: int = 128 * MIB
    max_payload_bytes_per_batch: int = 256 * MIB
    max_out_of_order_candidate_bytes_per_flow: int = 8 * MIB
    max_out_of_order_candidate_bytes_per_analysis: int = 32 * MIB
    max_out_of_order_candidate_bytes_per_batch: int = 64 * MIB
    max_intervals_per_flow: int = 40_000
    max_intervals_per_analysis: int = 100_000
    max_intervals_per_batch: int = 150_000

    def __post_init__(self) -> None:
        for name, value in asdict(self).items():
            if not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")


DEFAULT_TCP_RESOURCE_LIMITS = TCPResourceLimits()


class TCPResourceBudget:
    """One budget can be shared across all flows and captures in a batch."""

    _FIELDS = {
        "stream_generations": {
            "analysis": "max_stream_generations_per_analysis",
            "batch": "max_stream_generations_per_batch",
        },
        "segments": {
            "flow": "max_segments_per_flow",
            "analysis": "max_segments_per_analysis",
            "batch": "max_segments_per_batch",
        },
        "payload_bytes": {
            "flow": "max_payload_bytes_per_flow",
            "analysis": "max_payload_bytes_per_analysis",
            "batch": "max_payload_bytes_per_batch",
        },
        "out_of_order_candidate_bytes": {
            "flow": "max_out_of_order_candidate_bytes_per_flow",
            "analysis": "max_out_of_order_candidate_bytes_per_analysis",
            "batch": "max_out_of_order_candidate_bytes_per_batch",
        },
        "intervals": {
            "flow": "max_intervals_per_flow",
            "analysis": "max_intervals_per_analysis",
            "batch": "max_intervals_per_batch",
        },
    }

    def __init__(self, limits: TCPResourceLimits | None = None) -> None:
        self.limits = limits or DEFAULT_TCP_RESOURCE_LIMITS
        self._batch: dict[str, int] = {}
        self._analysis: dict[int, dict[str, int]] = {}
        self._flow: dict[tuple[int, str], dict[str, int]] = {}
        self._blocked: dict[tuple[int, str], set[str]] = {}
        self._events: dict[tuple[int, str, str, str | None], dict[str, Any]] = {}
        self._capture_points: dict[int, str] = {}

    def set_capture_point(self, capture_index: int, capture_point: str | None) -> None:
        if capture_point:
            self._capture_points[int(capture_index)] = str(capture_point)

    @staticmethod
    def _key(capture_index: int, flow_id: str) -> tuple[int, str]:
        return int(capture_index), str(flow_id)

    def _counter(self, scope: str, capture_index: int, flow_id: str) -> dict[str, int]:
        if scope == "batch":
            return self._batch
        if scope == "analysis":
            return self._analysis.setdefault(int(capture_index), {})
        if scope == "flow":
            return self._flow.setdefault(self._key(capture_index, flow_id), {})
        raise ValueError(f"Unknown TCP budget scope: {scope}")

    def _limit(self, dimension: str, scope: str) -> int:
        field = self._FIELDS[dimension].get(scope)
        return int(getattr(self.limits, field)) if field else 0

    def is_blocked(self, capture_index: int, flow_id: str, dimension: str) -> bool:
        return dimension in self._blocked.get(self._key(capture_index, flow_id), set())

    def _record_event(
        self, *, capture_index: int, flow_id: str, generation: int,
        direction: str | None, dimension: str, scope: str, limit: int,
        observed: int, packet_index: int | None = None,
        sequence_start: int | None = None, sequence_end: int | None = None,
        omitted_payload_bytes: int = 0, omitted_segments: int = 0,
        omitted_intervals: int = 0, omitted_out_of_order_candidate_bytes: int = 0,
    ) -> None:
        capture_index = int(capture_index)
        key = (capture_index, str(flow_id), dimension, direction)
        event = self._events.get(key)
        if event is None:
            event = {
                "status": "incomplete_resource_limit",
                "scope": "per_" + scope,
                "dimension": dimension,
                "limit": int(limit),
                "observed_at_trigger": int(observed),
                "capture_index": capture_index,
                "capture_point": self._capture_points.get(capture_index),
                "flow_id": str(flow_id),
                "connection_generation": int(generation),
                "direction": direction,
                "first_affected_packet": packet_index,
                "affected_packet_indices": [],
                "affected_sequence_range": None,
                "sequence_coordinate": "relative_to_syn_or_first_observed_payload",
                "omitted_segments": 0,
                "omitted_payload_bytes": 0,
                "omitted_intervals": 0,
                "omitted_out_of_order_candidate_bytes": 0,
                "action": "stopped_retaining_additional_stream_evidence",
            }
            self._events[key] = event
        if packet_index is not None:
            if event["first_affected_packet"] is None:
                event["first_affected_packet"] = int(packet_index)
            refs = event["affected_packet_indices"]
            if len(refs) < 64 and int(packet_index) not in refs:
                refs.append(int(packet_index))
        if sequence_start is not None:
            old = event["affected_sequence_range"]
            lo = int(sequence_start)
            hi = int(sequence_end if sequence_end is not None else sequence_start)
            event["affected_sequence_range"] = {
                "start": lo if old is None else min(lo, old["start"]),
                "end": hi if old is None else max(hi, old["end"]),
            }
        event["omitted_segments"] += int(omitted_segments)
        event["omitted_payload_bytes"] += int(omitted_payload_bytes)
        event["omitted_intervals"] += int(omitted_intervals)
        event["omitted_out_of_order_candidate_bytes"] += int(omitted_out_of_order_candidate_bytes)
        self._blocked.setdefault(self._key(capture_index, flow_id), set()).add(dimension)

    def _reserve_many(
        self, *, capture_index: int, flow_id: str, generation: int,
        direction: str | None, increments: dict[str, int],
        packet_index: int | None = None, sequence_start: int | None = None,
        sequence_end: int | None = None, omitted_payload_bytes: int = 0,
        omitted_segments: int = 0, omitted_intervals: int = 0,
        omitted_out_of_order_candidate_bytes: int = 0,
    ) -> bool:
        failures: list[tuple[str, str, int, int]] = []
        for dimension, amount in increments.items():
            amount = int(amount)
            if amount <= 0:
                continue
            if self.is_blocked(capture_index, flow_id, dimension):
                event = next(
                    event for key, event in self._events.items()
                    if key[0] == int(capture_index) and key[1] == str(flow_id) and key[2] == dimension
                )
                failures.append((dimension, event["scope"][4:], event["limit"], event["observed_at_trigger"]))
                continue
            for scope in ("flow", "analysis", "batch"):
                limit = self._limit(dimension, scope)
                if not limit:
                    continue
                observed = int(self._counter(scope, capture_index, flow_id).get(dimension, 0)) + amount
                if observed > limit:
                    failures.append((dimension, scope, limit, observed))
                    break
        if failures:
            for dimension, scope, limit, observed in failures:
                self._record_event(
                    capture_index=capture_index, flow_id=flow_id, generation=generation,
                    direction=direction, dimension=dimension, scope=scope, limit=limit,
                    observed=observed, packet_index=packet_index,
                    sequence_start=sequence_start, sequence_end=sequence_end,
                    omitted_payload_bytes=omitted_payload_bytes,
                    omitted_segments=omitted_segments, omitted_intervals=omitted_intervals,
                    omitted_out_of_order_candidate_bytes=omitted_out_of_order_candidate_bytes,
                )
            return False

        # A reservation is transactional across all dimensions in this operation.
        for dimension, amount in increments.items():
            amount = int(amount)
            if amount <= 0:
                continue
            for scope in ("flow", "analysis", "batch"):
                if self._limit(dimension, scope):
                    counter = self._counter(scope, capture_index, flow_id)
                    counter[dimension] = int(counter.get(dimension, 0)) + amount
        return True

    def start_flow(self, capture_index: int, flow_id: str, generation: int, first_packet: int | None = None) -> bool:
        return self._reserve_many(
            capture_index=capture_index, flow_id=flow_id, generation=generation,
            direction=None, increments={"stream_generations": 1}, packet_index=first_packet,
        )

    def admit_segment(
        self, *, capture_index: int, flow_id: str, generation: int,
        direction: str, packet_index: int, sequence: int, payload_bytes: int,
    ) -> bool:
        return self._reserve_many(
            capture_index=capture_index, flow_id=flow_id, generation=generation,
            direction=direction,
            increments={"segments": 1, "payload_bytes": int(payload_bytes)},
            packet_index=packet_index, sequence_start=sequence,
            sequence_end=sequence + max(0, int(payload_bytes)),
            omitted_payload_bytes=payload_bytes, omitted_segments=1,
        )

    def reserve_intervals(
        self, *, capture_index: int, flow_id: str, generation: int,
        direction: str, packet_index: int, sequence_start: int,
        sequence_end: int, interval_count: int,
        out_of_order_candidate_bytes: int = 0,
    ) -> bool:
        return self._reserve_many(
            capture_index=capture_index, flow_id=flow_id, generation=generation,
            direction=direction,
            increments={
                "intervals": int(interval_count),
                "out_of_order_candidate_bytes": int(out_of_order_candidate_bytes),
            },
            packet_index=packet_index, sequence_start=sequence_start,
            sequence_end=sequence_end, omitted_intervals=interval_count,
            omitted_out_of_order_candidate_bytes=out_of_order_candidate_bytes,
        )

    def events_for_flow(self, capture_index: int, flow_id: str, direction: str | None = None) -> list[dict[str, Any]]:
        events = []
        for (idx, flow, _dimension, _event_direction), event in self._events.items():
            if idx != int(capture_index) or flow != str(flow_id):
                continue
            if direction is not None and event.get("direction") not in (None, direction):
                continue
            events.append({**event, "affected_packet_indices": list(event["affected_packet_indices"])})
        return sorted(events, key=lambda e: (e.get("first_affected_packet") or 0, e["dimension"]))

    def summary_for_capture(self, capture_index: int) -> dict[str, Any]:
        events = [
            {**event, "affected_packet_indices": list(event["affected_packet_indices"])}
            for (idx, _flow, _dimension, _event_direction), event in self._events.items() if idx == int(capture_index)
        ]
        return {
            "status": "incomplete_resource_limit" if events else "complete",
            "capture_index": int(capture_index),
            "limits": asdict(self.limits),
            "limit_events": sorted(events, key=lambda e: (e.get("first_affected_packet") or 0, e["dimension"])),
        }

    def summary(self) -> dict[str, Any]:
        events = [
            {**event, "affected_packet_indices": list(event["affected_packet_indices"])}
            for event in self._events.values()
        ]
        return {
            "status": "incomplete_resource_limit" if events else "complete",
            "limits": asdict(self.limits),
            "limit_events": sorted(events, key=lambda e: (e["capture_index"], e.get("first_affected_packet") or 0, e["dimension"])),
        }
