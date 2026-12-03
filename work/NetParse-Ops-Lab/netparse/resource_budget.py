"""Bounded TCP stream-reassembly accounting.

The budget applies to reassembly state only. It does not claim to bound the
earlier ParsedPacket/PacketSessionFact working set, report persistence or UI.
"""
from __future__ import annotations

from collections import Counter, defaultdict


MIB = 1024 * 1024

# Initial preview safety envelope, sized against the repository's supported
# 100 MiB/file, 200 MiB/batch and 100k/150k packet admission ceilings. These
# are explicit guardrails, not claims of an empirically optimal production
# workload distribution. Revisit them with authorized field-capture data.
DEFAULT_PER_FLOW_LIMITS = {
    "payload_bytes": 64 * MIB,
    "out_of_order_bytes": 16 * MIB,
    "segments": 20_000,
    "intervals": 20_000,
}
DEFAULT_ANALYSIS_LIMITS = {
    "payload_bytes": 128 * MIB,
    "out_of_order_bytes": 64 * MIB,
    "segments": 100_000,
    "intervals": 100_000,
    "active_flows": 10_000,
}
DEFAULT_BATCH_LIMITS = {
    "payload_bytes": 192 * MIB,
    "out_of_order_bytes": 96 * MIB,
    "segments": 150_000,
    "intervals": 150_000,
    "active_flows": 20_000,
}


class ReassemblyBudgetLedger:
    """Shared global counters for one analysis or an entire multi-capture batch."""

    def __init__(self, scope: str, limits: dict | None = None):
        if scope not in {"analysis", "batch"}:
            raise ValueError("scope must be 'analysis' or 'batch'")
        self.scope = scope
        self.limits = dict(limits or {})
        self.totals = Counter()
        self.flow_totals = defaultdict(Counter)
        self.active_flows = set()
        self.events = []
        self._event_keys = set()

    def _check(self, flow_key: str, dimension: str, amount: int):
        if amount <= 0:
            return None
        observed = self.totals[dimension] + amount
        limit = self.limits.get(dimension)
        if limit is not None and observed > limit:
            return {
                "scope": self.scope,
                "dimension": dimension,
                "limit": int(limit),
                "observed": int(observed),
            }
        return None

    def _record(self, flow_key: str, dimension: str, amount: int):
        if amount <= 0:
            return
        self.totals[dimension] += amount
        self.flow_totals[flow_key][dimension] += amount

    def record_flow(self, flow_key: str):
        self.active_flows.add(flow_key)

    def append_event(self, event: dict):
        key = (
            event.get("capture_index"), event.get("flow_id"),
            event["scope"], event["flow_generation"], event["dimension"],
        )
        if key not in self._event_keys:
            self._event_keys.add(key)
            self.events.append(event)

    def summary(self):
        return {
            "scope": self.scope,
            "status": "incomplete_resource_limit" if self.events else "complete",
            "limits": dict(self.limits),
            "totals": dict(self.totals),
            "active_flows": len(self.active_flows),
            "events": list(self.events),
        }


class ReassemblyBudgetSet:
    """Atomic per-flow + analysis + optional batch accounting for one capture."""

    def __init__(
        self,
        *,
        capture_index: int = 0,
        capture_point: str = "Unspecified observation point",
        per_flow_limits: dict | None = None,
        analysis_limits: dict | None = None,
        batch_ledger: ReassemblyBudgetLedger | None = None,
    ):
        self.capture_index = int(capture_index)
        self.capture_point = str(capture_point)
        self.analysis_ledger = ReassemblyBudgetLedger(
            "analysis", DEFAULT_ANALYSIS_LIMITS if analysis_limits is None else analysis_limits
        )
        self.per_flow_limits = dict(
            DEFAULT_PER_FLOW_LIMITS if per_flow_limits is None else per_flow_limits
        )
        self.batch_ledger = batch_ledger
        self._blocked = set()
        self._flow_ids = {}

    def _ledger_flow_key(self, ledger, flow_key: str) -> str:
        return (
            f"{self.capture_index}:{flow_key}"
            if ledger.scope == "batch"
            else flow_key
        )

    def _ledgers(self):
        return [self.analysis_ledger] + (
            [self.batch_ledger] if self.batch_ledger is not None else []
        )

    def _make_event(
        self, failure: dict, flow_key: str, flow_generation: int,
        packet_index: int, direction: str, sequence_range,
        action: str,
    ):
        return {
            **failure,
            "flow_id": flow_key,
            "ledger_scope": failure.get("ledger_scope", failure["scope"]),
            "capture_index": self.capture_index,
            "capture_point": self.capture_point,
            "flow_generation": int(flow_generation),
            "direction": direction,
            "first_affected_packet": int(packet_index),
            "affected_packet_indices": [int(packet_index)],
            "affected_sequence_range": sequence_range,
            "action": action,
        }

    def _failures(
        self, flow_key: str, increments: dict, *, flow_generation: int,
        packet_index: int, direction: str, sequence_range, action: str,
    ):
        failures = []
        for ledger in self._ledgers():
            ledger_flow = self._ledger_flow_key(ledger, flow_key)
            for dimension, amount in increments.items():
                if (flow_key, dimension) in self._blocked or amount <= 0:
                    continue
                per_flow_limit = self.per_flow_limits.get(dimension) if ledger.scope == "analysis" else None
                if per_flow_limit is not None:
                    observed = ledger.flow_totals[ledger_flow][dimension] + amount
                    if observed > per_flow_limit:
                        failure = {
                            "scope": "per_flow",
                            "ledger_scope": ledger.scope,
                            "dimension": dimension,
                            "limit": int(per_flow_limit),
                            "observed": int(observed),
                        }
                        failures.append(self._make_event(
                            failure, flow_key, flow_generation, packet_index,
                            direction, sequence_range, action,
                        ))
                        continue
                failure = ledger._check(ledger_flow, dimension, amount)
                if failure:
                    failure["ledger_scope"] = ledger.scope
                    failures.append(self._make_event(
                        failure, flow_key, flow_generation, packet_index,
                        direction, sequence_range, action,
                    ))
        return failures

    def _commit(self, flow_key: str, increments: dict):
        for ledger in self._ledgers():
            ledger_flow = self._ledger_flow_key(ledger, flow_key)
            for dimension, amount in increments.items():
                ledger._record(ledger_flow, dimension, amount)

    def _reject(self, flow_key: str, failures: list):
        for event in failures:
            self._blocked.add((flow_key, event["dimension"]))
            for ledger in self._ledgers():
                if ledger.scope == event.get("ledger_scope"):
                    ledger.append_event(event)
        return False

    def admit_flow(
        self, flow_key: str, *, flow_generation: int, packet_index: int
    ) -> bool:
        if flow_key in self._flow_ids:
            return True
        increments = {"active_flows": 1}
        failures = self._failures(
            flow_key, increments, flow_generation=flow_generation,
            packet_index=packet_index, direction="both", sequence_range=None,
            action="stopped_stream_reassembly_for_new_flow",
        )
        if failures:
            self._flow_ids[flow_key] = flow_generation
            return self._reject(flow_key, failures)
        self._commit(flow_key, increments)
        self._flow_ids[flow_key] = flow_generation
        for ledger in self._ledgers():
            ledger.record_flow(self._ledger_flow_key(ledger, flow_key))
        return True

    def try_segment(
        self, flow_key: str, *, direction: str, flow_generation: int,
        packet_index: int, payload_bytes: int,
    ) -> bool:
        if any((flow_key, dimension) in self._blocked
               for dimension in ("segments", "payload_bytes")):
            return False
        increments = {"segments": 1, "payload_bytes": max(0, int(payload_bytes))}
        failures = self._failures(
            flow_key, increments, flow_generation=flow_generation,
            packet_index=packet_index, direction=direction, sequence_range=None,
            action="stopped_retaining_new_segments_for_flow",
        )
        if failures:
            return self._reject(flow_key, failures)
        self._commit(flow_key, increments)
        return True

    def try_interval_growth(
        self, flow_key: str, *, direction: str, flow_generation: int,
        packet_index: int, interval_count: int, out_of_order_bytes: int,
        sequence_range,
    ) -> bool:
        increments = {
            "intervals": max(0, int(interval_count)),
            "out_of_order_bytes": max(0, int(out_of_order_bytes)),
        }
        if not any(increments.values()):
            return True
        if any((flow_key, dimension) in self._blocked for dimension in increments):
            return False
        failures = self._failures(
            flow_key, increments, flow_generation=flow_generation,
            packet_index=packet_index, direction=direction,
            sequence_range=sequence_range,
            action="stopped_retaining_new_intervals_for_flow",
        )
        if failures:
            return self._reject(flow_key, failures)
        self._commit(flow_key, increments)
        return True

    def events_for_flow(self, flow_key: str):
        return [
            event for ledger in self._ledgers()
            for event in ledger.events
            if event.get("flow_id") == flow_key
            and event.get("capture_index") == self.capture_index
        ]

    def summary(self):
        return {
            "capture_index": self.capture_index,
            "capture_point": self.capture_point,
            "status": "incomplete_resource_limit"
            if any(ledger.events for ledger in self._ledgers()) else "complete",
            "per_flow_limits": dict(self.per_flow_limits),
            "analysis": self.analysis_ledger.summary(),
            "batch": self.batch_ledger.summary() if self.batch_ledger else None,
        }
