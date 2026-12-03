"""TCP 双向流重组（阶段一）。

核心口径：按 TCP 序列空间定位；按抓包到达顺序确定重叠字节的保留版本；
只有连续区间才会组成同一个重组片段。缺口绝不补零，也绝不跨缺口拼接。
"""
from __future__ import annotations

import hashlib
from bisect import bisect_left
from typing import Any

from .triage import decorate_finding

SEQ_MOD = 1 << 32
HALF = 1 << 31
MAX_PREVIEW_BYTES = 1024
MAX_GAP_REPORT = 20
MAX_OVERLAP_REPORT = 50
MAX_PACKET_EVIDENCE_REFS = 256


def _finding(severity, code, title, detail, recommendation, packet_indices, evidence=None):
    return decorate_finding({
        "severity": severity, "code": code, "title": title, "detail": detail,
        "recommendation": recommendation, "packet_indices": list(dict.fromkeys(packet_indices)),
        "evidence": list(evidence or []),
    })


def _signed_seq_offset(seq: int, base: int) -> tuple[int, bool]:
    """Return the shortest signed distance from base in TCP's 32-bit space.

    A capture may start mid-stream and later include an earlier sequence range.
    Mapping modulo deltas >= 2^31 to negative offsets prevents those segments
    from appearing almost 4 GiB after the anchor. Exactly half the sequence
    space is ambiguous under serial-number arithmetic and is flagged.
    """
    delta = (int(seq) - int(base)) % SEQ_MOD
    if delta == HALF:
        return HALF, True
    if delta > HALF:
        return delta - SEQ_MOD, False
    return delta, False


def _merge_intervals(intervals):
    """Merge (start, end) intervals. End is exclusive."""
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged = [list(ordered[0])]
    for start, end in ordered[1:]:
        if start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def _difference_count(left: bytes, right: bytes) -> int:
    return sum(a != b for a, b in zip(left, right))


def _new_interval_index(index_backend: str):
    """Create the production list or an optional SortedContainers benchmark index."""
    if index_backend == "list":
        return [], []
    if index_backend == "sortedcontainers":
        try:
            from sortedcontainers import SortedKeyList
        except ImportError as exc:
            raise RuntimeError(
                "Install the optional test dependency sortedcontainers==2.4.0 "
                "to benchmark this interval-index candidate"
            ) from exc
        return SortedKeyList(key=lambda item: item["start"]), None
    raise ValueError("interval_index must be 'list' or 'sortedcontainers'")


def _intervals_from(accepted, starts, position: int):
    """Iterate accepted intervals from position without copying the suffix."""
    if starts is not None:
        return (accepted[index] for index in range(position, len(accepted)))
    return accepted.islice(position)


def _insert_interval(accepted, starts, piece: dict[str, Any]) -> None:
    if starts is None:
        accepted.add(piece)
        return
    insert_at = bisect_left(starts, piece["start"])
    starts.insert(insert_at, piece["start"])
    accepted.insert(insert_at, piece)


def analyze_direction(direction_key: str, segments: list[dict], isn: int | None, *, interval_index: str = "list", resource_budget=None, capture_index: int = 0, flow_id: str | None = None, connection_generation: int = 1):
    """Reconstruct one direction of a TCP connection generation.

    ``segments`` entries contain ``seq``, ``data`` (bytes), ``index`` and an
    optional ``timestamp``/``flags``. If the SYN was not captured, offset zero
    is anchored to the first observed payload segment; later-observed data that
    precedes this anchor is represented with a negative offset.
    """
    segs = []
    for source in segments:
        data = source.get("data") or b""
        if not data:
            continue
        item = dict(source)
        item["data"] = bytes(data)
        item["seq"] = int(item["seq"]) % SEQ_MOD
        item["index"] = int(item["index"])
        item["timestamp"] = float(item.get("timestamp") or 0.0)
        segs.append(item)

    result: dict[str, Any] = {
        "endpoint": direction_key,
        "isn_known": isn is not None,
        "isn": isn,
        "base_unknown": isn is None,
        "base_method": "first_observed_payload" if isn is None else "isn_plus_one",
        "segments_observed": len(segs),
        "payload_bytes_received": sum(len(s["data"]) for s in segs),
        "unique_bytes": 0,
        "retransmitted_bytes": 0,
        "overlapping_bytes": 0,
        "identical_overlap_bytes": 0,
        "conflicting_bytes": 0,
        "expected_span": 0,
        "coverage_ratio": None,
        "first_offset": None,
        "last_offset": None,
        "segments": [],
        "gaps": [],
        "gap_regions_total": 0,
        "gap_bytes_total": 0,
        "gaps_truncated": 0,
        "overlaps": [],
        "overlap_regions_total": 0,
        "overlaps_truncated": 0,
        "reassembled": [],
        "stream_preview_hex": "",
        "stream_sha256": hashlib.sha256(b"").hexdigest(),
        "preview_bytes": 0,
        "contiguous_prefix_bytes": 0,
        "out_of_order_packets": [],
        "ambiguous_sequence_packets": [],
        "issues": [],
        "findings": [],
    }
    if not segs:
        return result

    arrival = sorted(segs, key=lambda s: (s["timestamp"], s["index"]))
    base = (int(isn) + 1) % SEQ_MOD if isn is not None else arrival[0]["seq"]

    def rel(seq: int) -> tuple[int, bool]:
        return _signed_seq_offset(seq, base)

    # The accepted interval set is disjoint. Each byte is owned by the first
    # captured segment covering it; later overlaps are compared but never
    # overwrite the original bytes. A sorted interval index avoids the old
    # all-pairs O(n^2) overlap scan.
    accepted, starts = _new_interval_index(interval_index)
    overlap_records = []
    overlap_regions_total = 0
    overlap_bytes = 0
    identical_overlap_bytes = 0
    conflicting_bytes = 0
    conflicting_packet_ids = []
    identical_packet_ids = []
    conflicting_packet_refs_truncated = False
    identical_packet_refs_truncated = False
    out_of_order = []
    max_end_seen = None
    ambiguous_packets = []

    for s in arrival:
        start, ambiguous = rel(s["seq"])
        if ambiguous:
            ambiguous_packets.append(s["index"])
        data = s["data"]
        end = start + len(data)

        # Locate the first accepted interval that might intersect this segment.
        pos = bisect_left(starts, start) if starts is not None else accepted.bisect_key_left(start)
        if pos and accepted[pos - 1]["end"] > start:
            pos -= 1

        cursor = start
        additions = []
        new_bytes = 0
        for existing in _intervals_from(accepted, starts, pos):
            if existing["start"] >= end:
                break
            if existing["end"] <= start:
                continue

            lo = max(start, existing["start"])
            hi = min(end, existing["end"])
            if cursor < lo:
                piece = data[cursor - start:lo - start]
                additions.append({"start": cursor, "end": lo, "data": piece,
                                  "packet_indices": [s["index"]]})
                new_bytes += len(piece)

            incoming = data[lo - start:hi - start]
            retained = existing["data"][lo - existing["start"]:hi - existing["start"]]
            conflict_count = _difference_count(incoming, retained)
            overlap_len = hi - lo
            overlap_bytes += overlap_len
            conflicting_bytes += conflict_count
            identical_overlap_bytes += overlap_len - conflict_count
            if conflict_count:
                for packet_id in existing["packet_indices"] + [s["index"]]:
                    if len(conflicting_packet_ids) < MAX_PACKET_EVIDENCE_REFS:
                        conflicting_packet_ids.append(packet_id)
                    else:
                        conflicting_packet_refs_truncated = True
            if overlap_len > conflict_count:
                for packet_id in existing["packet_indices"] + [s["index"]]:
                    if len(identical_packet_ids) < MAX_PACKET_EVIDENCE_REFS:
                        identical_packet_ids.append(packet_id)
                    else:
                        identical_packet_refs_truncated = True
            overlap_regions_total += 1
            if len(overlap_records) < MAX_OVERLAP_REPORT:
                overlap_records.append({
                    "start": lo, "end": hi, "bytes": overlap_len,
                    "identical_bytes": overlap_len - conflict_count,
                    "conflicting_bytes": conflict_count,
                    "conflicting": conflict_count > 0,
                    "packet_indices": list(dict.fromkeys(existing["packet_indices"] + [s["index"]])),
                    "first_packet": existing["packet_indices"][0],
                    "second_packet": s["index"],
                })
            cursor = max(cursor, hi)

        if cursor < end:
            piece = data[cursor - start:]
            additions.append({"start": cursor, "end": end, "data": piece,
                              "packet_indices": [s["index"]]})
            new_bytes += len(piece)

        out_of_order_candidate_bytes = 0
        if max_end_seen is not None and start < max_end_seen:
            out_of_order_candidate_bytes = sum(
                max(0, min(piece["end"], max_end_seen) - piece["start"])
                for piece in additions
            )
        if resource_budget is not None and additions:
            if not resource_budget.reserve_intervals(
                capture_index=capture_index, flow_id=flow_id or direction_key,
                generation=connection_generation, direction=direction_key,
                packet_index=s["index"], sequence_start=start, sequence_end=end,
                interval_count=len(additions),
                out_of_order_candidate_bytes=out_of_order_candidate_bytes,
                omitted_out_of_order_candidate_bytes=out_of_order_candidate_bytes,
            ):
                continue
        for piece in additions:
            _insert_interval(accepted, starts, piece)

        # A late segment is out of order when its start precedes an earlier
        # segment start and it contributes bytes not already covered. A fully
        # covered duplicate is retransmission, not reordering.
        if max_end_seen is not None and start < max_end_seen and new_bytes > 0:
            out_of_order.append(s["index"])
        max_end_seen = end if max_end_seen is None else max(max_end_seen, end)

    # Build the public segment index in sequence order, not arrival order.
    ordered_segments = []
    all_offsets = []
    for s in segs:
        offset, ambiguous = rel(s["seq"])
        all_offsets.append((offset, offset + len(s["data"])))
    for s in sorted(segs, key=lambda x: (rel(x["seq"])[0], x["index"])):
        offset, _ = rel(s["seq"])
        ordered_segments.append({
            "packet_index": s["index"], "offset": offset, "length": len(s["data"]),
            "flags": list(s.get("flags") or []), "timestamp": s.get("timestamp"),
            "sha256": hashlib.sha256(s["data"]).hexdigest(),
        })

    covered = _merge_intervals([(x["start"], x["end"]) for x in accepted])
    unique_bytes = sum(e - s for s, e in covered)
    gaps_all = []
    for i in range(len(covered) - 1):
        gap_start, gap_end = covered[i][1], covered[i + 1][0]
        if gap_end > gap_start:
            gaps_all.append({"start": gap_start, "end": gap_end,
                             "bytes": gap_end - gap_start, "kind": "capture_or_loss_gap"})

    result["segments"] = ordered_segments
    result["unique_bytes"] = unique_bytes
    result["retransmitted_bytes"] = max(0, result["payload_bytes_received"] - unique_bytes)
    result["overlapping_bytes"] = overlap_bytes
    result["identical_overlap_bytes"] = identical_overlap_bytes
    result["conflicting_bytes"] = conflicting_bytes
    result["expected_span"] = covered[-1][1] - covered[0][0] if covered else 0
    result["first_offset"] = covered[0][0] if covered else None
    result["last_offset"] = covered[-1][1] if covered else None
    result["coverage_ratio"] = round(unique_bytes / result["expected_span"], 6) if result["expected_span"] else None
    result["gaps"] = gaps_all[:MAX_GAP_REPORT]
    result["gap_regions_total"] = len(gaps_all)
    result["gap_bytes_total"] = sum(g["bytes"] for g in gaps_all)
    result["gaps_truncated"] = max(0, len(gaps_all) - MAX_GAP_REPORT)
    result["overlaps"] = overlap_records
    result["overlap_regions_total"] = overlap_regions_total
    result["overlaps_truncated"] = max(0, overlap_regions_total - len(overlap_records))
    if conflicting_packet_refs_truncated:
        result["conflicting_packet_refs_truncated"] = True
    if identical_packet_refs_truncated:
        result["identical_overlap_packet_refs_truncated"] = True
    result["out_of_order_packets"] = list(dict.fromkeys(out_of_order))
    result["ambiguous_sequence_packets"] = list(dict.fromkeys(ambiguous_packets))

    # Hash each contiguous run without joining the whole stream into memory.
    # The SHA-256 preview is specifically the contiguous byte sequence from
    # offset 0 forward, even if a mid-stream capture later reveals negative data.
    runs = []
    run_start = run_end = None
    run_hash = None
    run_packet_indices = []
    run_length = 0
    prefix_hash = hashlib.sha256()
    prefix_active = False
    prefix_started = False
    prefix_finished = False
    prefix_prev_end = None
    preview = bytearray()
    prefix_bytes = 0

    def flush_run():
        if run_hash is not None:
            runs.append({
                "offset": run_start, "length": run_length, "byte_count": run_length,
                "sha256": run_hash.hexdigest(),
                "packet_indices": list(dict.fromkeys(run_packet_indices)),
            })

    for piece in accepted:
        start, end, data = piece["start"], piece["end"], piece["data"]
        if run_hash is None or start != run_end:
            flush_run()
            run_start, run_end = start, end
            run_hash = hashlib.sha256()
            run_packet_indices = []
            run_length = 0
        else:
            run_end = end
        run_hash.update(data)
        run_length += len(data)
        run_packet_indices.extend(piece["packet_indices"])

        if not prefix_finished:
            if not prefix_started:
                if start <= 0 < end:
                    offset_in_piece = -start
                    prefix_chunk = data[offset_in_piece:]
                    prefix_hash.update(prefix_chunk)
                    prefix_bytes += len(prefix_chunk)
                    preview.extend(prefix_chunk[:max(0, MAX_PREVIEW_BYTES - len(preview))])
                    prefix_started = True
                    prefix_active = True
                    prefix_prev_end = end
                elif start > 0:
                    # Offset zero was never observed, so there is no known prefix.
                    prefix_finished = True
            elif prefix_active:
                if start == prefix_prev_end:
                    prefix_hash.update(data)
                    prefix_bytes += len(data)
                    preview.extend(data[:max(0, MAX_PREVIEW_BYTES - len(preview))])
                    prefix_prev_end = end
                else:
                    prefix_active = False
                    prefix_finished = True

    flush_run()
    result["reassembled"] = runs
    result["stream_preview_hex"] = bytes(preview).hex()
    result["preview_bytes"] = len(preview)
    result["stream_sha256"] = prefix_hash.hexdigest() if prefix_started else hashlib.sha256(b"").hexdigest()
    result["contiguous_prefix_bytes"] = prefix_bytes

    # Find the packet indexes adjacent to each gap so that an operator can jump
    # directly to the two observations that bound the missing sequence range.
    packet_ids_ending_at = {x["end"]: x["packet_indices"] for x in accepted}
    packet_ids_starting_at = {x["start"]: x["packet_indices"] for x in accepted}
    findings = []
    if result["base_unknown"]:
        findings.append(_finding(
            "info", "TCP_STREAM_BASE_UNKNOWN",
            "Stream offsets are relative to the first observed data segment",
            "No initial SYN was captured for this direction, so offsets are relative to the first observed payload byte. "
            "A later-observed segment may precede that anchor and therefore have a negative offset; the true absolute "
            "stream origin remains unknown.",
            "Capture the connection from the SYN, or correlate with another observation point that contains the "
            "handshake, before quoting absolute stream offsets to the user.",
            [s["index"] for s in arrival], evidence=["No SYN segment observed for this direction in this connection generation"]))

    for gap in gaps_all[:MAX_GAP_REPORT]:
        adjacent = list(packet_ids_ending_at.get(gap["start"], []))
        adjacent.extend(packet_ids_starting_at.get(gap["end"], []))
        findings.append(_finding(
            "warning", "TCP_STREAM_GAP",
            "Sequence space gap in the reassembled stream",
            f"Bytes {gap['start']}..{gap['end'] - 1} ({gap['bytes']} bytes) are missing from the reconstructed "
            f"{direction_key} stream. Either the capture missed them, or they were lost in the network.",
            "Treat any statement about the application data of this stream as incomplete. If the missing range covers a "
            "request or response boundary, the transaction cannot be reconstructed; correlate a second observation point "
            "or re-capture with a wider snaplen before drawing conclusions.",
            adjacent, evidence=[f"Gap between covered intervals {gap['start']}..{gap['end']}"]))

    if conflicting_bytes:
        conflicting_ids = conflicting_packet_ids
        findings.append(_finding(
            "error", "TCP_STREAM_OVERLAP_CONFLICT",
            "Overlapping segments carry different bytes",
            f"{conflicting_bytes} overlapping byte occurrence(s) differ from the first-captured content in the "
            f"{direction_key} stream. The reassembler preserves first-captured bytes and reports later conflicting copies.",
            "Investigate the path between the observation points: check for capture-host checksum offload, verify that no "
            "device rewrites payloads, and compare captures at both ends. Do not treat the reconstructed application data "
            "as authoritative for the conflicting range until the source is resolved.",
            conflicting_ids, evidence=["Byte-level mismatch against the first-captured bytes for the same sequence range"]))

    if identical_overlap_bytes:
        duplicate_ids = identical_packet_ids
        findings.append(_finding(
            "info", "TCP_STREAM_RETRANSMITTED",
            "Retransmitted or duplicated bytes in the stream",
            f"{identical_overlap_bytes} overlapping byte occurrence(s) match the first-captured content on the "
            f"{direction_key} stream. Repeated delivery is not counted as unique application data.",
            "No action is required for an isolated retransmission. For frequent repeats, correlate duplicate ACKs, SACK "
            "blocks, RTT and the capture point before attributing loss to a particular network segment.",
            duplicate_ids, evidence=[f"{identical_overlap_bytes} overlapping bytes match previously captured data"]))

    if out_of_order:
        findings.append(_finding(
            "info", "TCP_STREAM_OUT_OF_ORDER",
            "Segments arrived out of order",
            f"{len(set(out_of_order))} segment(s) contributed previously unseen bytes at a sequence offset below an "
            "earlier-observed segment start.",
            "Normal on paths with packet reordering. Correlate with retransmissions, duplicate ACKs and SACK before "
            "concluding that packet loss or congestion occurred.",
            out_of_order, evidence=["A segment started below the highest previously observed sequence-space end and added new bytes"]))

    if ambiguous_packets:
        findings.append(_finding(
            "warning", "TCP_STREAM_SEQUENCE_AMBIGUOUS",
            "TCP sequence position is ambiguous",
            "At least one segment is exactly 2^31 sequence numbers from the chosen stream base. TCP serial-number "
            "arithmetic cannot determine which side of the sequence space is newer at that distance.",
            "Do not use the affected offsets to infer stream order. Capture a smaller time window containing the SYN "
            "or use another observation point to establish a closer sequence-space anchor.",
            ambiguous_packets, evidence=["A sequence number is exactly half the 32-bit sequence space from the base"]))

    resource_events = (
        resource_budget.events_for_flow(capture_index, flow_id or direction_key, direction_key)
        if resource_budget is not None else []
    )
    if resource_events:
        findings = [finding for finding in findings if finding["code"] != "TCP_STREAM_GAP"]
        result.update({
            "reassembly_status": "incomplete_resource_limit",
            "reconstruction_complete": False,
            "coverage_is_complete": False,
            "coverage_ratio": None,
            "unique_bytes": None,
            "expected_span": None,
            "gap_regions_total": None,
            "gap_bytes_total": None,
            "gaps": [],
            "gaps_truncated": None,
            "stream_sha256": None,
            "stream_hash_scope": "incomplete_resource_limited_subset",
            "stream_preview_status": "partial",
            "contiguous_prefix_bytes": None,
            "contiguous_prefix_status": "partial",
            "overlap_evidence_status": "partial",
            "out_of_order_evidence_status": "partial",
            "resource_limit_events": resource_events,
        })
        result["issues"] = [finding["code"] for finding in findings]
        result["findings"] = findings
        return result
    result["issues"] = [f["code"] for f in findings]
    result["findings"] = findings
    return result


def analyze_direction_diagnostics(direction_key: str, segments: list[dict], isn: int | None, *, interval_index: str = "list", resource_budget=None, capture_index: int = 0, flow_id: str | None = None, connection_generation: int = 1):
    """Analyze TCP sequence geometry without retaining or comparing payload bytes.

    This mode preserves sequence offsets, unique covered ranges, gaps and
    out-of-order evidence. It deliberately does not claim that overlapping
    bytes are identical/conflicting and does not build a byte-stream hash,
    preview or reconstructed chunks.
    """
    segs = []
    for source in segments:
        length = int(source.get("length", len(source.get("data") or b"")))
        if length <= 0:
            continue
        segs.append({
            "seq": int(source["seq"]) % SEQ_MOD,
            "length": length,
            "index": int(source["index"]),
            "timestamp": float(source.get("timestamp") or 0.0),
            "flags": list(source.get("flags") or []),
        })

    result: dict[str, Any] = {
        "endpoint": direction_key,
        "mode": "diagnostics_only",
        "payload_retained": False,
        "payload_content_status": "not_requested",
        "isn_known": isn is not None,
        "isn": isn,
        "base_unknown": isn is None,
        "base_method": "first_observed_payload" if isn is None else "isn_plus_one",
        "segments_observed": len(segs),
        "payload_bytes_received": sum(x["length"] for x in segs),
        "unique_bytes": 0,
        "retransmitted_bytes": None,
        "overlapping_bytes": 0,
        "identical_overlap_bytes": None,
        "conflicting_bytes": None,
        "overlap_content_status": "not_checked",
        "expected_span": 0,
        "coverage_ratio": None,
        "first_offset": None,
        "last_offset": None,
        "segments": [],
        "gaps": [],
        "gap_regions_total": 0,
        "gap_bytes_total": 0,
        "gaps_truncated": 0,
        "overlaps": [],
        "overlap_regions_total": 0,
        "overlaps_truncated": 0,
        "reassembled": [],
        "reassembly_status": "not_requested",
        "stream_preview_hex": "",
        "stream_sha256": None,
        "preview_bytes": 0,
        "contiguous_prefix_bytes": None,
        "out_of_order_packets": [],
        "ambiguous_sequence_packets": [],
        "issues": [],
        "findings": [],
    }
    if not segs:
        return result

    arrival = sorted(segs, key=lambda x: (x["timestamp"], x["index"]))
    base = (int(isn) + 1) % SEQ_MOD if isn is not None else arrival[0]["seq"]

    def rel(seq: int) -> tuple[int, bool]:
        return _signed_seq_offset(seq, base)

    # The accepted interval index contains only offsets and packet IDs. No
    # payload bytes are copied, sliced, compared, hashed or retained.
    accepted, starts = _new_interval_index(interval_index)
    overlap_records = []
    overlap_regions_total = 0
    overlap_bytes = 0
    out_of_order = []
    max_end_seen = None
    ambiguous_packets = []

    for segment in arrival:
        start, ambiguous = rel(segment["seq"])
        if ambiguous:
            ambiguous_packets.append(segment["index"])
        end = start + segment["length"]

        pos = bisect_left(starts, start) if starts is not None else accepted.bisect_key_left(start)
        if pos and accepted[pos - 1]["end"] > start:
            pos -= 1

        cursor = start
        additions = []
        new_bytes = 0
        for existing in _intervals_from(accepted, starts, pos):
            if existing["start"] >= end:
                break
            if existing["end"] <= start:
                continue

            lo = max(start, existing["start"])
            hi = min(end, existing["end"])
            if cursor < lo:
                additions.append({
                    "start": cursor, "end": lo,
                    "packet_indices": [segment["index"]],
                })
                new_bytes += lo - cursor

            overlap_len = hi - lo
            overlap_bytes += overlap_len
            overlap_regions_total += 1
            if len(overlap_records) < MAX_OVERLAP_REPORT:
                overlap_records.append({
                    "start": lo,
                    "end": hi,
                    "bytes": overlap_len,
                    "identical_bytes": None,
                    "conflicting_bytes": None,
                    "conflicting": None,
                    "content_checked": False,
                    "packet_indices": list(dict.fromkeys(
                        existing["packet_indices"] + [segment["index"]]
                    )),
                    "first_packet": existing["packet_indices"][0],
                    "second_packet": segment["index"],
                })
            cursor = max(cursor, hi)

        if cursor < end:
            additions.append({
                "start": cursor, "end": end,
                "packet_indices": [segment["index"]],
            })
            new_bytes += end - cursor

        out_of_order_candidate_bytes = 0
        if max_end_seen is not None and start < max_end_seen:
            out_of_order_candidate_bytes = sum(
                max(0, min(piece["end"], max_end_seen) - piece["start"])
                for piece in additions
            )
        if resource_budget is not None and additions:
            if not resource_budget.reserve_intervals(
                capture_index=capture_index, flow_id=flow_id or direction_key,
                generation=connection_generation, direction=direction_key,
                packet_index=segment["index"], sequence_start=start, sequence_end=end,
                interval_count=len(additions),
                out_of_order_candidate_bytes=out_of_order_candidate_bytes,
                omitted_out_of_order_candidate_bytes=out_of_order_candidate_bytes,
            ):
                continue
        for piece in additions:
            _insert_interval(accepted, starts, piece)

        if max_end_seen is not None and start < max_end_seen and new_bytes > 0:
            out_of_order.append(segment["index"])
        max_end_seen = end if max_end_seen is None else max(max_end_seen, end)

    ordered_segments = []
    for segment in sorted(segs, key=lambda x: (rel(x["seq"])[0], x["index"])):
        offset, _ = rel(segment["seq"])
        ordered_segments.append({
            "packet_index": segment["index"],
            "offset": offset,
            "length": segment["length"],
            "flags": segment["flags"],
            "timestamp": segment["timestamp"],
        })

    covered = _merge_intervals([(x["start"], x["end"]) for x in accepted])
    unique_bytes = sum(end - start for start, end in covered)
    gaps_all = []
    for index in range(len(covered) - 1):
        gap_start, gap_end = covered[index][1], covered[index + 1][0]
        if gap_end > gap_start:
            gaps_all.append({
                "start": gap_start,
                "end": gap_end,
                "bytes": gap_end - gap_start,
                "kind": "capture_or_loss_gap",
            })

    result["segments"] = ordered_segments
    result["unique_bytes"] = unique_bytes
    result["overlapping_bytes"] = overlap_bytes
    result["expected_span"] = covered[-1][1] - covered[0][0] if covered else 0
    result["first_offset"] = covered[0][0] if covered else None
    result["last_offset"] = covered[-1][1] if covered else None
    result["coverage_ratio"] = (
        round(unique_bytes / result["expected_span"], 6)
        if result["expected_span"] else None
    )
    result["gaps"] = gaps_all[:MAX_GAP_REPORT]
    result["gap_regions_total"] = len(gaps_all)
    result["gap_bytes_total"] = sum(x["bytes"] for x in gaps_all)
    result["gaps_truncated"] = max(0, len(gaps_all) - MAX_GAP_REPORT)
    result["overlaps"] = overlap_records
    result["overlap_regions_total"] = overlap_regions_total
    result["overlaps_truncated"] = max(0, overlap_regions_total - len(overlap_records))
    result["out_of_order_packets"] = list(dict.fromkeys(out_of_order))
    result["ambiguous_sequence_packets"] = list(dict.fromkeys(ambiguous_packets))

    packet_ids_ending_at = {x["end"]: x["packet_indices"] for x in accepted}
    packet_ids_starting_at = {x["start"]: x["packet_indices"] for x in accepted}
    findings = []
    if result["base_unknown"]:
        findings.append(_finding(
            "info", "TCP_STREAM_BASE_UNKNOWN",
            "Stream offsets are relative to the first observed data segment",
            "No initial SYN was captured for this direction, so offsets are relative to the first observed payload byte. "
            "A later-observed segment may precede that anchor and therefore have a negative offset; the true absolute "
            "stream origin remains unknown.",
            "Capture the connection from the SYN, or correlate with another observation point that contains the "
            "handshake, before quoting absolute stream offsets to the user.",
            [x["index"] for x in arrival],
            evidence=["No SYN segment observed for this direction in this connection generation"],
        ))

    for gap in gaps_all[:MAX_GAP_REPORT]:
        adjacent = list(packet_ids_ending_at.get(gap["start"], []))
        adjacent.extend(packet_ids_starting_at.get(gap["end"], []))
        findings.append(_finding(
            "warning", "TCP_STREAM_GAP",
            "Sequence space gap in the observed TCP payload",
            f"Bytes {gap['start']}..{gap['end'] - 1} ({gap['bytes']} bytes) were not present in the captured "
            f"{direction_key} sequence space. This diagnostic mode did not attempt payload reconstruction.",
            "Treat application-byte coverage as incomplete. Correlate another observation point or enable full "
            "payload reconstruction if the exact byte content and request boundaries are required.",
            adjacent,
            evidence=[f"Gap between covered intervals {gap['start']}..{gap['end']}"],
        ))

    if overlap_bytes:
        overlap_packet_ids = sorted({
            packet_id
            for record in overlap_records
            for packet_id in record["packet_indices"]
        })
        findings.append(_finding(
            "info", "TCP_STREAM_OVERLAP_UNVERIFIED",
            "TCP payload sequence ranges overlap; byte content was not compared",
            f"{overlap_bytes} byte occurrence(s) overlap in the {direction_key} sequence space. Because payload "
            "retention/content comparison was not requested, this report cannot distinguish identical retransmission "
            "from conflicting overlapping content.",
            "Enable full payload reconstruction to compare overlapping bytes and determine whether the overlap is "
            "identical or conflicting. Do not interpret this geometry-only result as a confirmed retransmission.",
            overlap_packet_ids,
            evidence=["Sequence-range intersection detected without byte-level comparison"],
        ))

    if out_of_order:
        findings.append(_finding(
            "info", "TCP_STREAM_OUT_OF_ORDER",
            "Segments arrived out of order",
            f"{len(set(out_of_order))} segment(s) contributed previously unseen sequence-space bytes below an "
            "earlier-observed sequence-space end.",
            "Correlate with retransmissions, duplicate ACKs and SACK before concluding that packet loss or congestion occurred.",
            out_of_order,
            evidence=["A late segment contributed sequence space below the earlier observed high-water mark"],
        ))

    if ambiguous_packets:
        findings.append(_finding(
            "warning", "TCP_STREAM_SEQUENCE_AMBIGUOUS",
            "TCP sequence position is ambiguous",
            "At least one segment is exactly 2^31 sequence numbers from the chosen stream base. TCP serial-number "
            "arithmetic cannot determine which side of the sequence space is newer at that distance.",
            "Do not use the affected offsets to infer stream order. Capture a smaller time window containing the SYN "
            "or use another observation point to establish a closer sequence-space anchor.",
            ambiguous_packets,
            evidence=["A sequence number is exactly half the 32-bit sequence space from the base"],
        ))

    resource_events = (
        resource_budget.events_for_flow(capture_index, flow_id or direction_key, direction_key)
        if resource_budget is not None else []
    )
    if resource_events:
        findings = [finding for finding in findings if finding["code"] != "TCP_STREAM_GAP"]
        result.update({
            "reassembly_status": "incomplete_resource_limit",
            "reconstruction_complete": False,
            "coverage_is_complete": False,
            "coverage_ratio": None,
            "unique_bytes": None,
            "expected_span": None,
            "gap_regions_total": None,
            "gap_bytes_total": None,
            "gaps": [],
            "gaps_truncated": None,
            "overlap_evidence_status": "partial",
            "out_of_order_evidence_status": "partial",
            "resource_limit_events": resource_events,
        })
        result["issues"] = [finding["code"] for finding in findings]
        result["findings"] = findings
        return result
    result["issues"] = [finding["code"] for finding in findings]
    result["findings"] = findings
    return result


def _resource_limit_finding(events: list[dict]) -> dict:
    dimensions = sorted({event["dimension"] for event in events})
    scopes = sorted({event["scope"] for event in events})
    packets = [event["first_affected_packet"] for event in events if event.get("first_affected_packet") is not None]
    detail = (
        f"TCP stream detail retention reached a {', '.join(scopes)} resource limit "
        f"({', '.join(dimensions)}). Packet/header/session findings remain available, "
        "but affected stream coverage and hashes are incomplete."
    )
    if packets:
        detail += f" First affected packet: {min(packets)}."
    return _finding(
        "warning", "TCP_STREAM_RESOURCE_LIMIT",
        "TCP stream analysis is incomplete because a resource limit was reached",
        detail,
        "Narrow the capture time range or filters and re-run. Compare both directions and adjacent observation points. Do not interpret tool-limited stream evidence as network packet loss or a sequence gap.",
        packets,
        evidence=[
            f'{event["scope"]} {event["dimension"]}: observed {event["observed_at_trigger"]}, limit {event["limit"]}'
            for event in events
        ],
    )


def analyze_streams(
    items, *, mode: str = "full", interval_index: str = "list",
    resource_budget=None, capture_index: int = 0, flow_id: str | None = None,
    connection_generation: int = 1,
):
    """Analyze both TCP directions with optional shared resource accounting."""
    if mode not in {"full", "diagnostics_only"}:
        raise ValueError("mode must be 'full' or 'diagnostics_only'")
    if resource_budget is not None:
        if flow_id is None:
            raise ValueError("flow_id is required when TCP resource budgeting is enabled")
        first_packet = items[0][0].index if items else None
        if not resource_budget.start_flow(capture_index, flow_id, connection_generation, first_packet):
            events = resource_budget.events_for_flow(capture_index, flow_id)
            observed_bytes = 0
            for packet, _src, _dst, meta in items:
                length = int(meta.get("payload_length", 0))
                if mode == "full":
                    payload = getattr(packet, "payload_bytes", None)
                    if payload is None:
                        hex_payload = getattr(packet, "payload_hex", "") or ""
                        payload = bytes.fromhex(hex_payload.replace(" ", ""))
                    observed_bytes += len(payload or b"")
                else:
                    observed_bytes += max(0, length)
            summary = {
                "mode": mode, "directions_analyzed": 0, "bytes_received": observed_bytes,
                "unique_bytes": None, "retransmitted_bytes": None,
                "overlapping_bytes": None, "gap_regions": None, "gap_bytes": None,
                "has_gap": None, "has_conflict": None,
                "status": "incomplete_resource_limit", "resource_limits_hit": len(events),
            }
            if mode == "diagnostics_only":
                summary["overlap_content_status"] = "not_checked"
            return {
                "directions": {}, "findings": [_resource_limit_finding(events)],
                "summary": summary, "status": "incomplete_resource_limit",
                "resource_limit_events": events,
            }

    per_direction: dict[tuple, list] = {}
    isn_by_direction: dict[tuple, int | None] = {}
    first_payload_anchor: dict[tuple, tuple[float, int, int]] = {}
    stats_by_direction: dict[tuple, dict[str, int]] = {}

    for packet, src, dst, meta in items:
        direction = (src[0], src[1])
        flags = set(meta.get("flags", []))
        if "SYN" in flags and "ACK" not in flags:
            isn_by_direction[direction] = int(meta["seq"])
        length = int(meta.get("payload_length", 0))
        if length <= 0:
            continue
        if mode == "full":
            payload = getattr(packet, "payload_bytes", None)
            if payload is None:
                hex_payload = getattr(packet, "payload_hex", "") or ""
                payload = bytes.fromhex(hex_payload.replace(" ", ""))
            if not payload:
                continue
            length = len(payload)
        candidate_anchor = (float(packet.timestamp), int(packet.index), int(meta["seq"]))
        if direction not in first_payload_anchor or candidate_anchor[:2] < first_payload_anchor[direction][:2]:
            first_payload_anchor[direction] = candidate_anchor
    for packet, src, dst, meta in items:
        direction = (src[0], src[1])
        length = int(meta.get("payload_length", 0))
        if length <= 0:
            continue
        payload = getattr(packet, "payload_bytes", None)
        if payload is None:
            hex_payload = getattr(packet, "payload_hex", "") or ""
            payload = bytes.fromhex(hex_payload.replace(" ", ""))
        if mode == "full":
            if not payload:
                continue
            length = len(payload)

        stats = stats_by_direction.setdefault(direction, {
            "segments_observed": 0, "payload_bytes_observed": 0,
            "segments_admitted": 0, "payload_bytes_admitted": 0,
            "segments_omitted": 0, "payload_bytes_omitted": 0,
        })
        stats["segments_observed"] += 1
        stats["payload_bytes_observed"] += length

        base = (
            (int(isn_by_direction[direction]) + 1) % SEQ_MOD
            if direction in isn_by_direction else first_payload_anchor[direction][2]
        )
        sequence_offset, _ambiguous = _signed_seq_offset(int(meta["seq"]), base)
        retained_payload_bytes = len(payload) if mode == "full" else 0
        admitted = True
        if resource_budget is not None:
            admitted = resource_budget.admit_segment(
                capture_index=capture_index, flow_id=flow_id,
                generation=connection_generation,
                direction=f"{direction[0]}:{direction[1]}",
                packet_index=packet.index, sequence=sequence_offset,
                payload_bytes=retained_payload_bytes,
            )
        if not admitted:
            stats["segments_omitted"] += 1
            stats["payload_bytes_omitted"] += retained_payload_bytes
            continue

        segment = {
            "seq": int(meta["seq"]), "index": packet.index,
            "flags": list(meta.get("flags", [])), "timestamp": packet.timestamp,
        }
        if mode == "diagnostics_only":
            segment["length"] = length
        else:
            segment["data"] = bytes(payload)
        per_direction.setdefault(direction, []).append(segment)
        stats["segments_admitted"] += 1
        stats["payload_bytes_admitted"] += retained_payload_bytes

    for direction in stats_by_direction:
        per_direction.setdefault(direction, [])

    directions: dict[str, Any] = {}
    all_findings = []
    for direction, segments in per_direction.items():
        key = f"{direction[0]}:{direction[1]}"
        if mode == "diagnostics_only":
            res = analyze_direction_diagnostics(
                key, segments, isn_by_direction.get(direction), interval_index=interval_index,
                resource_budget=resource_budget, capture_index=capture_index,
                flow_id=flow_id, connection_generation=connection_generation,
            )
        else:
            res = analyze_direction(
                key, segments, isn_by_direction.get(direction), interval_index=interval_index,
                resource_budget=resource_budget, capture_index=capture_index,
                flow_id=flow_id, connection_generation=connection_generation,
            )
        stats = stats_by_direction.get(direction, {})
        events = (
            resource_budget.events_for_flow(capture_index, flow_id, key)
            if resource_budget is not None else []
        )
        if events:
            res.update({
                "segments_observed_total": stats.get("segments_observed", 0),
                "payload_bytes_observed_total": stats.get("payload_bytes_observed", 0),
                "segments_admitted": stats.get("segments_admitted", 0),
                "payload_bytes_admitted": stats.get("payload_bytes_admitted", 0),
                "segments_omitted": stats.get("segments_omitted", 0),
                "payload_bytes_omitted": stats.get("payload_bytes_omitted", 0),
            })
            res.update({
                "reassembly_status": "incomplete_resource_limit",
                "reconstruction_complete": False,
                "coverage_is_complete": False,
                "coverage_ratio": None,
                "unique_bytes": None,
                "expected_span": None,
                "gap_regions_total": None,
                "gap_bytes_total": None,
                "gaps": [],
                "gaps_truncated": None,
                "resource_limit_events": events,
                "stream_evidence_status": "partial",
            })
            res["findings"] = [
                finding for finding in res.get("findings", [])
                if finding["code"] != "TCP_STREAM_GAP"
            ]
            if mode == "full":
                res["stream_sha256"] = None
                res["stream_hash_scope"] = "incomplete_resource_limited_subset"
                res["stream_preview_status"] = "partial"
                res["payload_content_status"] = "partial"
                for run in res.get("reassembled", []):
                    run["sha256"] = None
                    run["hash_scope"] = "incomplete_resource_limited_subset"
        directions[key] = res
        all_findings.extend(res.get("findings", []))

    flow_events = resource_budget.events_for_flow(capture_index, flow_id) if resource_budget is not None else []
    if flow_events:
        all_findings.append(_resource_limit_finding(flow_events))

    bytes_received = sum(value["payload_bytes_observed"] for value in stats_by_direction.values())
    incomplete = bool(flow_events)
    if mode == "diagnostics_only":
        summary = {
            "mode": mode,
            "directions_analyzed": len(directions),
            "bytes_received": bytes_received,
            "unique_bytes": None if incomplete else sum(d["unique_bytes"] for d in directions.values()),
            "retransmitted_bytes": None,
            "overlapping_bytes": None if incomplete else sum(d["overlapping_bytes"] for d in directions.values()),
            "identical_overlap_bytes": None,
            "conflicting_bytes": None,
            "gap_regions": None if incomplete else sum(d["gap_regions_total"] for d in directions.values()),
            "gap_bytes": None if incomplete else sum(d["gap_bytes_total"] for d in directions.values()),
            "has_gap": None if incomplete else any(d["gap_regions_total"] for d in directions.values()),
            "has_conflict": None,
            "overlap_content_status": "not_checked",
        }
    else:
        summary = {
            "directions_analyzed": len(directions),
            "bytes_received": bytes_received,
            "unique_bytes": None if incomplete else sum(d["unique_bytes"] for d in directions.values()),
            "retransmitted_bytes": None if incomplete else sum(d["retransmitted_bytes"] for d in directions.values()),
            "overlapping_bytes": None if incomplete else sum(d["overlapping_bytes"] for d in directions.values()),
            "identical_overlap_bytes": None if incomplete else sum(d["identical_overlap_bytes"] for d in directions.values()),
            "conflicting_bytes": None if incomplete else sum(d["conflicting_bytes"] for d in directions.values()),
            "gap_regions": None if incomplete else sum(d["gap_regions_total"] for d in directions.values()),
            "gap_bytes": None if incomplete else sum(d["gap_bytes_total"] for d in directions.values()),
            "has_gap": None if incomplete else any(d["gap_regions_total"] for d in directions.values()),
            "has_conflict": None if incomplete else any(d["conflicting_bytes"] for d in directions.values()),
        }
    result = {"directions": directions, "findings": all_findings, "summary": summary}
    if incomplete:
        result["status"] = "incomplete_resource_limit"
        result["resource_limit_events"] = flow_events
        summary["status"] = "incomplete_resource_limit"
        summary["resource_limits_hit"] = len(flow_events)
    return result

