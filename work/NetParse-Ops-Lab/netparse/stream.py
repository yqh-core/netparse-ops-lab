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


def analyze_direction(direction_key: str, segments: list[dict], isn: int | None, *, interval_index: str = "list", resource_budget=None, flow_key: str = "", flow_generation: int = 1, include_reassembled_data: bool = False):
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
        item["timestamp_available"] = bool(item.get("timestamp_available", True))
        item["timestamp"] = (
            float(item.get("timestamp") or 0.0)
            if item["timestamp_available"] else None
        )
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
    timestamps_complete = all(item["timestamp_available"] for item in segs)
    result["timestamp_completeness"] = "complete" if timestamps_complete else "partial"
    result["chronology_source"] = (
        "capture_timestamp" if timestamps_complete else "capture_frame_order_fallback"
    )
    if not segs:
        return result

    arrival = sorted(
        segs,
        key=lambda s: (
            s["timestamp"] if timestamps_complete else s["index"],
            s["index"],
        ),
    )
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
    out_of_order = []
    max_end_seen = None
    ambiguous_packets = []
    processed_segments = []
    resource_limited = False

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
                conflicting_packet_ids.extend(existing["packet_indices"] + [s["index"]])
            if overlap_len > conflict_count:
                identical_packet_ids.extend(existing["packet_indices"] + [s["index"]])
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

        # Resource limits are checked before committing any interval from this
        # segment. On overflow, preserve prior evidence and stop this direction.
        late_new_bytes = new_bytes if max_end_seen is not None and start < max_end_seen else 0
        if resource_budget is not None and not resource_budget.try_interval_growth(
            flow_key, direction=direction_key, flow_generation=flow_generation,
            packet_index=s["index"], interval_count=len(additions),
            out_of_order_bytes=late_new_bytes,
            sequence_range={"start": start, "end": end},
        ):
            resource_limited = True
            break

        # Insert newly covered slices into the sorted disjoint interval index.
        for piece in additions:
            _insert_interval(accepted, starts, piece)
        processed_segments.append(s)

        # A late segment is out of order when its start precedes an earlier
        # segment start and it contributes bytes not already covered. A fully
        # covered duplicate is retransmission, not reordering.
        if late_new_bytes > 0:
            out_of_order.append(s["index"])
        max_end_seen = end if max_end_seen is None else max(max_end_seen, end)

    if resource_limited:
        segs = processed_segments

    # Build the public segment index in sequence order, not arrival order.
    ordered_segments = []
    all_offsets = []
    for s in segs:
        offset, ambiguous = rel(s["seq"])
        all_offsets.append((offset, offset + len(s["data"])))
    for s in sorted(segs, key=lambda x: (rel(x["seq"])[0], x["index"])):
        offset, _ = rel(s["seq"])
        segment = {
            "packet_index": s["index"], "offset": offset, "length": len(s["data"]),
            "flags": list(s.get("flags") or []),
            "timestamp": s.get("timestamp") if s.get("timestamp_available", True) else None,
            "sha256": hashlib.sha256(s["data"]).hexdigest(),
        }
        if not s.get("timestamp_available", True):
            segment["timestamp_available"] = False
        ordered_segments.append(segment)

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
    run_data = bytearray() if include_reassembled_data else None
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
                **({"data": bytes(run_data)} if run_data is not None else {}),
            })

    for piece in accepted:
        start, end, data = piece["start"], piece["end"], piece["data"]
        if run_hash is None or start != run_end:
            flush_run()
            run_start, run_end = start, end
            run_hash = hashlib.sha256()
            run_packet_indices = []
            run_length = 0
            if run_data is not None:
                run_data.clear()
        else:
            run_end = end
        run_hash.update(data)
        run_length += len(data)
        if run_data is not None:
            run_data.extend(data)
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

    result["issues"] = [f["code"] for f in findings]
    result["findings"] = findings
    return result


def analyze_direction_diagnostics(direction_key: str, segments: list[dict], isn: int | None, *, interval_index: str = "list", resource_budget=None, flow_key: str = "", flow_generation: int = 1):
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
            "timestamp_available": bool(source.get("timestamp_available", True)),
            "timestamp": (
                float(source.get("timestamp") or 0.0)
                if source.get("timestamp_available", True) else None
            ),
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
    timestamps_complete = all(item["timestamp_available"] for item in segs)
    result["timestamp_completeness"] = "complete" if timestamps_complete else "partial"
    result["chronology_source"] = (
        "capture_timestamp" if timestamps_complete else "capture_frame_order_fallback"
    )
    if not segs:
        return result

    arrival = sorted(
        segs,
        key=lambda x: (
            x["timestamp"] if timestamps_complete else x["index"],
            x["index"],
        ),
    )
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
    processed_segments = []
    resource_limited = False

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

        late_new_bytes = new_bytes if max_end_seen is not None and start < max_end_seen else 0
        if resource_budget is not None and not resource_budget.try_interval_growth(
            flow_key, direction=direction_key, flow_generation=flow_generation,
            packet_index=segment["index"], interval_count=len(additions),
            out_of_order_bytes=late_new_bytes,
            sequence_range={"start": start, "end": end},
        ):
            resource_limited = True
            break

        for piece in additions:
            _insert_interval(accepted, starts, piece)
        processed_segments.append(segment)

        if late_new_bytes > 0:
            out_of_order.append(segment["index"])
        max_end_seen = end if max_end_seen is None else max(max_end_seen, end)

    if resource_limited:
        segs = processed_segments

    ordered_segments = []
    for segment in sorted(segs, key=lambda x: (rel(x["seq"])[0], x["index"])):
        offset, _ = rel(segment["seq"])
        ordered_segments.append({
            "packet_index": segment["index"],
            "offset": offset,
            "length": segment["length"],
            "flags": segment["flags"],
            "timestamp": segment["timestamp"] if segment["timestamp_available"] else None,
            "timestamp_available": segment["timestamp_available"],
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

    result["issues"] = [finding["code"] for finding in findings]
    result["findings"] = findings
    return result


def analyze_streams(
    items, *, mode: str = "full", interval_index: str = "list",
    resource_budget=None, flow_key: str = "", flow_generation: int = 1,
):
    """Analyze both TCP directions, preserving explicit resource-limit evidence."""
    if mode not in {"full", "diagnostics_only"}:
        raise ValueError("mode must be 'full' or 'diagnostics_only'")
    per_direction: dict[tuple, list] = {}
    isn_by_direction: dict[tuple, int | None] = {}
    observed_by_direction: dict[tuple, dict] = {}
    has_payload = False
    first_payload_packet = None

    # First pass records observed totals without retaining additional segment
    # objects. This lets the report distinguish observed from retained evidence.
    for packet, src, dst, meta in items:
        direction = (src[0], src[1])
        flags = set(meta.get("flags", []))
        if "SYN" in flags and "ACK" not in flags:
            isn_by_direction[direction] = int(meta["seq"])
        length = int(meta.get("payload_length", 0) or 0)
        if length > 0:
            if mode == "full":
                payload = getattr(packet, "payload_bytes", None)
                if payload is None:
                    hex_payload = getattr(packet, "payload_hex", "") or ""
                    payload = bytes.fromhex(hex_payload.replace(" ", ""))
                # Preserve the previous Full-mode contract: a packet whose
                # captured payload bytes are unavailable does not create a
                # reconstructed stream segment merely because the wire header
                # advertises a payload length (e.g. snaplen truncation).
                if not payload:
                    continue
                observed_payload_bytes = len(payload)
            else:
                # Diagnostics-only uses the decoded sequence-space payload
                # length without retaining or reading any payload bytes.
                observed_payload_bytes = length
            has_payload = True
            first_payload_packet = packet.index if first_payload_packet is None else min(first_payload_packet, packet.index)
            stats = observed_by_direction.setdefault(direction, {"segments": 0, "payload_bytes": 0})
            stats["segments"] += 1
            stats["payload_bytes"] += observed_payload_bytes

    admitted = True
    if resource_budget is not None and has_payload:
        admitted = resource_budget.admit_flow(
            flow_key, flow_generation=flow_generation,
            packet_index=first_payload_packet or 1,
        )

    blocked = not admitted
    for packet, src, dst, meta in items:
        direction = (src[0], src[1])
        length = int(meta.get("payload_length", 0) or 0)
        if length <= 0 or blocked:
            continue
        payload = getattr(packet, "payload_bytes", None)
        if payload is None:
            hex_payload = getattr(packet, "payload_hex", "") or ""
            payload = bytes.fromhex(hex_payload.replace(" ", ""))
        if mode == "full" and not payload:
            continue
        payload_length = len(payload) if mode == "full" else 0
        if resource_budget is not None and not resource_budget.try_segment(
            flow_key, direction="both", flow_generation=flow_generation,
            packet_index=packet.index, payload_bytes=payload_length,
        ):
            blocked = True
            continue
        segment = {
            "seq": int(meta["seq"]), "index": packet.index,
            "flags": list(meta.get("flags", [])),
            "timestamp": packet.timestamp,
            "timestamp_available": bool(getattr(packet, "timestamp_available", True)),
        }
        if mode == "diagnostics_only":
            segment["length"] = length
        else:
            segment["data"] = bytes(payload)
        per_direction.setdefault(direction, []).append(segment)

    directions: dict[str, Any] = {}
    all_findings = []
    flow_events = (
        resource_budget.events_for_flow(flow_key)
        if resource_budget is not None and has_payload else []
    )
    for direction, observed in observed_by_direction.items():
        key = f"{direction[0]}:{direction[1]}"
        segs = per_direction.get(direction, [])
        if mode == "diagnostics_only":
            res = analyze_direction_diagnostics(
                key, segs, isn_by_direction.get(direction), interval_index=interval_index,
                resource_budget=resource_budget, flow_key=flow_key,
                flow_generation=flow_generation,
            )
        else:
            res = analyze_direction(
                key, segs, isn_by_direction.get(direction), interval_index=interval_index,
                resource_budget=resource_budget, flow_key=flow_key,
                flow_generation=flow_generation,
            )

        direction_events = [
            event for event in flow_events
            if event.get("direction") in {key, "both"}
            or event.get("dimension") in {"intervals", "out_of_order_bytes"}
        ]
        # An interval limit can be discovered while this direction is analyzed.
        if resource_budget is not None and not direction_events:
            direction_events = [
                event for event in resource_budget.events_for_flow(flow_key)
                if event.get("direction") in {key, "both"}
                or event.get("dimension") in {"intervals", "out_of_order_bytes"}
            ]
        if direction_events:
            retained_segments = len(res.get("segments", []))
            retained_payload = sum(int(x.get("length", 0)) for x in res.get("segments", []))
            res["segments_observed"] = int(observed["segments"])
            res["payload_bytes_received"] = int(observed["payload_bytes"])
            res["segments_retained"] = retained_segments
            res["payload_bytes_retained"] = retained_payload if mode == "full" else 0
            res["status"] = "incomplete_resource_limit"
            res["reassembly_status"] = "incomplete_resource_limit"
            res["reconstruction_complete"] = False
            res["coverage_is_complete"] = False
            res["resource_limit_events"] = direction_events
            res["coverage_ratio"] = None
            if mode == "full":
                res["hash_scope"] = "contiguous_prefix_before_resource_limit"
            res["issues"] = list(dict.fromkeys(
                list(res.get("issues", [])) + ["TCP_STREAM_RESOURCE_LIMIT"]
            ))
        directions[key] = res
        all_findings.extend(res.get("findings", []))

    if resource_budget is not None and has_payload:
        flow_events = resource_budget.events_for_flow(flow_key)

    if mode == "diagnostics_only":
        summary = {
            "mode": mode,
            "directions_analyzed": len(directions),
            "bytes_received": sum(d["payload_bytes_received"] for d in directions.values()),
            "unique_bytes": sum(d["unique_bytes"] for d in directions.values()),
            "retransmitted_bytes": None,
            "overlapping_bytes": sum(d["overlapping_bytes"] for d in directions.values()),
            "identical_overlap_bytes": None,
            "conflicting_bytes": None,
            "gap_regions": sum(d["gap_regions_total"] for d in directions.values()),
            "gap_bytes": sum(d["gap_bytes_total"] for d in directions.values()),
            "has_gap": any(d["gap_regions_total"] for d in directions.values()),
            "has_conflict": None,
            "overlap_content_status": "not_checked",
        }
    else:
        summary = {
            "directions_analyzed": len(directions),
            "bytes_received": sum(d["payload_bytes_received"] for d in directions.values()),
            "unique_bytes": sum(d["unique_bytes"] for d in directions.values()),
            "retransmitted_bytes": sum(d["retransmitted_bytes"] for d in directions.values()),
            "overlapping_bytes": sum(d["overlapping_bytes"] for d in directions.values()),
            "identical_overlap_bytes": sum(d["identical_overlap_bytes"] for d in directions.values()),
            "conflicting_bytes": sum(d["conflicting_bytes"] for d in directions.values()),
            "gap_regions": sum(d["gap_regions_total"] for d in directions.values()),
            "gap_bytes": sum(d["gap_bytes_total"] for d in directions.values()),
            "has_gap": any(d["gap_regions_total"] for d in directions.values()),
            "has_conflict": any(d["conflicting_bytes"] for d in directions.values()),
        }
    if flow_events:
        summary["status"] = "incomplete_resource_limit"
        summary["resource_limit_count"] = len(flow_events)
        summary["resource_limit_events"] = flow_events
    return {
        "directions": directions, "findings": all_findings, "summary": summary,
        "resource_limit_events": flow_events,
    }
