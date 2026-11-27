"""TCP 双向流重组（阶段一）：序列空间 → 连续字节流 + 缺口 / 重叠 / 重传标记。

设计要点
--------
1. 序列号一律按 mod 2^32 比较（RFC 9293 §3.4 / RFC 1982），跨回绕点不误判。
2. 能拿到本方向初始 SYN 时，基准为 ISN+1（SYN 占用 1 个序号），**首个数据字节偏移为 0**；
   拿不到 SYN 时基准退化为"最早到达的数据段"，并显式标注 base_unknown。
3. 重组输出是**连续片段列表**（reassembled），缺口用 gaps 单独列出，
   绝不把两段不连续的数据拼成一条假流。
4. 重叠字节分两类：内容一致（重传/重复）→ 提示；内容不一致（冲突）→ 错误。
5. 每个派生结论都带 evidence（判定依据）与 standard（规范条款），并可双语呈现。
"""
from __future__ import annotations

import hashlib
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
        "recommendation": recommendation, "packet_indices": list(packet_indices),
        "evidence": list(evidence or []),
    })


def _merge_intervals(intervals):
    """把 (start, end) 合并为不重叠的连续区间列表。"""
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


def analyze_direction(direction_key: str, segments: list[dict], isn: int | None):
    """重建一个方向的字节流。

    segments: [{"seq", "data"(bytes), "index", "flags"(list), "timestamp"}]
    isn:      本方向初始序列号；None 表示抓包未包含该方向 SYN
    """
    segs = [s for s in segments if s.get("data")]
    result: dict[str, Any] = {
        "endpoint": direction_key,
        "isn_known": isn is not None,
        "isn": isn,
        "base_unknown": isn is None,
        "segments_observed": len(segs),
        "payload_bytes_received": sum(len(s["data"]) for s in segs),
        "unique_bytes": 0,
        "retransmitted_bytes": 0,
        "overlapping_bytes": 0,
        "conflicting_bytes": 0,
        "expected_span": 0,
        "coverage_ratio": None,
        "first_offset": None,
        "last_offset": None,
        "segments": [],
        "gaps": [],
        "overlaps": [],
        "reassembled": [],
        "stream_preview_hex": "",
        "stream_sha256": "",
        "preview_bytes": 0,
        "out_of_order_packets": [],
        "issues": [],
        "findings": [],
    }
    if not segs:
        return result

    arrival = sorted(segs, key=lambda s: (s.get("timestamp", 0.0), s["index"]))
    if isn is not None:
        base = (isn + 1) % SEQ_MOD
    else:
        base = int(arrival[0]["seq"]) % SEQ_MOD

    def rel(seq: int) -> int:
        return (int(seq) - base) % SEQ_MOD

    # 以到达顺序计算"是否乱序"：某段起点低于此前已见到的最大终点即为迟到/乱序。
    # 纯重复（完全落在已见范围内）属于重传，不计为乱序。
    max_end_seen = None
    out_of_order = []
    for s in arrival:
        start = rel(s["seq"])
        end = start + len(s["data"])
        if max_end_seen is not None and start < max_end_seen and end > max_end_seen:
            out_of_order.append(s["index"])
        max_end_seen = end if max_end_seen is None else max(max_end_seen, end)
    result["out_of_order_packets"] = out_of_order

    ordered = sorted(segs, key=lambda s: (rel(s["seq"]), s["index"]))
    for s in ordered:
        start = rel(s["seq"])
        result["segments"].append({
            "packet_index": s["index"], "offset": start, "length": len(s["data"]),
            "flags": list(s.get("flags") or []), "timestamp": s.get("timestamp"),
            "sha256": hashlib.sha256(s["data"]).hexdigest(),
        })

    intervals = [(rel(s["seq"]), rel(s["seq"]) + len(s["data"])) for s in ordered]
    covered = _merge_intervals(intervals)
    unique_bytes = sum(e - s for s, e in covered)

    overlaps = []
    conflicting_bytes = 0
    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            a, b = ordered[i], ordered[j]
            a_start, a_end = rel(a["seq"]), rel(a["seq"]) + len(a["data"])
            b_start, b_end = rel(b["seq"]), rel(b["seq"]) + len(b["data"])
            lo, hi = max(a_start, b_start), min(a_end, b_end)
            if hi <= lo:
                continue
            chunk_a = a["data"][lo - a_start:lo - a_start + (hi - lo)]
            chunk_b = b["data"][lo - b_start:lo - b_start + (hi - lo)]
            conflicting = chunk_a != chunk_b
            if conflicting:
                conflicting_bytes += hi - lo
            overlaps.append({
                "start": lo, "end": hi, "bytes": hi - lo, "conflicting": conflicting,
                "packet_indices": [a["index"], b["index"]],
                "first_packet": a["index"], "second_packet": b["index"],
            })

    gaps = []
    for i in range(len(covered) - 1):
        start, end = covered[i][1], covered[i + 1][0]
        if end > start:
            gaps.append({"start": start, "end": end, "bytes": end - start,
                         "kind": "capture_or_loss_gap"})

    result["unique_bytes"] = unique_bytes
    result["overlapping_bytes"] = sum(o["bytes"] for o in overlaps)
    result["retransmitted_bytes"] = max(0, result["payload_bytes_received"] - unique_bytes)
    result["conflicting_bytes"] = conflicting_bytes
    result["expected_span"] = covered[-1][1] - covered[0][0] if covered else 0
    result["first_offset"] = covered[0][0] if covered else None
    result["last_offset"] = covered[-1][1] if covered else None
    result["coverage_ratio"] = round(unique_bytes / result["expected_span"], 6) if result["expected_span"] else None
    result["gaps"] = gaps[:MAX_GAP_REPORT]
    result["gaps_truncated"] = max(0, len(gaps) - MAX_GAP_REPORT)
    result["overlaps"] = overlaps[:MAX_OVERLAP_REPORT]
    result["overlaps_truncated"] = max(0, len(overlaps) - MAX_OVERLAP_REPORT)

    # --- 重建连续片段：只拼真正相邻的部分，缺口处断开，重传字节不重复计入 ---
    chunks = []
    cursor = None
    for s in ordered:
        start = rel(s["seq"])
        end = start + len(s["data"])
        if cursor is not None and start < cursor:
            # 与已重建内容重叠：只接收新增尾部，重叠部分以先到的字节为准
            if end > cursor:
                skip = cursor - start
                chunks[-1]["length"] += end - cursor
                chunks[-1]["bytes"] += s["data"][skip:]
                chunks[-1]["packet_indices"].append(s["index"])
                cursor = end
            else:
                chunks[-1]["packet_indices"].append(s["index"])
            continue
        if chunks and chunks[-1]["offset"] + chunks[-1]["length"] == start:
            chunks[-1]["length"] += len(s["data"])
            chunks[-1]["bytes"] += s["data"]
            chunks[-1]["packet_indices"].append(s["index"])
        else:
            chunks.append({"offset": start, "length": len(s["data"]), "bytes": s["data"],
                           "packet_indices": [s["index"]]})
        cursor = end
    for c in chunks:
        c["sha256"] = hashlib.sha256(c["bytes"]).hexdigest()
        c["byte_count"] = len(c["bytes"])
    result["reassembled"] = [
        {k: v for k, v in c.items() if k != "bytes"} for c in chunks
    ]

    # 连续前缀预览（缺口处断开，只展示第一段连续流）
    prefix = b""
    if chunks:
        first = chunks[0]
        if first["offset"] == 0:
            prefix = first["bytes"]
        else:
            # 无 SYN 基准时首段基准为 0；若有 SYN 且首段偏移 >0，说明握手后有缺口
            prefix = b""
    result["stream_preview_hex"] = prefix[:MAX_PREVIEW_BYTES].hex()
    result["preview_bytes"] = len(prefix[:MAX_PREVIEW_BYTES])
    result["stream_sha256"] = hashlib.sha256(prefix).hexdigest()
    result["contiguous_prefix_bytes"] = len(prefix)

    # --- 派生诊断 ---
    findings = []
    if result["base_unknown"]:
        findings.append(_finding(
            "info", "TCP_STREAM_BASE_UNKNOWN",
            "Stream offsets are relative to the first observed data segment",
            "No initial SYN was captured for this direction, so stream offsets are relative to the first observed data "
            "byte instead of the ISN. Absolute stream positions cannot be stated, and any gap before that first segment "
            "is unknowable from this capture.",
            "Capture the connection from the SYN, or correlate with another observation point that contains the "
            "handshake, before quoting absolute stream offsets to the user.",
            [], evidence=["No SYN segment observed for this direction in this connection generation"]))
    for gap in result["gaps"]:
        findings.append(_finding(
            "warning", "TCP_STREAM_GAP",
            "Sequence space gap in the reassembled stream",
            f"Bytes {gap['start']}..{gap['end'] - 1} ({gap['bytes']} bytes) are missing from the reconstructed "
            f"{direction_key} stream. Either the capture missed them, or they were lost in the network.",
            "Treat any statement about the application data of this stream as incomplete. If the missing range covers a "
            "request or response boundary, the transaction cannot be reconstructed; correlate a second observation point "
            "or re-capture with a wider snaplen before drawing conclusions.",
            [], evidence=[f"Gap between covered intervals {gap['start']}..{gap['end']}"]))
    conflicting = [o for o in overlaps if o["conflicting"]]
    if conflicting:
        findings.append(_finding(
            "error", "TCP_STREAM_OVERLAP_CONFLICT",
            "Overlapping segments carry different bytes",
            f"{len(conflicting)} overlapping region(s) totalling {conflicting_bytes} bytes hold different content in "
            f"different segments of the {direction_key} stream. A correct TCP stack never delivers different bytes for "
            "the same sequence range, so this indicates corruption, an off-path modification, or a broken middlebox.",
            "Investigate the path between the observation points: check for TCP checksum offload on the capture host, "
            "verify that no device rewrites payloads, and re-capture with checksum offload disabled to confirm.",
            [i for o in conflicting for i in o["packet_indices"]],
            evidence=["Byte-level mismatch between overlapping segments"]))
    duplicate = [o for o in overlaps if not o["conflicting"]]
    if duplicate and result["retransmitted_bytes"]:
        findings.append(_finding(
            "info", "TCP_STREAM_RETRANSMITTED",
            "Retransmitted or duplicated bytes in the stream",
            f"{result['retransmitted_bytes']} byte(s) were delivered more than once on the {direction_key} stream "
            f"({len(duplicate)} overlapping region(s), identical content). This is normal TCP retransmission behaviour.",
            "No action required unless retransmissions are frequent relative to the connection lifetime; that pattern "
            "usually indicates loss on the path rather than a sender defect.",
            [i for o in duplicate for i in o["packet_indices"]],
            evidence=[f"{result['retransmitted_bytes']} bytes re-delivered with identical content"]))
    if out_of_order:
        findings.append(_finding(
            "info", "TCP_STREAM_OUT_OF_ORDER",
            "Segments arrived out of order",
            f"{len(out_of_order)} segment(s) on the {direction_key} stream were captured with a sequence offset lower than "
            "a previously seen segment, i.e. they arrived late.",
            "Normal on paths with reordering. Combined with retransmissions it can also be a symptom of a saturating "
            "link; check the interface counters on the path before attributing it to the application.",
            out_of_order, evidence=["Segment sequence offset lower than an earlier segment"]))

    result["issues"] = [f["code"] for f in findings]
    result["findings"] = findings
    return result


def analyze_streams(items):
    """items: [(packet, src, dst, meta)]，同一个连接代际。

    返回 {"directions": {...}, "findings": [...], "summary": {...}}
    """
    per_direction: dict[tuple, list] = {}
    isn_by_direction: dict[tuple, int | None] = {}
    for packet, src, dst, meta in items:
        direction = (src[0], src[1])
        flags = set(meta.get("flags", []))
        if "SYN" in flags and "ACK" not in flags:
            isn_by_direction[direction] = int(meta["seq"])
        payload = getattr(packet, "payload_bytes", None)
        if payload is None:
            hex_payload = getattr(packet, "payload_hex", "") or ""
            payload = bytes.fromhex(hex_payload.replace(" ", ""))
        if payload:
            per_direction.setdefault(direction, [])
            per_direction[direction].append({
                "seq": int(meta["seq"]), "data": payload, "index": packet.index,
                "flags": list(meta.get("flags", [])), "timestamp": packet.timestamp,
            })

    directions: dict[str, Any] = {}
    all_findings = []
    for direction, segs in per_direction.items():
        key = f"{direction[0]}:{direction[1]}"
        res = analyze_direction(key, segs, isn_by_direction.get(direction))
        directions[key] = res
        all_findings.extend(res.get("findings", []))

    summary = {
        "directions_analyzed": len(directions),
        "bytes_received": sum(d["payload_bytes_received"] for d in directions.values()),
        "unique_bytes": sum(d["unique_bytes"] for d in directions.values()),
        "retransmitted_bytes": sum(d["retransmitted_bytes"] for d in directions.values()),
        "gap_bytes": sum(g["bytes"] for d in directions.values() for g in d["gaps"]),
        "conflicting_bytes": sum(d["conflicting_bytes"] for d in directions.values()),
        "has_gap": any(d["gaps"] for d in directions.values()),
        "has_conflict": any(o["conflicting"] for d in directions.values() for o in d["overlaps"]),
    }
    return {"directions": directions, "findings": all_findings, "summary": summary}
