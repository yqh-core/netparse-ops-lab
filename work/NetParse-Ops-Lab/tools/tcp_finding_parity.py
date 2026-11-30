#!/usr/bin/env python3
"""TCP finding-level parity: NetParse vs TShark on the same capture.

Why this exists
---------------
The scale POC proved ingestion parity (packet / TCP / session counts).  It did
not prove that the *TCP findings* agree.  This tool compares both engines on
the same capture, class by class, and separates three different kinds of
difference:

  hard   - both engines must agree (connection set, packet counts, payload
           bytes, RST/FIN events, zero-window events).  A difference here is a
           defect in one of the engines.
  soft   - both engines use their own decision rules, so a delta is expected.
           Each class carries the exact rule of each engine so the delta can
           be attributed instead of hand-waved.
  blind  - a capability NetParse cannot have for this capture (for example
           sequence-space gaps in a mid-capture flow where the initial
           sequence number was never observed).  These are not disagreements;
           they are the limit of what the capture can prove.

The NetParse side reuses the production pipeline (read_capture -> decode_packet
-> analyze_sessions).  The TShark side is a single streaming pass, so the tool
stays usable on large captures.

Usage
-----
    python tools/tcp_finding_parity.py --pcap samples/tcp_ops_lab.pcap
    python tools/tcp_finding_parity.py --pcap x.pcap --json out.json
    python tools/tcp_finding_parity.py --pcap x.pcap --fail-on-hard-mismatch
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TSHARK_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "tcp.stream",
    "ip.src",
    "tcp.srcport",
    "ip.dst",
    "tcp.dstport",
    "tcp.len",
    "tcp.flags",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.window_size_value",
    "tcp.options.sack.count",
    "tcp.options.sack_le",
    "tcp.options.sack_re",
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.out_of_order",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.window_update",
    "tcp.analysis.zero_window",
    "tcp.analysis.zero_window_probe",
    "tcp.analysis.lost_segment",
    "tcp.analysis.keep_alive",
]

# Findings whose count both engines must reproduce exactly.
HARD_CLASSES = ("packets", "payload_bytes", "rst_events", "fin_events", "zero_window_events")

# Findings produced by engine-specific rules; a delta is attributed, not failed.
SOFT_CLASSES = (
    "retransmissions",
    "fast_retransmissions",
    "duplicate_acks",
    "out_of_order",
    "gap_evidence",
    "keepalives",
)

SOFT_REASON = {
    "retransmissions": (
        "TShark classifies a retransmission with its own reassembly engine and splits it into "
        "fast/spurious; NetParse counts segments that overlap already-observed sequence space "
        "(first arrival wins). Same bytes, different taxonomy."
    ),
    "fast_retransmissions": (
        "Fast retransmit requires three duplicate ACKs plus an RTT model. NetParse only raises the "
        "candidate after three qualifying duplicate ACKs; TShark applies its own reordering window."
    ),
    "duplicate_acks": (
        "Attribution is not yet proven. RFC 5681 §2's base definition requires outstanding data, "
        "a pure ACK, SYN/FIN off, the greatest cumulative ACK, and an unchanged advertised window; "
        "new SACK information is an alternative signal. Wireshark documents the same unchanged-window "
        "or valid-SACK distinction and established-flow checks. NetParse previously added an extra "
        "SEG.SEQ-equality requirement that RFC 5681's base definition does not list. The report now "
        "preserves per-frame sequence, ACK, raw window, SACK and window-update evidence so the 78 "
        "observed deltas can be attributed rather than guessed."
    ),
    "out_of_order": (
        "TShark flags out-of-order relative to its reassembly window; NetParse flags a segment that "
        "arrives before the sequence space it belongs to. Overlapping-but-in-order segments are "
        "classified differently by the two engines."
    ),
    "gap_evidence": (
        "TShark infers loss (tcp.analysis.lost_segment) from ACK/SACK arithmetic; NetParse reports "
        "sequence-space gap candidates from its own analysis. Inference and observation are not the "
        "same quantity."
    ),
    "keepalives": (
        "NetParse exposes a keep-alive candidate only for a zero-payload ACK at SND.NXT-1 with a "
        "matching response; TShark recognises the keep-alive pattern directly."
    ),
}

# NetParse-only metrics with no TShark counterpart in this field set.
NETPARSE_ONLY = {
    "gap_regions": "byte gaps confirmed in the reconstructed stream",
    "gap_bytes": "bytes missing from the reconstructed stream",
    "retransmitted_bytes": "payload bytes delivered more than once",
}


def _find_tshark() -> str:
    try:
        from netparse.engines.tshark import find_executable
        exe = find_executable()
        if exe:
            return exe
    except Exception:
        pass
    exe = shutil.which("tshark")
    if not exe:
        raise RuntimeError("TShark is not installed or not on PATH")
    return exe


def _endpoint(ip: str, port: str) -> str:
    return "%s:%s" % (ip, port)


def _canonical(a: str, b: str) -> str:
    lo, hi = sorted([a, b])
    return "%s|%s" % (lo, hi)


# --------------------------------------------------------------------------
# TShark side (single streaming pass)
# --------------------------------------------------------------------------
def tshark_facts(pcap: Path, timeout: int = 900) -> dict:
    """Collect TShark TCP facts with bounded Python memory.

    TShark output is spooled to temporary disk and parsed line-by-line. This
    avoids capture_output=True retaining the complete text in RAM. The timeout
    bounds a hung subprocess; TemporaryFile closes on every exit path.
    """
    if timeout <= 0:
        raise ValueError("timeout must be a positive number of seconds")
    exe = _find_tshark()
    cmd = [exe, "-n", "-r", str(pcap), "-T", "fields",
           "-E", "occurrence=a", "-E", "aggregator=,"]
    for field in TSHARK_FIELDS:
        cmd += ["-e", field]

    streams = {}
    with tempfile.TemporaryFile(mode="w+b") as stdout_file, tempfile.TemporaryFile(mode="w+b") as stderr_file:
        try:
            proc = subprocess.run(cmd, stdout=stdout_file, stderr=stderr_file,
                                  timeout=timeout, check=False)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("TShark analysis exceeded %d seconds" % timeout) from exc
        if proc.returncode:
            stderr_file.seek(0)
            stderr = stderr_file.read().decode("utf-8", errors="replace")
            raise RuntimeError("tshark failed: %s" % stderr[-800:])

        stdout_file.seek(0)
        for raw_line in stdout_file:
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < len(TSHARK_FIELDS):
                parts += [""] * (len(TSHARK_FIELDS) - len(parts))
            row = dict(zip(TSHARK_FIELDS, parts))
            if not row["tcp.stream"]:
                continue
            stream = streams.setdefault(row["tcp.stream"], {
                "stream_index": int(row["tcp.stream"]),
                "packets": 0,
                "payload_bytes": 0,
                "rst_events": 0,
                "fin_events": 0,
                "zero_window_events": 0,
                "retransmissions": 0,
                "fast_retransmissions": 0,
                "spurious_retransmissions": 0,
                "duplicate_acks": 0,
                "duplicate_ack_observations": [],
                "window_update_observations": [],
                "out_of_order": 0,
                "gap_evidence": 0,
                "keepalives": 0,
                "isn": "",
                "flow": None,
            })
            stream["packets"] += 1
            try:
                length = int(row["tcp.len"] or 0)
            except ValueError:
                length = 0
            stream["payload_bytes"] += length

            try:
                flags = int(row["tcp.flags"] or "0", 16)
            except ValueError:
                flags = 0
            if flags & 0x004:
                stream["rst_events"] += 1
            if flags & 0x001:
                stream["fin_events"] += 1
            if row["tcp.analysis.zero_window"]:
                stream["zero_window_events"] += 1
            if row["tcp.analysis.retransmission"] or row["tcp.analysis.fast_retransmission"]:
                stream["retransmissions"] += 1
            if row["tcp.analysis.fast_retransmission"]:
                stream["fast_retransmissions"] += 1
            if row["tcp.analysis.spurious_retransmission"]:
                stream["spurious_retransmissions"] += 1
            if row["tcp.analysis.duplicate_ack"]:
                stream["duplicate_acks"] += 1
                stream["duplicate_ack_observations"].append({
                    "frame": row["frame.number"],
                    "timestamp": row["frame.time_epoch"],
                    "seq_raw": row["tcp.seq_raw"],
                    "ack_raw": row["tcp.ack_raw"],
                    "window_raw": row["tcp.window_size_value"],
                    "sack_count": row["tcp.options.sack.count"],
                    "sack_left_edges": row["tcp.options.sack_le"],
                    "sack_right_edges": row["tcp.options.sack_re"],
                    "window_update": bool(row["tcp.analysis.window_update"]),
                    "payload_length": length,
                    "tcp_flags": row["tcp.flags"],
                })
            if row["tcp.analysis.window_update"]:
                stream["window_update_observations"].append({
                    "frame": row["frame.number"],
                    "timestamp": row["frame.time_epoch"],
                    "seq_raw": row["tcp.seq_raw"],
                    "ack_raw": row["tcp.ack_raw"],
                    "window_raw": row["tcp.window_size_value"],
                })
            if row["tcp.analysis.out_of_order"]:
                stream["out_of_order"] += 1
            if row["tcp.analysis.lost_segment"]:
                stream["gap_evidence"] += 1
            if row["tcp.analysis.keep_alive"]:
                stream["keepalives"] += 1

            src = _endpoint(row["ip.src"], row["tcp.srcport"])
            dst = _endpoint(row["ip.dst"], row["tcp.dstport"])
            if stream["flow"] is None:
                stream["flow"] = _canonical(src, dst)
            if flags & 0x002 and not stream["isn"]:
                stream["isn"] = row["tcp.seq_raw"] or ""
    return {"streams": list(streams.values()), "tshark_version": _version(exe)}

def _version(exe: str) -> str:
    proc = subprocess.run([exe, "--version"], capture_output=True, text=True)
    return proc.stdout.splitlines()[0] if proc.stdout else "unknown"


# --------------------------------------------------------------------------
# NetParse side (production pipeline)
# --------------------------------------------------------------------------
def netparse_facts(pcap: Path, ack_decision_frames: set[int] | None = None) -> dict:
    from netparse.pcap import read_capture
    from netparse.decoder import decode_packet
    from netparse.sessions import analyze_sessions

    capture = read_capture(pcap.read_bytes())
    parsed = [decode_packet(packet) for packet in capture]
    sessions = analyze_sessions(parsed, include_ack_decisions=ack_decision_frames or False)
    packets_by_index = {int(packet.index): packet for packet in parsed}

    facts = []
    for session in sessions:
        summary = (session.get("stream_analysis") or {}).get("summary") or {}
        endpoint_a = "%s:%s" % (session["endpoint_a"]["ip"], session["endpoint_a"]["port"])
        endpoint_b = "%s:%s" % (session["endpoint_b"]["ip"], session["endpoint_b"]["port"])
        fingerprint = session.get("connection_fingerprint") or ""
        isn = fingerprint.split("isn=")[-1] if "isn=" in fingerprint else ""
        directions = {}
        for sender, counters in (session.get("directional_counters") or {}).items():
            directions[sender] = {"packets": counters.get("packets", 0),
                                  "payload_bytes": counters.get("payload_bytes", 0)}
        finding_codes = [f.get("code") for f in (session.get("findings") or [])]
        duplicate_ack_observations = []
        for event in (session.get("duplicate_ack_events") or []):
            packet = packets_by_index.get(int(event.get("packet", -1)))
            meta = (packet.tcp or {}) if packet is not None else {}
            duplicate_ack_observations.append({
                "frame": event.get("packet"),
                "timestamp": getattr(packet, "timestamp", None) if packet is not None else None,
                "seq_raw": meta.get("seq"),
                "ack_raw": meta.get("ack", event.get("ack")),
                "window_raw": meta.get("window_raw"),
                "payload_length": meta.get("payload_length"),
                "duplicate_count": event.get("duplicate_count"),
                "duplicate_reason": event.get("duplicate_reason"),
                "sack_blocks": event.get("sack_blocks", []),
            })
        gap_regions = 0
        gap_bytes = 0
        base_unknown = False
        for direction in ((session.get("stream_analysis") or {}).get("directions") or {}).values():
            gap_regions += int(direction.get("gap_regions_total") or 0)
            gap_bytes += int(direction.get("gap_bytes_total") or 0)
            base_unknown = base_unknown or bool(direction.get("base_unknown"))
        facts.append({
            "session_id": session.get("id"),
            "flow": _canonical(endpoint_a, endpoint_b),
            "isn": isn,
            "connection_generation": session.get("connection_generation"),
            "packets": session.get("packets", 0),
            "payload_bytes": sum(d["payload_bytes"] for d in directions.values()),
            "rst_events": len(session.get("reset_events") or []),
            "fin_events": len(session.get("fin_events") or []),
            "zero_window_events": len(session.get("zero_window_events") or []),
            "retransmissions": len(session.get("retransmission_candidates") or []),
            "fast_retransmissions": len(session.get("fast_retransmit_candidates") or []),
            "duplicate_acks": len(session.get("duplicate_ack_events") or []),
            "duplicate_ack_observations": duplicate_ack_observations,
            "duplicate_ack_decisions": session.get("duplicate_ack_decisions") or [],
            "out_of_order": finding_codes.count("TCP_STREAM_OUT_OF_ORDER"),
            "gap_evidence": finding_codes.count("TCP_SEQUENCE_GAP_CANDIDATE"),
            "keepalives": len(session.get("keepalive_candidates") or []),
            "gap_regions": gap_regions,
            "gap_bytes": gap_bytes,
            "retransmitted_bytes": summary.get("retransmitted_bytes", 0),
            "stream_base_known": not base_unknown,
            "handshake": session.get("handshake"),
            "issues": session.get("issues") or [],
            "finding_codes": sorted(set(finding_codes)),
            "directions": directions,
        })
    return {"sessions": facts}


# --------------------------------------------------------------------------
# comparison
# --------------------------------------------------------------------------
def _frame_number(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def attribute_duplicate_ack_frames(netparse_decisions, tshark_observations,
                                     netparse_duplicate_observations=None):
    """Join duplicate-ACK frames while keeping verbose state evidence opt-in.

    NetParse's already-existing duplicate-ACK event list is sufficient to
    classify its own positive frames. Full state-machine decisions are needed
    only for TShark-marked frames and are requested selectively by frame ID.
    """
    netparse_by_frame = {}
    for decision in netparse_decisions or []:
        frame = _frame_number(decision.get("packet", decision.get("frame")))
        if frame is not None:
            netparse_by_frame[frame] = decision

    netparse_duplicate_by_frame = {}
    for observation in netparse_duplicate_observations or []:
        frame = _frame_number(observation.get("frame", observation.get("packet")))
        if frame is not None:
            netparse_duplicate_by_frame[frame] = observation

    tshark_frames = set()
    tshark_only = []
    both = []
    unattributed = []
    for observation in tshark_observations or []:
        frame = _frame_number(observation.get("frame"))
        if frame is None:
            unattributed.append({
                "frame": observation.get("frame"),
                "classification": "UNATTRIBUTED",
                "reason": "TShark duplicate-ACK observation has no usable frame number",
                "tshark": observation,
            })
            continue
        tshark_frames.add(frame)
        decision = netparse_by_frame.get(frame)
        existing_event = netparse_duplicate_by_frame.get(frame)
        if decision is not None and decision.get("duplicate_ack"):
            both.append({
                "frame": frame,
                "classification": "BOTH_CLASSIFIED_DUPLICATE_ACK",
                "reason": decision.get("reason"),
                "tshark": observation,
                "netparse": decision,
            })
        elif existing_event is not None:
            # The selected full decision record may be absent if the capture
            # path did not decode this frame, but a NetParse event still proves
            # that NetParse classified the frame as duplicate ACK.
            both.append({
                "frame": frame,
                "classification": "BOTH_CLASSIFIED_DUPLICATE_ACK",
                "reason": existing_event.get("duplicate_reason"),
                "tshark": observation,
                "netparse_event": existing_event,
            })
        elif decision is not None:
            tshark_only.append({
                "frame": frame,
                "classification": "TSHARK_ONLY_NETPARSE_REJECTED",
                "reason": decision.get("reason") or "unknown_netparse_decision",
                "tshark": observation,
                "netparse": decision,
            })
        else:
            unattributed.append({
                "frame": frame,
                "classification": "UNATTRIBUTED",
                "reason": "No NetParse ACK decision record or duplicate-ACK event exists for this frame",
                "tshark": observation,
            })

    netparse_only = []
    for frame, event in sorted(netparse_duplicate_by_frame.items()):
        if frame not in tshark_frames:
            netparse_only.append({
                "frame": frame,
                "classification": "NETPARSE_ONLY_DUPLICATE_ACK",
                "reason": event.get("duplicate_reason"),
                "netparse": event,
            })

    return {
        "tshark_duplicate_frames": len(tshark_observations or []),
        "netparse_duplicate_frames": len(netparse_duplicate_by_frame),
        "both_classified_duplicate_ack": both,
        "tshark_only_netparse_rejected": tshark_only,
        "netparse_only_duplicate_ack": netparse_only,
        "unattributed": unattributed,
        "attributed_tshark_only_count": len(tshark_only),
        "unattributed_count": len(unattributed),
    }



def _key(flow: str, isn: str) -> str:
    return "%s|isn=%s" % (flow, isn or "")


def compare(netparse: dict, tshark: dict) -> dict:
    np_by_key = {_key(s["flow"], s["isn"]): s for s in netparse["sessions"]}
    ts_by_key = {_key(s["flow"], s.get("isn") or ""): s for s in tshark["streams"]}

    rows, hard_mismatches, soft_deltas, blind = [], [], [], []
    for key in sorted(set(np_by_key) | set(ts_by_key)):
        left = np_by_key.get(key)
        right = ts_by_key.get(key)
        if left is None or right is None:
            hard_mismatches.append({
                "connection": key,
                "class": "connection_present",
                "netparse": "present" if left else "missing",
                "tshark": "present" if right else "missing",
                "detail": "the two engines did not produce the same set of connections",
            })
            continue
        row = {
            "connection": key,
            "netparse_session": left.get("session_id"),
            "tshark_stream": right.get("stream_index"),
            "stream_base_known": left.get("stream_base_known", True),
            "hard": {},
            "soft": {},
            "duplicate_ack_evidence": {
                "netparse": left.get("duplicate_ack_observations", []),
                "tshark": right.get("duplicate_ack_observations", []),
            },
            "duplicate_ack_decisions": left.get("duplicate_ack_decisions", []),
            "duplicate_ack_frame_attribution": attribute_duplicate_ack_frames(
                left.get("duplicate_ack_decisions", []),
                right.get("duplicate_ack_observations", []),
                left.get("duplicate_ack_observations", []),
            ),
            "window_update_evidence": right.get("window_update_observations", []),
            "netparse_only": {},
        }
        for name in HARD_CLASSES:
            a, b = left.get(name, 0), right.get(name, 0)
            row["hard"][name] = {"netparse": a, "tshark": b, "equal": a == b}
            if a != b:
                hard_mismatches.append({
                    "connection": key, "class": name,
                    "netparse": a, "tshark": b,
                    "detail": "both engines must agree on this value",
                })
        for name in SOFT_CLASSES:
            a, b = left.get(name, 0), right.get(name, 0)
            row["soft"][name] = {"netparse": a, "tshark": b, "delta": b - a,
                                 "equal": a == b, "reason": SOFT_REASON.get(name, "")}
            if a == b:
                continue
            # A mid-capture flow has no observed initial sequence number, so
            # NetParse cannot compute sequence-space gaps at all.
            if name == "gap_evidence" and not left.get("stream_base_known", True):
                blind.append({
                    "connection": key,
                    "class": name,
                    "netparse": a,
                    "tshark": b,
                    "detail": "the initial sequence number was never observed, so NetParse "
                              "cannot compute sequence-space gaps for this flow",
                })
                continue
            delta = {"connection": key, "class": name,
                     "netparse": a, "tshark": b, "delta": b - a,
                     "reason": SOFT_REASON.get(name, "")}
            if name == "duplicate_acks":
                delta["frame_attribution"] = row["duplicate_ack_frame_attribution"]
            soft_deltas.append(delta)
        for name, meaning in NETPARSE_ONLY.items():
            row["netparse_only"][name] = {"value": left.get(name, 0), "meaning": meaning}
        rows.append(row)

    return {
        "connections_compared": len(rows),
        "netparse_connections": len(netparse["sessions"]),
        "tshark_streams": len(tshark["streams"]),
        "hard_mismatch_count": len(hard_mismatches),
        "soft_delta_count": len(soft_deltas),
        "blind_count": len(blind),
        "hard_mismatches": hard_mismatches,
        "soft_deltas": soft_deltas,
        "blind_spots": blind,
        "rows": rows,
        "duplicate_ack_frame_attribution_summary": {
            "tshark_only_netparse_rejected": sum(
                row["duplicate_ack_frame_attribution"]["attributed_tshark_only_count"]
                for row in rows
            ),
            "unattributed": sum(
                row["duplicate_ack_frame_attribution"]["unattributed_count"]
                for row in rows
            ),
            "netparse_only": sum(
                len(row["duplicate_ack_frame_attribution"]["netparse_only_duplicate_ack"])
                for row in rows
            ),
        },
        "tshark_version": tshark.get("tshark_version"),
    }


def render(report: dict) -> str:
    lines = []
    lines.append("TCP finding parity: NetParse vs TShark")
    lines.append("  connections compared : %d (netparse=%d, tshark=%d)"
                 % (report["connections_compared"], report["netparse_connections"],
                    report["tshark_streams"]))
    lines.append("  hard mismatches      : %d" % report["hard_mismatch_count"])
    lines.append("  soft deltas          : %d" % report["soft_delta_count"])
    lines.append("  blind spots          : %d (capture cannot support the claim)" % report["blind_count"])
    if report["hard_mismatches"]:
        lines.append("")
        lines.append("HARD (must agree):")
        for item in report["hard_mismatches"][:40]:
            lines.append("  %-52s %-22s netparse=%-8s tshark=%s"
                         % (item["connection"][:52], item["class"],
                            item.get("netparse"), item.get("tshark")))
    if report["soft_deltas"]:
        lines.append("")
        lines.append("SOFT (rule-category deltas; frame-level attribution may remain open):")
        for item in report["soft_deltas"][:40]:
            lines.append("  %-52s %-20s netparse=%-6s tshark=%-6s delta=%s"
                         % (item["connection"][:52], item["class"],
                            item.get("netparse"), item.get("tshark"), item.get("delta")))
    if report.get("duplicate_ack_frame_attribution_summary"):
        summary = report["duplicate_ack_frame_attribution_summary"]
        lines.append("")
        lines.append("DUPLICATE-ACK FRAME ATTRIBUTION:")
        lines.append("  TShark-only / NetParse rejected: %d; unattributed: %d; NetParse-only: %d"
                     % (summary["tshark_only_netparse_rejected"], summary["unattributed"],
                        summary["netparse_only"]))
        shown = 0
        for row in report["rows"]:
            attribution = row.get("duplicate_ack_frame_attribution") or {}
            for item in attribution.get("tshark_only_netparse_rejected", []):
                if shown >= 40:
                    break
                lines.append("  frame=%s reason=%s connection=%s"
                             % (item.get("frame"), item.get("reason"), row["connection"][:52]))
                shown += 1
            if shown >= 40:
                break
    if report["blind_spots"]:
        lines.append("")
        lines.append("BLIND (not a disagreement, a limit of the capture):")
        for item in report["blind_spots"][:20]:
            lines.append("  %-52s %-16s netparse=%-4s tshark=%s"
                         % (item["connection"][:52], item["class"],
                            item.get("netparse"), item.get("tshark")))
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True, help="capture to compare")
    parser.add_argument("--json", type=Path, help="write the full report as JSON")
    parser.add_argument("--fail-on-hard-mismatch", action="store_true",
                        help="exit 1 when a hard class disagrees")
    parser.add_argument("--quiet", action="store_true", help="only print the summary")
    parser.add_argument("--tshark-timeout", type=int, default=900,
                        help="maximum TShark run time in seconds (default: 900)")
    args = parser.parse_args()

    if not args.pcap.is_file():
        parser.error("capture not found: %s" % args.pcap)

    # TShark identifies the duplicate-ACK frames first. Ask NetParse to
    # retain full state-machine evidence only for those frames plus its own
    # duplicate-ACK candidates; this keeps diagnostics bounded on large captures.
    tshark = tshark_facts(args.pcap, timeout=args.tshark_timeout)
    ack_decision_frames = {
        frame
        for stream in tshark["streams"]
        for observation in stream.get("duplicate_ack_observations", [])
        if (frame := _frame_number(observation.get("frame"))) is not None
    }
    netparse = netparse_facts(args.pcap, ack_decision_frames=ack_decision_frames)
    report = compare(netparse, tshark)
    report["capture"] = str(args.pcap)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    if not args.quiet:
        print(render(report))
    else:
        print("hard=%d soft=%d blind=%d connections=%d"
              % (report["hard_mismatch_count"], report["soft_delta_count"],
                 report["blind_count"], report["connections_compared"]))

    if args.fail_on_hard_mismatch and report["hard_mismatch_count"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
