from __future__ import annotations

from collections import Counter, defaultdict
from statistics import median
import math
import re
from typing import Any

from .protocols.sip import extract_sip_stream_messages, parse_sip_datagram
from .protocols.diameter import parse_diameter_messages
from .stream import analyze_direction
from .knowledge import enrich_communication_diagnostics


def _packet_application(packet) -> dict[str, Any] | None:
    value = getattr(packet, "application", None)
    return value if isinstance(value, dict) else None


def _packet_has_timestamp(packet) -> bool:
    return bool(getattr(packet, "timestamp_available", True))


def _event_order_timestamp(packet, frame_order_fallback: bool) -> float:
    return float(packet.index if frame_order_fallback else packet.timestamp)


def _suppress_untrusted_wallclock_outputs(value: Any) -> Any:
    """Keep frame-order correlations but never expose fallback indexes as wall time."""
    if isinstance(value, list):
        for item in value:
            _suppress_untrusted_wallclock_outputs(item)
        return value
    if not isinstance(value, dict):
        return value
    if "frame" in value and "timestamp" in value:
        wall = value.get("wall_timestamp")
        value["timestamp"] = (
            wall
            if value.get("timestamp_available", True) and wall is not None
            else None
        )
        value.pop("wall_timestamp", None)
    for key in (
        "started_at", "last_observed_at", "offer_timestamp", "answer_timestamp",
        "effective_from", "effective_until",
    ):
        if key in value:
            value[key] = None
    for item in value.values():
        _suppress_untrusted_wallclock_outputs(item)
    value.pop("wall_timestamp", None)
    return value


def _message_label(message: dict[str, Any]) -> str:
    if message.get("message_type") == "response":
        return f"SIP/{message.get('status_code')} {message.get('reason') or ''}".strip()
    return str(message.get("method") or "SIP request")


def _header_has_token(message: dict[str, Any], name: str, token: str) -> bool:
    value = (message.get("headers") or {}).get(name.lower())
    values = value if isinstance(value, list) else ([value] if value else [])
    tokens = {
        token_piece.strip().lower()
        for value_item in values
        for comma_item in str(value_item).split(",")
        for token_piece in comma_item.split()
        if token_piece.strip()
    }
    return token.lower() in tokens


def _sdp_media_direction_contract(
    offer_direction: str | None,
    answer_direction: str | None,
) -> dict[str, Any]:
    """Validate RFC 3264 directions and map permitted RTP sender-to-receiver directions."""
    valid = {"sendrecv", "sendonly", "recvonly", "inactive"}
    offer = str(offer_direction or "sendrecv").lower()
    answer = str(answer_direction or "sendrecv").lower()
    permitted_answers = {
        "sendonly": {"recvonly", "inactive"},
        "recvonly": {"sendonly", "inactive"},
        "sendrecv": {"sendrecv", "sendonly", "recvonly", "inactive"},
        "inactive": {"inactive"},
    }
    compatible = offer in valid and answer in permitted_answers.get(offer, set())
    directions: list[str] = []
    if compatible:
        if offer == "sendonly" and answer == "recvonly":
            directions = ["offerer_to_answerer"]
        elif offer == "recvonly" and answer == "sendonly":
            directions = ["answerer_to_offerer"]
        elif offer == "sendrecv":
            if answer in {"sendrecv", "recvonly"}:
                directions.append("offerer_to_answerer")
            if answer in {"sendrecv", "sendonly"}:
                directions.append("answerer_to_offerer")
    return {
        "compatible": compatible,
        "state": "valid" if compatible else "offer_answer_direction_mismatch",
        "offer_direction": offer,
        "answer_direction": answer,
        "rtp_allowed_directions": directions,
    }



def _sdp_rtp_port_endpoint_sets(
    section: dict[str, Any],
    rtp_endpoint: tuple[str, int] | None,
    rtcp_endpoint: tuple[str, int] | None,
) -> tuple[list[tuple[str, int]], list[tuple[str, int]], str, str | None]:
    """Resolve one SDP m-line into bounded RTP/RTCP endpoint pairs.

    RFC 8866's RTP multi-port form represents consecutive RTP/RTCP pairs.
    Only the even/odd default-pair form is expanded here. Explicit RTCP and
    rtcp-mux multi-port forms remain unknown until their session mapping is
    independently modeled.
    """
    port_count = section.get("port_count", 1)
    if not isinstance(port_count, int) or isinstance(port_count, bool) or port_count < 1:
        return [], [], "unknown", "invalid_port_count"
    if port_count == 1:
        return (
            [rtp_endpoint] if rtp_endpoint is not None else [],
            [rtcp_endpoint] if rtcp_endpoint is not None else [],
            "single_port",
            None,
        )
    if rtp_endpoint is None:
        return [], [], "unknown", "rtp_endpoint_unavailable"
    if section.get("connection_line_count", 1) != 1:
        return [], [], "unknown", "multiple_connection_lines_unresolved"
    connection = section.get("connection") or {}
    if connection.get("has_address_suffix"):
        return [], [], "unknown", "connection_address_suffix_unresolved"
    if section.get("rtcp_mux"):
        return [], [], "unknown", "rtcp_mux_multiport_unresolved"
    if section.get("rtcp_port_source") != "sdp-default-port-plus-one":
        return [], [], "unknown", "explicit_rtcp_multiport_unresolved"

    address, base_port = rtp_endpoint
    if base_port % 2:
        return [], [], "unknown", "multiport_base_rtp_port_not_even"
    last_rtcp_port = base_port + (2 * (port_count - 1)) + 1
    if last_rtcp_port > 65535:
        return [], [], "unknown", "multiport_port_range_overflow"

    rtp_endpoints = [(address, base_port + (2 * index)) for index in range(port_count)]
    rtcp_endpoints = [(address, base_port + (2 * index) + 1) for index in range(port_count)]
    return rtp_endpoints, rtcp_endpoints, "supported_rtp_rtcp_pairs", None


def _dialog_state(messages: list[dict[str, Any]]) -> str:
    """Return the furthest state supported by this Dialog's own transaction evidence."""
    requests = [m for m in messages if m.get("message_type") == "request"]
    responses = [m for m in messages if m.get("message_type") == "response"]
    methods = {m.get("method") for m in requests}

    invite_numbers = {
        (m.get("cseq") or {}).get("number")
        for m in requests if m.get("method") == "INVITE"
    }
    invite_transaction_keys = {
        ((m.get("cseq") or {}).get("number"), m.get("via_branch"), m.get("via_sent_by"))
        for m in requests if m.get("method") == "INVITE"
    }
    invite_successes = [
        m for m in responses
        if (m.get("cseq") or {}).get("method") == "INVITE"
        and (m.get("cseq") or {}).get("number") in invite_numbers
        and m.get("status_code") is not None and 200 <= m["status_code"] < 300
    ]
    successful_invite_numbers = {
        (m.get("cseq") or {}).get("number") for m in invite_successes
    }
    ack_numbers = {
        (m.get("cseq") or {}).get("number")
        for m in requests if m.get("method") == "ACK"
    }

    bye_request_keys = {
        ((m.get("cseq") or {}).get("number"), m.get("via_branch"), m.get("via_sent_by"))
        for m in requests if m.get("method") == "BYE"
    }
    bye_success = any(
        m.get("message_type") == "response"
        and (m.get("cseq") or {}).get("method") == "BYE"
        and (
            (m.get("cseq") or {}).get("number"),
            m.get("via_branch"), m.get("via_sent_by"),
        ) in bye_request_keys
        and m.get("status_code") is not None and 200 <= m["status_code"] < 300
        for m in responses
    )
    if "BYE" in methods:
        return "released_observed" if bye_success else "release_pending"

    cancel_request_keys = {
        ((m.get("cseq") or {}).get("number"), m.get("via_branch"), m.get("via_sent_by"))
        for m in requests if m.get("method") == "CANCEL"
    }
    accepted_cancel_keys = {
        (
            (m.get("cseq") or {}).get("number"),
            m.get("via_branch"), m.get("via_sent_by"),
        )
        for m in responses
        if (m.get("cseq") or {}).get("method") == "CANCEL"
        and m.get("status_code") is not None and 200 <= m["status_code"] < 300
    }.intersection(cancel_request_keys)
    cancel_accepted = bool(accepted_cancel_keys)
    invite_487 = any(
        (m.get("cseq") or {}).get("method") == "INVITE"
        and (
            (m.get("cseq") or {}).get("number"),
            m.get("via_branch"), m.get("via_sent_by"),
        ) in accepted_cancel_keys
        and m.get("status_code") == 487
        for m in responses
    )
    if cancel_accepted and invite_487:
        return "cancelled_observed"
    if cancel_accepted and not invite_487 and not invite_successes:
        return "cancel_accepted_invite_outcome_pending"

    if invite_successes:
        if successful_invite_numbers.intersection(ack_numbers):
            return "established_observed"
        return "invite_2xx_ack_pending"

    invite_failures = [
        m for m in responses
        if (m.get("cseq") or {}).get("method") == "INVITE"
        and (m.get("cseq") or {}).get("number") in invite_numbers
        and m.get("status_code") is not None and 300 <= m["status_code"] <= 699
    ]
    if invite_failures:
        return "failed_or_rejected_observed"

    provisional_codes = [
        m.get("status_code") for m in responses
        if (m.get("cseq") or {}).get("method") == "INVITE"
        and (m.get("cseq") or {}).get("number") in invite_numbers
        and m.get("status_code") is not None and 100 <= m["status_code"] < 200
    ]
    if 183 in provisional_codes:
        return "session_progress_observed"
    if 180 in provisional_codes:
        return "ringing_observed"
    if 100 in provisional_codes:
        return "trying_observed"
    if "INVITE" in methods:
        return "setup_observed_incomplete"
    return "signaling_observed"


def _non_2xx_ack_facts(messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Correlate ACKs for non-2xx INVITE finals by the original INVITE transaction."""
    responses = [
        item for item in messages
        if item.get("message_type") == "response"
        and (item.get("cseq") or {}).get("method") == "INVITE"
        and item.get("status_code") is not None
        and 300 <= item["status_code"] <= 699
    ]
    if not responses:
        return {
            "status": "not_required",
            "final_response_frames": [],
            "ack_frames": [],
            "missing_response_frames": [],
        }

    requests = [
        item for item in messages
        if item.get("message_type") == "request" and item.get("method") == "ACK"
    ]
    ack_frames: set[int] = set()
    missing_frames: list[int] = []
    for response in responses:
        response_key = (
            (response.get("cseq") or {}).get("number"),
            response.get("via_branch"),
            response.get("via_sent_by"),
            response.get("from_tag"),
            response.get("to_tag"),
        )
        matching = [
            request for request in requests
            if (
                (request.get("cseq") or {}).get("number"),
                request.get("via_branch"),
                request.get("via_sent_by"),
                request.get("from_tag"),
                request.get("to_tag"),
            ) == response_key
        ]
        if matching:
            ack_frames.update(item["frame"] for item in matching)
        else:
            missing_frames.append(response["frame"])
    return {
        "status": "ack_observed" if not missing_frames else "ack_not_observed",
        "final_response_frames": [item["frame"] for item in responses],
        "ack_frames": sorted(ack_frames),
        "missing_response_frames": missing_frames,
    }


def _call_group_state(dialogs: list[dict[str, Any]], messages: list[dict[str, Any]]) -> str:
    """Summarize forked To-tag dialogs without letting one released fork close the group."""
    if not dialogs:
        return _dialog_state(messages)
    states = [dialog.get("state") for dialog in dialogs]
    active = any(state == "established_observed" for state in states)
    pending = any(state in {
        "release_pending", "invite_2xx_ack_pending",
        "cancel_accepted_invite_outcome_pending",
    } for state in states)
    released = any(state == "released_observed" for state in states)
    cancelled = bool(states) and all(state == "cancelled_observed" for state in states)
    non_terminal = any(
        state in {
            "established_observed", "release_pending", "invite_2xx_ack_pending",
            "cancel_accepted_invite_outcome_pending", "setup_observed_incomplete",
            "signaling_observed", "trying_observed", "ringing_observed",
            "session_progress_observed",
        }
        for state in states
    )
    if released and non_terminal:
        return "partially_released"
    if active:
        return "established_observed"
    if pending:
        return "release_pending"
    if released:
        return "released_observed"
    if cancelled:
        return "cancelled_observed"
    if states and all(state == "failed_or_rejected_observed" for state in states):
        return "failed_or_rejected_observed"
    if any(state == "failed_or_rejected_observed" for state in states):
        return "setup_observed_incomplete"
    return _dialog_state(messages)


_SIP_TCP_PORTS = {5060, 5062, 5070, 5080, 5160}
_MAX_SIP_TCP_DIRECTION_BYTES = 4 * 1024 * 1024
_SIP_METHOD_PREFIXES = (
    b"INVITE ", b"ACK ", b"BYE ", b"CANCEL ", b"OPTIONS ", b"REGISTER ",
    b"PRACK ", b"SUBSCRIBE ", b"NOTIFY ", b"PUBLISH ", b"INFO ",
    b"UPDATE ", b"REFER ", b"MESSAGE ", b"SIP/2.0 ",
)


def _looks_like_sip_start(data: bytes) -> bool:
    line = data.split(b"\n", 1)[0].strip(b"\r")
    if line.startswith(b"SIP/2.0 "):
        return True
    parts = line.split()
    return len(parts) == 3 and parts[2] == b"SIP/2.0" and parts[0].isalpha()


def _looks_like_sip_prefix(data: bytes) -> bool:
    """Recognize a split SIP start-line prefix without trusting the TCP port."""
    line = data.split(b"\n", 1)[0].strip(b"\r")
    if len(line) < 4:
        return False
    return any(signature.startswith(line) or line.startswith(signature) for signature in _SIP_METHOD_PREFIXES)


def _extract_tcp_sip_messages(
    packets: list[Any], sessions: list[dict[str, Any]], tcp_mode: str,
    *, frame_order_fallback: bool = False,
) -> dict[str, Any]:
    """Extract SIP from bounded, contiguous TCP runs; never expose stream bytes."""
    if tcp_mode != "full":
        return {
            "status": "not_analyzed", "reason": "TCP diagnostics-only mode does not retain payload bytes.",
            "candidate_connection_count": 0, "message_count": 0, "incomplete_streams": [],
            "encrypted_connection_count": 0, "messages": [],
        }

    # Most TCP captures are not SIP. Check the same evidence the full path uses
    # before building an O(packet_count) lookup table for SIP stream extraction.
    # Standard SIP ports preserve split-start-line detection; non-standard ports
    # remain supported when an observed segment begins with a SIP start-line prefix.
    candidate_ports = _SIP_TCP_PORTS | {5061}
    has_tcp_sip_candidate = False
    for packet in packets:
        tcp = getattr(packet, "tcp", None) or {}
        if not tcp:
            continue
        ports = {int(tcp.get("src_port", 0)), int(tcp.get("dst_port", 0))}
        if ports & candidate_ports:
            has_tcp_sip_candidate = True
            break
        payload = bytes(getattr(packet, "payload_bytes", b"") or b"")
        if _looks_like_sip_start(payload) or _looks_like_sip_prefix(payload):
            has_tcp_sip_candidate = True
            break
    if not has_tcp_sip_candidate:
        return {
            "status": "analyzed", "candidate_connection_count": 0,
            "message_count": 0, "incomplete_streams": [], "directions": [],
            "encrypted_connection_count": 0, "messages": [],
            "limits": {
                "per_direction_bytes": _MAX_SIP_TCP_DIRECTION_BYTES,
                "per_connection_bytes": _MAX_SIP_TCP_DIRECTION_BYTES * 2,
                "framing": "SIP Content-Length; only complete contiguous TCP runs are parsed",
            },
        }

    packet_by_index = {int(packet.index): packet for packet in packets}
    messages: list[dict[str, Any]] = []
    incomplete_streams: list[dict[str, Any]] = []
    direction_summaries: list[dict[str, Any]] = []
    candidate_connections = 0
    encrypted_connections = 0

    for session in sessions or []:
        packet_ids = [int(item.get("packet_index")) for item in session.get("packet_signatures", [])
                      if item.get("packet_index") is not None]
        flow_packets = [packet_by_index[index] for index in packet_ids if index in packet_by_index]
        tcp_packets = [packet for packet in flow_packets if getattr(packet, "tcp", None) and getattr(packet, "ip", None)]
        if not tcp_packets:
            continue
        ports = {
            int(port)
            for packet in tcp_packets
            for port in ((packet.tcp or {}).get("src_port"), (packet.tcp or {}).get("dst_port"))
            if port is not None
        }
        has_sip_signature = any(
            _looks_like_sip_start(bytes(getattr(packet, "payload_bytes", b"") or b""))
            or _looks_like_sip_prefix(bytes(getattr(packet, "payload_bytes", b"") or b""))
            for packet in tcp_packets
        )
        if 5061 in ports and not has_sip_signature:
            encrypted_connections += 1
            continue
        if not has_sip_signature and not (ports & _SIP_TCP_PORTS):
            continue

        candidate_connections += 1
        captured_bytes = sum(len(bytes(getattr(packet, "payload_bytes", b"") or b"")) for packet in tcp_packets)
        if captured_bytes > _MAX_SIP_TCP_DIRECTION_BYTES * 2:
            incomplete_streams.append({
                "session_id": session.get("id"), "status": "resource_limit",
                "reason": "TCP signaling candidate exceeded the 8 MiB per-connection SIP extraction budget.",
                "frame_indices": [packet.index for packet in tcp_packets[:64]],
            })
            continue

        by_direction: dict[tuple[str, int], list[Any]] = defaultdict(list)
        for packet in tcp_packets:
            tcp = packet.tcp or {}
            payload = bytes(getattr(packet, "payload_bytes", b"") or b"")
            flags = list(tcp.get("flags") or [])
            # Retain the initial SYN metadata even though the reassembler itself
            # consumes payload-bearing segments only. This anchors offsets to ISN+1
            # when the handshake is visible instead of always falling back to the
            # first observed payload byte.
            if payload or "SYN" in flags:
                by_direction[(str(packet.ip.get("src")), int(tcp.get("src_port", 0)))].append(packet)

        for (src_ip, src_port), direction_packets in by_direction.items():
            direction_packets.sort(key=lambda packet: (
                packet.index if frame_order_fallback else packet.timestamp, packet.index
            ))
            direction_bytes = sum(len(bytes(getattr(packet, "payload_bytes", b"") or b"")) for packet in direction_packets)
            if direction_bytes > _MAX_SIP_TCP_DIRECTION_BYTES:
                incomplete_streams.append({
                    "session_id": session.get("id"), "direction": f"{src_ip}:{src_port}",
                    "status": "resource_limit", "reason": "TCP signaling direction exceeded the 4 MiB extraction budget.",
                    "frame_indices": [packet.index for packet in direction_packets[:64]],
                })
                continue

            segments = []
            isn = None
            for packet in direction_packets:
                tcp = packet.tcp or {}
                flags = list(tcp.get("flags") or [])
                if "SYN" in flags and "ACK" not in flags and isn is None:
                    isn = int(tcp.get("seq", 0))
                payload = bytes(getattr(packet, "payload_bytes", b"") or b"")
                segments.append({
                    "seq": int(tcp.get("seq", 0)), "index": int(packet.index),
                    "timestamp": _event_order_timestamp(packet, frame_order_fallback),
                    "timestamp_available": _packet_has_timestamp(packet),
                    "flags": flags, "data": payload,
                })
            if not segments:
                continue

            reconstructed = analyze_direction(
                f"{src_ip}:{src_port}", segments, isn, include_reassembled_data=True,
            )
            direction_summaries.append({
                "session_id": session.get("id"),
                "direction": f"{src_ip}:{src_port}",
                "isn_known": reconstructed.get("isn_known"),
                "base_method": reconstructed.get("base_method"),
                "payload_bytes": direction_bytes,
                "unique_bytes": reconstructed.get("unique_bytes", 0),
                "retransmitted_bytes": reconstructed.get("retransmitted_bytes", 0),
                "identical_overlap_bytes": reconstructed.get("identical_overlap_bytes", 0),
                "contiguous_run_count": len(reconstructed.get("reassembled", [])),
                "gap_bytes": reconstructed.get("gap_bytes_total", 0),
                "conflicting_bytes": reconstructed.get("conflicting_bytes", 0),
            })
            if reconstructed.get("conflicting_bytes", 0):
                incomplete_streams.append({
                    "session_id": session.get("id"), "direction": f"{src_ip}:{src_port}",
                    "status": "overlap_conflict",
                    "reason": "Conflicting TCP retransmission bytes were observed; SIP messages from this direction were not trusted.",
                    "frame_indices": list(dict.fromkeys(
                        packet_id for overlap in reconstructed.get("overlaps", [])
                        if overlap.get("conflicting") for packet_id in overlap.get("packet_indices", [])
                    ))[:64],
                })
                continue

            direction_segments = reconstructed.get("segments", [])
            for run in reconstructed.get("reassembled", []):
                run_data = run.get("data", b"")
                if not run_data or not _looks_like_sip_start(run_data):
                    continue
                extracted = extract_sip_stream_messages(
                    run_data, max_message_bytes=_MAX_SIP_TCP_DIRECTION_BYTES,
                )
                message_offset = 0
                for wire_message in extracted.get("messages", []):
                    start = message_offset
                    end = start + len(wire_message)
                    absolute_start = int(run["offset"]) + start
                    absolute_end = int(run["offset"]) + end
                    frame_indices = sorted({
                        int(segment["packet_index"])
                        for segment in direction_segments
                        if int(segment["offset"]) < absolute_end
                        and int(segment["offset"]) + int(segment["length"]) > absolute_start
                    })
                    if not frame_indices:
                        frame_indices = list(run.get("packet_indices", []))
                    parsed = parse_sip_datagram(wire_message)
                    if parsed and parsed.get("status") in {"ok", "partial"}:
                        evidence_packets = [packet_by_index[index] for index in frame_indices if index in packet_by_index]
                        message = dict(parsed)
                        message.update({
                            "frame": min(frame_indices) if frame_indices else min(run.get("packet_indices", [0])),
                            "frame_indices": frame_indices[:64],
                            "timestamp": (
                                min((_event_order_timestamp(packet, frame_order_fallback) for packet in evidence_packets), default=0.0)
                            ),
                            "wall_timestamp": (
                                min((float(packet.timestamp) for packet in evidence_packets), default=None)
                                if evidence_packets and all(_packet_has_timestamp(packet) for packet in evidence_packets)
                                else None
                            ),
                            "timestamp_available": bool(
                                evidence_packets and all(_packet_has_timestamp(packet) for packet in evidence_packets)
                            ),
                            "src_ip": src_ip,
                            "dst_ip": str(evidence_packets[0].ip.get("dst")) if evidence_packets and evidence_packets[0].ip else None,
                            "transport": "TCP",
                            "stream_session_id": session.get("id"),
                        })
                        messages.append(message)
                    message_offset = end

                remainder = extracted.get("remainder", b"")
                if remainder or extracted.get("error"):
                    incomplete_streams.append({
                        "session_id": session.get("id"), "direction": f"{src_ip}:{src_port}",
                        "status": "incomplete_message",
                        "reason": extracted.get("error") or "Capture ended with an incomplete SIP message; the declared Content-Length was not fully observed.",
                        "frame_indices": list(run.get("packet_indices", []))[:64],
                        "remainder_bytes": len(remainder),
                    })

    messages.sort(key=lambda item: (item.get("timestamp", 0.0), item.get("frame", 0)))
    return {
        "status": "analyzed", "candidate_connection_count": candidate_connections,
        "message_count": len(messages), "incomplete_streams": incomplete_streams[:200],
        "directions": direction_summaries[:200],
        "encrypted_connection_count": encrypted_connections, "messages": messages,
        "limits": {
            "per_direction_bytes": _MAX_SIP_TCP_DIRECTION_BYTES,
            "per_connection_bytes": _MAX_SIP_TCP_DIRECTION_BYTES * 2,
            "framing": "SIP Content-Length; only complete contiguous TCP runs are parsed",
        },
    }



_MAX_SCTP_ASSOC_BYTES = 16 * 1024 * 1024
_MAX_SCTP_CHUNKS_PER_ASSOC = 100_000
_MAX_SCTP_USER_MESSAGE_BYTES = 2 * 1024 * 1024
_SCTP_DIAMETER_PPID = 46


def _sctp_serial_offset(tsn: int, anchor: int) -> int:
    """Map a 32-bit TSN into a signed serial-number offset from a capture anchor."""
    delta = (int(tsn) - int(anchor)) & 0xFFFFFFFF
    return delta if delta < 0x80000000 else delta - 0x100000000


def _extract_sctp_diameter_messages(
    packets: list[Any], *, frame_order_fallback: bool = False,
) -> dict[str, Any]:
    """Reassemble bounded classic SCTP DATA messages and decode Diameter PPID 46.

    Association identity is a capture-local candidate keyed by the unordered
    endpoint pair and an observed INIT generation. The result deliberately
    reports incomplete association context when the handshake is not captured.
    """
    sctp_packets = [
        packet for packet in packets
        if (_packet_application(packet) or {}).get("protocol") == "SCTP"
    ]
    if not sctp_packets:
        return {
            "association_count": 0,
            "capture_resource_limited": False,
            "capture_data_chunk_count": 0,
            "capture_data_bytes": 0,
            "associations": [],
            "complete_user_message_count": 0,
            "diameter_user_message_count": 0,
            "decoded_diameter_message_count": 0,
            "duplicate_tsn_count": 0,
            "conflicting_tsn_count": 0,
            "unsupported_idata_chunk_count": 0,
            "incomplete_messages": [],
            "messages": [],
        }

    endpoint_state: dict[tuple[Any, ...], dict[str, Any]] = {}
    associations: dict[tuple[Any, ...], dict[str, Any]] = {}
    idata_count = 0
    capture_incomplete: list[dict[str, Any]] = []
    capture_data_bytes = 0
    capture_data_chunk_count = 0
    global_budget_exhausted = False

    # Only order SCTP traffic; ordinary TCP/UDP captures need no full-list sort.
    ordered_packets = sorted(
        sctp_packets,
        key=lambda packet: (
            _event_order_timestamp(packet, frame_order_fallback), int(packet.index)
        ),
    )
    for packet in ordered_packets:
        app = _packet_application(packet)
        if not app or app.get("protocol") != "SCTP":
            continue
        sctp = app.get("sctp") or {}
        ip = getattr(packet, "ip", None) or {}
        src_port = sctp.get("src_port")
        dst_port = sctp.get("dst_port")
        if ip.get("src") is None or ip.get("dst") is None or src_port is None or dst_port is None:
            continue
        src = (str(ip["src"]), int(src_port))
        dst = (str(ip["dst"]), int(dst_port))
        pair = tuple(sorted((src, dst)))
        state = endpoint_state.setdefault(pair, {
            "generation": 0, "seen_data": False, "init_tags": set(),
            "init_seen": False, "init_ack_seen": False,
        })

        chunks = sctp.get("chunks") or []
        for chunk in chunks:
            ctype = int(chunk.get("type", -1))
            if ctype == 64:
                idata_count += 1
                continue
            if ctype == 1:
                tag = chunk.get("initiate_tag")
                if state["seen_data"] and tag is not None and tag not in state["init_tags"]:
                    state["generation"] += 1
                    state["seen_data"] = False
                    state["init_seen"] = False
                    state["init_ack_seen"] = False
                    state["init_tags"] = set()
                state["init_seen"] = True
                if tag is not None:
                    state["init_tags"].add(tag)
            elif ctype == 2:
                state["init_ack_seen"] = True

        association_key = (pair, int(state["generation"]))
        if association_key not in associations and len(associations) >= 256:
            if not global_budget_exhausted:
                capture_incomplete.append({
                    "status": "resource_limit",
                    "reason": "SCTP association candidate count exceeds the capture-wide limit of 256.",
                    "frame_indices": [int(packet.index)],
                })
                global_budget_exhausted = True
            continue
        association = associations.setdefault(association_key, {
            "association_id": f"sctp-association-{len(associations) + 1}",
            "handshake_observed": False,
            "data_chunks": [],
            "incomplete": [],
            "duplicate_tsn_count": 0,
            "conflicting_tsn_count": 0,
            "complete_user_message_count": 0,
            "diameter_user_message_count": 0,
            "decoded_diameter_count": 0,
            "captured_data_bytes": 0,
            "resource_limited": False,
        })
        association["handshake_observed"] = bool(state["init_seen"] and state["init_ack_seen"])

        for chunk in chunks:
            ctype = int(chunk.get("type", -1))
            if ctype == 64:
                capture_data_chunk_count += 1
                if capture_data_chunk_count > 100_000:
                    if not global_budget_exhausted:
                        capture_incomplete.append({
                            "status": "resource_limit",
                            "reason": "SCTP capture exceeded the global limit of 100,000 DATA/I-DATA chunks.",
                            "frame_indices": [int(packet.index)],
                        })
                        global_budget_exhausted = True
                    continue
                association["incomplete"].append({
                    "status": "unsupported_idata",
                    "reason": "SCTP I-DATA (RFC 8260) interleaving is not implemented in this slice.",
                    "frame_indices": [int(packet.index)],
                })
                if chunk.get("tsn") is not None:
                    association["data_chunks"].append({
                        "tsn": int(chunk["tsn"]) & 0xFFFFFFFF,
                        "stream_id": int(chunk.get("stream_id", 0)),
                        "stream_sequence": int(chunk.get("message_id", 0)),
                        "ppid": 0,
                        "beginning": bool(chunk.get("beginning")),
                        "ending": bool(chunk.get("ending")),
                        "unordered": bool(chunk.get("unordered")),
                        "data": b"",
                        "frame": int(packet.index),
                        "timestamp": _event_order_timestamp(packet, frame_order_fallback),
                        "wall_timestamp": float(packet.timestamp) if _packet_has_timestamp(packet) else None,
                        "timestamp_available": _packet_has_timestamp(packet),
                        "src": src, "dst": dst,
                        "verification_tag": int(sctp.get("verification_tag", 0)),
                        "is_idata": True,
                    })
                continue
            if ctype != 0 or chunk.get("status") == "malformed":
                continue
            data = chunk.get("user_data")
            if not isinstance(data, bytes):
                continue
            state["seen_data"] = True
            capture_data_chunk_count += 1
            if (
                capture_data_chunk_count > 100_000
                or capture_data_bytes + len(data) > 64 * 1024 * 1024
            ):
                if not global_budget_exhausted:
                    capture_incomplete.append({
                        "status": "resource_limit",
                        "reason": "SCTP capture exceeded the global limit of 100,000 DATA/I-DATA chunks or 64 MiB of DATA bytes.",
                        "frame_indices": [int(packet.index)],
                    })
                    global_budget_exhausted = True
                continue
            capture_data_bytes += len(data)
            association["captured_data_bytes"] += len(data)
            if len(association["data_chunks"]) >= _MAX_SCTP_CHUNKS_PER_ASSOC:
                association["resource_limited"] = True
                continue
            if association["captured_data_bytes"] > _MAX_SCTP_ASSOC_BYTES:
                association["resource_limited"] = True
                continue
            association["data_chunks"].append({
                "tsn": int(chunk.get("tsn", 0)) & 0xFFFFFFFF,
                "stream_id": int(chunk.get("stream_id", 0)),
                "stream_sequence": int(chunk.get("stream_sequence", 0)),
                "ppid": int(chunk.get("ppid", 0)),
                "beginning": bool(chunk.get("beginning")),
                "ending": bool(chunk.get("ending")),
                "unordered": bool(chunk.get("unordered")),
                "data": data,
                "frame": int(packet.index),
                "timestamp": _event_order_timestamp(packet, frame_order_fallback),
                "wall_timestamp": float(packet.timestamp) if _packet_has_timestamp(packet) else None,
                "timestamp_available": _packet_has_timestamp(packet),
                "src": src, "dst": dst,
                "verification_tag": int(sctp.get("verification_tag", 0)),
                "is_idata": False,
            })

    diameter_messages: list[dict[str, Any]] = []
    association_summaries: list[dict[str, Any]] = []
    incomplete_messages: list[dict[str, Any]] = []
    total_duplicates = 0
    total_conflicts = 0
    total_complete_user_messages = 0
    total_diameter_user_messages = 0

    for association_key, association in associations.items():
        chunks = association["data_chunks"]
        direction_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
        for item in chunks:
            direction_groups[(item["src"], item["dst"], item["verification_tag"])].append(item)

        for direction_key, direction_chunks in direction_groups.items():
            by_tsn: dict[int, dict[str, Any]] = {}
            direction_conflict = False
            for item in direction_chunks:
                tsn = item["tsn"]
                existing = by_tsn.get(tsn)
                if existing is None:
                    by_tsn[tsn] = {**item, "frame_indices": [item["frame"]]}
                    continue
                same = (
                    existing["data"] == item["data"]
                    and existing["stream_id"] == item["stream_id"]
                    and existing["stream_sequence"] == item["stream_sequence"]
                    and existing["ppid"] == item["ppid"]
                    and existing["beginning"] == item["beginning"]
                    and existing["ending"] == item["ending"]
                    and existing["unordered"] == item["unordered"]
                    and existing.get("is_idata", False) == item.get("is_idata", False)
                )
                if same:
                    association["duplicate_tsn_count"] += 1
                    existing["frame_indices"].append(item["frame"])
                else:
                    association["conflicting_tsn_count"] += 1
                    direction_conflict = True

            if direction_conflict:
                association["incomplete"].append({
                    "status": "conflicting_tsn",
                    "reason": "The same SCTP TSN was observed with different DATA/I-DATA metadata or bytes; this direction was not decoded.",
                    "frame_indices": sorted({
                        int(item["frame"]) for item in direction_chunks
                    })[:64],
                })
                continue

            unique_chunks = list(by_tsn.values())
            if not unique_chunks:
                continue
            anchor_tsn = unique_chunks[0]["tsn"]
            unique_chunks.sort(key=lambda item: _sctp_serial_offset(item["tsn"], anchor_tsn))
            previous_offset = None
            active: dict[tuple[Any, ...], dict[str, Any]] = {}

            def flush_active(reason: str) -> None:
                for active_item in list(active.values()):
                    association["incomplete"].append({
                        "status": "incomplete_user_message",
                        "reason": reason,
                        "stream_id": active_item["stream_id"],
                        "stream_sequence": active_item["stream_sequence"],
                        "ppid": active_item["ppid"],
                        "frame_indices": sorted(active_item["frames"])[:64],
                    })
                active.clear()

            for item in unique_chunks:
                offset = _sctp_serial_offset(item["tsn"], anchor_tsn)
                if previous_offset is not None and offset != previous_offset + 1:
                    flush_active("A TSN gap was observed while a DATA user message was open; the missing chunk was not synthesized.")
                previous_offset = offset

                if item.get("is_idata"):
                    flush_active(
                        "An I-DATA chunk interrupted an open classic DATA message. I-DATA interleaving is not decoded in this build."
                    )
                    continue

                message_key = (
                    item["stream_id"],
                    item["unordered"],
                    0 if item["unordered"] else item["stream_sequence"],
                    item["ppid"],
                )
                if active:
                    active_key = next(iter(active))
                    if message_key != active_key or item["beginning"]:
                        flush_active(
                            "Classic SCTP DATA fragments require consecutive TSNs. A different user message interrupted this fragmented message; use of I-DATA cannot be assumed."
                        )
                if item["beginning"]:
                    if message_key in active:
                        prior = active.pop(message_key)
                        association["incomplete"].append({
                            "status": "ambiguous_interleaving",
                            "reason": "A second B(beginning) chunk arrived before the previous message on this stream was completed.",
                            "stream_id": prior["stream_id"],
                            "stream_sequence": prior["stream_sequence"],
                            "ppid": prior["ppid"],
                            "frame_indices": sorted(prior["frames"])[:64],
                        })
                    active[message_key] = {
                        "chunks": [item],
                        "frames": set(item["frame_indices"]),
                        "stream_id": item["stream_id"],
                        "stream_sequence": item["stream_sequence"],
                        "ppid": item["ppid"],
                        "unordered": item["unordered"],
                        "src": item["src"], "dst": item["dst"],
                        "first_timestamp": item["timestamp"],
                        "first_wall_timestamp": item.get("wall_timestamp"),
                        "timestamp_available": bool(item.get("timestamp_available", True)),
                        "tsn_start": item["tsn"], "tsn_end": item["tsn"],
                    }
                    if item["ending"]:
                        complete = active.pop(message_key)
                        _complete_sctp_user_message(association, complete, diameter_messages)
                    continue

                active_item = active.get(message_key)
                if active_item is None:
                    association["incomplete"].append({
                        "status": "orphan_fragment",
                        "reason": "A DATA fragment without a captured B(beginning) chunk was observed.",
                        "stream_id": item["stream_id"],
                        "stream_sequence": item["stream_sequence"],
                        "ppid": item["ppid"],
                        "frame_indices": sorted(item["frame_indices"])[:64],
                    })
                    continue
                active_item["chunks"].append(item)
                active_item["timestamp_available"] = bool(
                    active_item.get("timestamp_available", True)
                    and item.get("timestamp_available", True)
                )
                if active_item["first_wall_timestamp"] is None:
                    active_item["first_wall_timestamp"] = item.get("wall_timestamp")
                active_item["frames"].update(item["frame_indices"])
                active_item["tsn_end"] = item["tsn"]
                if sum(len(part["data"]) for part in active_item["chunks"]) > _MAX_SCTP_USER_MESSAGE_BYTES:
                    association["incomplete"].append({
                        "status": "resource_limit",
                        "reason": "SCTP user message exceeds the 2 MiB reassembly limit.",
                        "stream_id": active_item["stream_id"],
                        "stream_sequence": active_item["stream_sequence"],
                        "ppid": active_item["ppid"],
                        "frame_indices": sorted(active_item["frames"])[:64],
                    })
                    active.pop(message_key, None)
                    continue
                if item["ending"]:
                    complete = active.pop(message_key)
                    _complete_sctp_user_message(association, complete, diameter_messages)

            flush_active("Capture ended before an E(ending) DATA chunk was observed.")

        if association["resource_limited"]:
            association["incomplete"].append({
                "status": "resource_limit",
                "reason": "SCTP association exceeded the configured capture-wide chunk or byte budget.",
                "frame_indices": sorted({int(item["frame"]) for item in chunks})[:64],
            })

        total_duplicates += association["duplicate_tsn_count"]
        total_conflicts += association["conflicting_tsn_count"]
        total_complete_user_messages += association["complete_user_message_count"]
        total_diameter_user_messages += association["diameter_user_message_count"]
        # Keep the association identity on each derived reassembly item so
        # downstream Finding consumers never merge independent associations.
        incomplete_messages.extend(
            {**item, "association_id": association["association_id"]}
            for item in association["incomplete"]
        )
        association_summaries.append({
            "association_id": association["association_id"],
            "handshake_observed": association["handshake_observed"],
            "association_context": "complete_handshake_observed" if association["handshake_observed"] else "mid_capture_or_incomplete",
            "data_chunk_count": sum(1 for item in chunks if not item.get("is_idata")),
            "idata_chunk_count": sum(1 for item in chunks if item.get("is_idata")),
            "captured_data_bytes": association["captured_data_bytes"],
            "complete_user_message_count": association["complete_user_message_count"],
            "diameter_user_message_count": association["diameter_user_message_count"],
            "decoded_diameter_message_count": association["decoded_diameter_count"],
            "duplicate_tsn_count": association["duplicate_tsn_count"],
            "conflicting_tsn_count": association["conflicting_tsn_count"],
            "resource_limited": association["resource_limited"],
            "incomplete_count": len(association["incomplete"]),
        })

    incomplete_messages.extend(capture_incomplete)

    return {
        "association_count": len(associations),
        "capture_resource_limited": global_budget_exhausted or bool(capture_incomplete),
        "capture_data_chunk_count": capture_data_chunk_count,
        "capture_data_bytes": capture_data_bytes,
        "associations": association_summaries[:200],
        "complete_user_message_count": total_complete_user_messages,
        "diameter_user_message_count": total_diameter_user_messages,
        "decoded_diameter_message_count": len(diameter_messages),
        "duplicate_tsn_count": total_duplicates,
        "conflicting_tsn_count": total_conflicts,
        "unsupported_idata_chunk_count": idata_count,
        "incomplete_messages": incomplete_messages[:500],
        "messages": diameter_messages[:4000],
    }


def _complete_sctp_user_message(
    association: dict[str, Any],
    message: dict[str, Any],
    diameter_messages: list[dict[str, Any]],
) -> None:
    association["complete_user_message_count"] += 1
    payload = b"".join(item["data"] for item in message["chunks"])
    if message["ppid"] != _SCTP_DIAMETER_PPID:
        return
    association["diameter_user_message_count"] += 1
    if not payload or len(payload) > _MAX_SCTP_USER_MESSAGE_BYTES:
        association["incomplete"].append({
            "status": "resource_limit_or_empty",
            "reason": "Diameter PPID user message is empty or exceeds the configured 2 MiB limit.",
            "frame_indices": sorted(message["frames"])[:64],
        })
        return
    extracted = parse_diameter_messages(payload)
    if extracted["message_count"] == 0:
        association["incomplete"].append({
            "status": "invalid_diameter_user_message",
            "reason": extracted["error"] or "No complete Diameter message was found in the SCTP user message.",
            "frame_indices": sorted(message["frames"])[:64],
        })
        return
    association["decoded_diameter_count"] += extracted["message_count"]
    first = message["chunks"][0]
    if extracted.get("remainder_bytes", 0):
        association["incomplete"].append({
            "status": "incomplete_diameter_stream",
            "reason": extracted.get("error") or "Trailing bytes remain after the last complete Diameter message.",
            "frame_indices": sorted(message["frames"])[:64],
        })
    for entry in extracted["messages"]:
        diameter_messages.append({
            # The B(beginning) DATA chunk is the primary frame for this message;
            # sorted/min frame order can point at an E fragment captured earlier.
            "frame": first["frame"],
            "timestamp": message["first_timestamp"],
            "wall_timestamp": message.get("first_wall_timestamp"),
            "timestamp_available": bool(message.get("timestamp_available", False)),
            "src_ip": message["src"][0],
            "dst_ip": message["dst"][0],
            "src_port": message["src"][1],
            "dst_port": message["dst"][1],
            "diameter": entry["message"],
            "sctp_message": {
                "association_id": association["association_id"],
                "association_context": (
                    "complete_handshake_observed"
                    if association.get("handshake_observed")
                    else "mid_capture_or_incomplete"
                ),
                "stream_id": message["stream_id"],
                "stream_sequence": message["stream_sequence"],
                "unordered": message["unordered"],
                "ppid": message["ppid"],
                "tsn_start": message["tsn_start"],
                "tsn_end": message["tsn_end"],
                "frame_indices": sorted(message["frames"])[:64],
                "message_offset": entry["offset"],
                "reassembled": len(message["chunks"]) > 1,
                "association_context": "candidate",
            },
        })



def _sequence_stats(items: list[dict[str, Any]]) -> dict[str, Any]:
    sequences = [int(item["rtp"]["sequence_number"]) for item in items]
    if not sequences:
        return {}
    unique = set(sequences)
    anchor = sequences[0]
    offsets = sorted({(seq - anchor) & 0xFFFF for seq in sequences})
    missing = sum(max(0, current - previous - 1) for previous, current in zip(offsets, offsets[1:]))
    reordered = 0
    previous = sequences[0]
    for current in sequences[1:]:
        delta = (current - previous) & 0xFFFF
        if delta >= 0x8000 and delta != 0:
            reordered += 1
        previous = current
    timestamp_values = []
    for item in items:
        if not bool(item.get("timestamp_available", True)):
            continue
        # Prefer the explicit capture wall-clock timestamp. If the field exists
        # with None, do not fall back to the event-order timestamp: it may be a
        # frame index substituted only to preserve chronology.
        raw_timestamp = (
            item.get("wall_timestamp")
            if "wall_timestamp" in item else item.get("timestamp")
        )
        try:
            timestamp_value = float(raw_timestamp)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(timestamp_value):
            timestamp_values.append(timestamp_value)

    timestamp_frame_count = len(items)
    timestamp_available_count = len(timestamp_values)
    timestamp_missing_count = timestamp_frame_count - timestamp_available_count
    if timestamp_missing_count == 0:
        timestamp_completeness = "complete"
    elif timestamp_available_count == 0:
        timestamp_completeness = "unavailable"
    else:
        timestamp_completeness = "partial"

    # Wall-clock timing is emitted only when every RTP packet in this flow has
    # a valid capture timestamp. A partial subset is not a valid inter-arrival
    # sample for the complete flow and must not silently hide missing evidence.
    timestamps = sorted(timestamp_values) if timestamp_completeness == "complete" else []
    intervals_ms = [(b - a) * 1000 for a, b in zip(timestamps, timestamps[1:])]
    # Preserve the established public status token for existing consumers.
    # The new completeness enum and frame counts distinguish partial from
    # wholly unavailable timestamps without changing the legacy status value.
    timing_metrics_status = (
        "available" if timestamp_completeness == "complete"
        else "unavailable_timestamp_missing"
    )
    timing_evidence_frame_count = (
        timestamp_frame_count if timestamp_completeness == "complete" else 0
    )
    # Count the RTP datagram and media payload bytes from decoded packet facts.
    # These are captured UDP payload lengths, not wire bytes or IP-layer totals.
    rtp_datagram_byte_count = sum(
        int((item.get("rtp") or {}).get("datagram_length") or 0)
        for item in items
    )
    rtp_payload_byte_count = sum(
        int((item.get("rtp") or {}).get("payload_length") or 0)
        for item in items
    )
    return {
        "packet_count": len(items),
        "rtp_datagram_byte_count": rtp_datagram_byte_count,
        "rtp_payload_byte_count": rtp_payload_byte_count,
        "unique_sequence_count": len(unique),
        "duplicate_sequence_candidates": len(sequences) - len(unique),
        "sequence_gap_candidates": missing,
        "out_of_order_candidates": reordered,
        "median_interarrival_ms": round(median(intervals_ms), 3) if intervals_ms else None,
        "first_timestamp": min(timestamps) if timestamps else None,
        "last_timestamp": max(timestamps) if timestamps else None,
        "timestamp_completeness": timestamp_completeness,
        "timing_metrics_status": timing_metrics_status,
        "timestamp_frame_count": timestamp_frame_count,
        "timestamp_available_count": timestamp_available_count,
        "timestamp_missing_count": timestamp_missing_count,
        "timing_evidence_frame_count": timing_evidence_frame_count,
        "first_sequence": sequences[0],
        "last_sequence": sequences[-1],
    }


def build_communication_report(packets: list[Any], *, sessions: list[dict[str, Any]] | None = None, tcp_mode: str = "full") -> dict[str, Any] | None:
    """Correlate decoded SIP, SDP, RTP and RTCP facts without guessing across Call-IDs."""
    timestamps_complete = all(_packet_has_timestamp(packet) for packet in packets)
    frame_order_fallback = not timestamps_complete
    sip_messages: list[dict[str, Any]] = []
    tcp_sip = _extract_tcp_sip_messages(
        packets, sessions or [], tcp_mode, frame_order_fallback=frame_order_fallback,
    )
    sip_messages.extend(tcp_sip.get("messages", []))
    rtp_candidates: list[dict[str, Any]] = []
    rtcp_candidates: list[dict[str, Any]] = []
    sctp_reassembly = _extract_sctp_diameter_messages(
        packets, frame_order_fallback=frame_order_fallback,
    )
    diameter_messages: list[dict[str, Any]] = list(sctp_reassembly.get("messages", []))
    sctp_packet_count = 0
    sctp_chunk_counts: Counter[str] = Counter()

    for packet in packets:
        app = _packet_application(packet)
        if not app:
            continue
        protocol = app.get("protocol")
        item = {
            "frame": packet.index,
            "timestamp": _event_order_timestamp(packet, frame_order_fallback),
            "wall_timestamp": float(packet.timestamp) if _packet_has_timestamp(packet) else None,
            "timestamp_available": _packet_has_timestamp(packet),
            "src_ip": (packet.ip or {}).get("src") if getattr(packet, "ip", None) else None,
            "dst_ip": (packet.ip or {}).get("dst") if getattr(packet, "ip", None) else None,
            "src_port": (packet.transport or {}).get("src_port") if getattr(packet, "transport", None) else None,
            "dst_port": (packet.transport or {}).get("dst_port") if getattr(packet, "transport", None) else None,
            "application": app,
        }
        if protocol == "SIP":
            sip_messages.append({**item, **app.get("message", {})})
        elif protocol == "RTP":
            rtp_candidates.append({**item, "rtp": app.get("rtp", {})})
        elif protocol == "RTCP":
            rtcp_candidates.append({**item, "rtcp": app.get("rtcp", {})})
        elif protocol == "RTP/RTCP candidate":
            if isinstance(app.get("rtp"), dict):
                rtp_candidates.append({**item, "rtp": app.get("rtp", {})})
            if isinstance(app.get("rtcp"), dict):
                rtcp_candidates.append({**item, "rtcp": app.get("rtcp", {})})
        elif protocol == "SCTP":
            sctp_packet_count += 1
            sctp = app.get("sctp", {})
            for chunk in sctp.get("chunks", []):
                sctp_chunk_counts[chunk.get("name", "unknown")] += 1
            # Diameter is projected from the association-level DATA reassembler above.

    has_tcp_packets = any(getattr(packet, "tcp", None) for packet in packets)
    if (
        not sip_messages and not rtp_candidates and not rtcp_candidates
        and not diameter_messages and not sctp_packet_count
        and not tcp_sip.get("candidate_connection_count", 0)
        and not (tcp_mode == "diagnostics_only" and has_tcp_packets)
    ):
        return None

    sip_messages.sort(key=lambda item: (item["timestamp"], item["frame"]))
    registrations_by_key: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    transactions_by_key: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    calls_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    sdp_revisions: list[dict[str, Any]] = []

    def transaction_key(message: dict[str, Any]) -> tuple[Any, ...]:
        cseq = message.get("cseq") or {}
        return (
            message.get("call_id"),
            message.get("via_branch"),
            message.get("via_sent_by"),
            cseq.get("number"),
            cseq.get("method") or message.get("method"),
        )

    for message in sip_messages:
        cseq = message.get("cseq") or {}
        cseq_number = cseq.get("number")
        cseq_method = cseq.get("method")
        call_id = message.get("call_id")
        key = transaction_key(message)
        if call_id and cseq_number is not None and key[4]:
            transactions_by_key[key].append(message)
        if (message.get("method") == "REGISTER" or cseq_method == "REGISTER") and call_id:
            registration_key = (
                call_id, message.get("from_uri"), message.get("to_uri"),
            )
            registrations_by_key[registration_key].append(message)
        if call_id and (
            message.get("method") in {"INVITE", "ACK", "BYE", "CANCEL", "UPDATE", "PRACK", "REFER", "INFO"}
            or cseq_method in {"INVITE", "ACK", "BYE", "CANCEL", "UPDATE", "PRACK", "REFER", "INFO"}
        ):
            calls_by_id[str(call_id)].append(message)
        sdp = message.get("sdp")
        if isinstance(sdp, dict):
            sdp_revisions.append({
                "frame": message["frame"],
                "timestamp": message["timestamp"],
                "wall_timestamp": message.get("wall_timestamp"),
                "timestamp_available": message.get("timestamp_available", True),
                "call_id": call_id,
                "message_type": message.get("message_type"),
                "status_code": message.get("status_code"),
                "from_tag": message.get("from_tag"),
                "to_tag": message.get("to_tag"),
                "cseq": message.get("cseq"),
                "method": message.get("method") or cseq_method,
                "via_branch": message.get("via_branch"),
                "via_sent_by": message.get("via_sent_by"),
                "transaction_key": transaction_key(message),
                "origin_username": sdp.get("origin_username"),
                "origin_session_id": sdp.get("origin_session_id"),
                "origin_version": sdp.get("origin_version"),
                "origin_network_type": sdp.get("origin_network_type"),
                "origin_address_type": sdp.get("origin_address_type"),
                "origin_address": sdp.get("origin_address"),
                "status": sdp.get("status"),
                "media": sdp.get("media", []),
            })

    transactions = []
    for key, group in transactions_by_key.items():
        group.sort(key=lambda item: (item["timestamp"], item["frame"]))
        requests = [m for m in group if m.get("message_type") == "request"]
        responses = [m for m in group if m.get("message_type") == "response"]
        response_codes = [m.get("status_code") for m in responses if m.get("status_code") is not None]
        provisional_frames = [
            m["frame"] for m in responses
            if m.get("status_code") is not None and 100 <= m["status_code"] < 200
        ]
        final_responses = [
            m for m in responses
            if m.get("status_code") is not None and 200 <= m["status_code"] <= 699
        ]
        final = final_responses[-1] if final_responses else None
        correlation_quality = (
            "strong" if key[0] and key[1] and key[2] and key[3] is not None and key[4]
            else ("partial" if key[0] and key[3] is not None and key[4] else "insufficient")
        )
        # A response by itself does not prove its request was captured.
        # Preserve this distinction before interpreting any final/provisional code.
        if not requests:
            transaction_state = "response_without_request_observed"
        elif final is not None:
            transaction_state = "final_response_observed"
        elif provisional_frames:
            transaction_state = "provisional_response_only"
        else:
            transaction_state = "request_without_response_observed"
        transactions.append({
            "call_id": key[0],
            "via_branch": key[1],
            "via_sent_by": key[2],
            "cseq_number": key[3],
            "method": key[4],
            "request_frame": requests[0].get("frame") if requests else None,
            "request_frames": [m["frame"] for m in requests],
            "request_retransmission_count": max(0, len(requests) - 1),
            "response_frames": [m["frame"] for m in responses],
            "provisional_response_frames": provisional_frames,
            "final_response_frames": [m["frame"] for m in final_responses],
            "response_codes": response_codes,
            "final_response_code": final.get("status_code") if final else None,
            "completed_2xx": bool(final and 200 <= final["status_code"] < 300),
            "state": transaction_state,
            "correlation_quality": correlation_quality,
        })
    transactions.sort(key=lambda item: (
        item["request_frame"] if item["request_frame"] is not None else 10**18,
        item["cseq_number"] if item["cseq_number"] is not None else -1,
        item["method"] or "",
    ))

    # An SDP exchange may complete inside one transaction (INVITE offer / 183 or
    # 200 answer), or across the dialog boundary for a delayed offer:
    # 2xx INVITE offer / ACK answer, or reliable 1xx offer / RAck-matched PRACK answer.
    # Only the proven answer frame activates a media contract.
    sdp_negotiations: list[dict[str, Any]] = []
    pending_sdp_negotiations: list[dict[str, Any]] = []
    effective_media_contracts: list[dict[str, Any]] = []
    sdp_preview_records: list[dict[str, Any]] = []
    sdp_ignored_response_records: list[dict[str, Any]] = []
    prack_offer_contexts: dict[int, dict[str, Any]] = {}
    seen_sdp_glare_transactions: set[tuple[Any, ...]] = set()
    paired_delayed_answer_frames: set[int] = set()
    seen_delayed_offer_keys: set[tuple[Any, ...]] = set()

    def dialog_tag_pair(message: dict[str, Any]) -> tuple[str, str] | None:
        from_tag = message.get("from_tag")
        to_tag = message.get("to_tag")
        if not from_tag or not to_tag or from_tag == to_tag:
            return None
        # Dialog tags are directional: From-tag and To-tag roles must not
        # be swapped when correlating ACK/PRACK across SIP transactions.
        return (str(from_tag), str(to_tag))

    def _sdp_preview_signature(sdp: dict[str, Any]) -> tuple[Any, ...]:
        """Compare normalized SDP facts without parser-offset or raw-body dependencies."""
        def connection_signature(value: Any) -> tuple[Any, ...] | None:
            if not isinstance(value, dict):
                return None
            return tuple(
                value.get(key)
                for key in ("network_type", "address_type", "address", "ip_version", "multicast")
            )

        media_signatures = []
        for section in sdp.get("media", []) or []:
            if not isinstance(section, dict):
                continue
            rtpmap = section.get("rtpmap") or {}
            fmtp = section.get("fmtp") or {}
            attributes = section.get("attributes") or []
            media_signatures.append((
                section.get("media"),
                section.get("port"),
                section.get("port_count"),
                section.get("protocol"),
                tuple(section.get("payload_types") or []),
                connection_signature(section.get("connection")),
                section.get("direction"),
                tuple(sorted(
                    (
                        str(payload_type),
                        mapping.get("encoding"),
                        mapping.get("clock_rate"),
                        mapping.get("channels"),
                    )
                    for payload_type, mapping in rtpmap.items()
                    if isinstance(mapping, dict)
                )),
                tuple(sorted((str(payload_type), str(value)) for payload_type, value in fmtp.items())),
                section.get("ptime_ms"),
                section.get("maxptime_ms"),
                section.get("rtcp_port"),
                connection_signature(section.get("rtcp_connection")),
                bool(section.get("rtcp_mux")),
                section.get("mid"),
                tuple(section.get("ssrcs") or []),
                tuple(
                    (item.get("name"), item.get("value"), item.get("value_present"))
                    for item in attributes if isinstance(item, dict)
                ),
            ))
        return (
            sdp.get("origin_session_id"),
            sdp.get("origin_version"),
            connection_signature(sdp.get("connection")),
            sdp.get("direction"),
            tuple(media_signatures),
        )

    # Only the original initial INVITE Dialog exchange can create early media.
    # A later in-dialog re-INVITE may also receive 183/100rel, but that is not
    # pre-answer media and must not be presented as early media.
    initial_invite_cseq_by_call: dict[str, int] = {}
    initial_invites = sorted(
        (
            message for message in sip_messages
            if message.get("message_type") == "request"
            and message.get("method") == "INVITE"
            and not message.get("to_tag")
            and message.get("call_id")
            and (message.get("cseq") or {}).get("number") is not None
        ),
        key=lambda item: (item.get("timestamp", 0.0), item.get("frame", 0)),
    )
    for initial_invite in initial_invites:
        initial_invite_cseq_by_call.setdefault(
            str(initial_invite["call_id"]),
            int(initial_invite["cseq"]["number"]),
        )

    for tx_key, tx_group in transactions_by_key.items():
        tx_group.sort(key=lambda item: (item["timestamp"], item["frame"]))
        request_sdp_messages = [
            message for message in tx_group
            if message.get("message_type") == "request"
            and isinstance(message.get("sdp"), dict)
        ]
        response_sdp_messages = [
            message for message in tx_group
            if message.get("message_type") == "response"
            and isinstance(message.get("sdp"), dict)
            and message.get("status_code") is not None
            and 101 <= message["status_code"] < 300
        ]
        offer_answer_pairs: list[tuple[dict[str, Any], dict[str, Any], str]] = []

        if request_sdp_messages:
            call_messages = calls_by_id.get(str(tx_key[0]), []) if tx_key[0] else []
            for offer_message in request_sdp_messages:
                if offer_message["frame"] in paired_delayed_answer_frames:
                    continue
                offer_method = (offer_message.get("cseq") or {}).get("method") or offer_message.get("method")

                if offer_method in {"INVITE", "UPDATE"} and offer_message.get("from_tag") and offer_message.get("to_tag"):
                    # 491 is a final glare response, not an SDP answer. Correlate
                    # it only inside the exact request transaction and directional
                    # Dialog; the last accepted SDP contract remains unchanged.
                    offer_tags = dialog_tag_pair(offer_message)
                    glare_responses = [
                        message for message in transactions_by_key.get(tx_key, [])
                        if message.get("message_type") == "response"
                        and message.get("status_code") == 491
                        and offer_tags is not None
                        and dialog_tag_pair(message) == offer_tags
                        and (message["timestamp"], message["frame"]) >
                            (offer_message["timestamp"], offer_message["frame"])
                    ]
                    if glare_responses:
                        glare_key = (tx_key, offer_tags)
                        if glare_key not in seen_sdp_glare_transactions:
                            glare_response = min(
                                glare_responses,
                                key=lambda item: (item["timestamp"], item["frame"]),
                            )
                            seen_sdp_glare_transactions.add(glare_key)
                            pending_sdp_negotiations.append({
                                "call_id": tx_key[0],
                                "cseq_number": tx_key[3],
                                "method": offer_method,
                                "frame": offer_message["frame"],
                                "response_frame": glare_response["frame"],
                                "response_status_code": 491,
                                "dialog_tags": sorted(offer_tags),
                                "dialog_from_tag": offer_message.get("from_tag"),
                                "dialog_to_tag": offer_message.get("to_tag"),
                                "status": "offer_answer_rejected_491_glare",
                                "reason": (
                                    "The in-dialog SDP offer received a final 491 Request Pending response. "
                                    "This is a session-modification glare/retry outcome, not an SDP answer; "
                                    "the new offer does not replace the previously accepted session parameters."
                                ),
                            })
                        continue

                if offer_method == "INVITE":
                    later_answers = [
                        response for response in response_sdp_messages
                        if (response["timestamp"], response["frame"]) >
                           (offer_message["timestamp"], offer_message["frame"])
                        and (response.get("cseq") or {}).get("method") == "INVITE"
                        and response.get("from_tag") == offer_message.get("from_tag")
                    ]
                    # One initial INVITE transaction can create multiple early
                    # Dialogs through proxy forking. Each To-tag has its own
                    # reliable answer, SDP preview and media contract.
                    responses_by_dialog: dict[str | None, list[dict[str, Any]]] = defaultdict(list)
                    for response in later_answers:
                        responses_by_dialog.setdefault(response.get("to_tag"), []).append(response)

                    if not responses_by_dialog:
                        pending_sdp_negotiations.append({
                            "call_id": tx_key[0],
                            "cseq_number": tx_key[3],
                            "method": "INVITE",
                            "frame": offer_message["frame"],
                            "dialog_tags": [offer_message.get("from_tag")] if offer_message.get("from_tag") else [],
                            "status": "offer_answer_pending",
                            "reason": (
                                "The INVITE carried an SDP offer, but no SDP-bearing reliable provisional or "
                                "2xx response was observed in this transaction."
                            ),
                        })
                        continue

                    for dialog_to_tag, dialog_responses in responses_by_dialog.items():
                        dialog_responses.sort(key=lambda item: (item["timestamp"], item["frame"]))
                        reliable_answers = [
                            response for response in dialog_responses
                            if response.get("status_code") is not None
                            and 101 <= response["status_code"] < 200
                            and _header_has_token(response, "require", "100rel")
                            and response.get("rseq") is not None
                        ]
                        final_answers = [
                            response for response in dialog_responses
                            if response.get("status_code") is not None
                            and 200 <= response["status_code"] < 300
                        ]
                        reliable_non_failure_answers = reliable_answers + final_answers
                        answer_message = (
                            min(
                                reliable_non_failure_answers,
                                key=lambda item: (item["timestamp"], item["frame"]),
                            )
                            if reliable_non_failure_answers else None
                        )
                        dialog_tags = sorted({
                            tag for tag in (offer_message.get("from_tag"), dialog_to_tag) if tag
                        })
                        if answer_message is not None:
                            answer_is_reliable_provisional = answer_message in reliable_answers
                            previews = [
                                response for response in dialog_responses
                                if response.get("status_code") is not None
                                and 101 <= response["status_code"] < 200
                                and not _header_has_token(response, "require", "100rel")
                                and (response["timestamp"], response["frame"]) <
                                    (answer_message["timestamp"], answer_message["frame"])
                            ]
                            answer_signature = _sdp_preview_signature(answer_message.get("sdp") or {})
                            for preview in previews:
                                consistent = _sdp_preview_signature(preview.get("sdp") or {}) == answer_signature
                                sdp_preview_records.append({
                                    "role": "unreliable_provisional_preview",
                                    "call_id": tx_key[0],
                                    "cseq_number": tx_key[3],
                                    "dialog_tags": dialog_tags,
                                    "offer_frame": offer_message["frame"],
                                    "preview_frame": preview["frame"],
                                    "preview_status_code": preview.get("status_code"),
                                    "reliable_answer_frame": answer_message["frame"],
                                    "reliable_answer_status_code": answer_message.get("status_code"),
                                    "consistent_with_reliable_answer": consistent,
                                    "state": "preview_consistent" if consistent else "preview_mismatch",
                                })
                            offer_answer_pairs.append((
                                offer_message,
                                answer_message,
                                "invite_offer_reliable_provisional_answer"
                                if answer_is_reliable_provisional else "invite_offer_2xx_answer",
                            ))
                            for response in dialog_responses:
                                if (response["timestamp"], response["frame"]) <= (
                                    answer_message["timestamp"], answer_message["frame"]
                                ):
                                    continue
                                is_same_reliable_retransmission = (
                                    answer_is_reliable_provisional
                                    and response.get("status_code") == answer_message.get("status_code")
                                    and response.get("rseq") == answer_message.get("rseq")
                                    and _header_has_token(response, "require", "100rel")
                                    and _sdp_preview_signature(response.get("sdp") or {}) == answer_signature
                                )
                                if response.get("status_code") is not None and 101 <= response["status_code"] < 300:
                                    sdp_ignored_response_records.append({
                                        "role": (
                                            "retransmitted_reliable_answer"
                                            if is_same_reliable_retransmission
                                            else "ignored_after_reliable_answer"
                                        ),
                                        "call_id": tx_key[0],
                                        "cseq_number": tx_key[3],
                                        "dialog_tags": dialog_tags,
                                        "frame": response["frame"],
                                        "answer_frame": answer_message["frame"],
                                        "status_code": response.get("status_code"),
                                        "rseq": response.get("rseq"),
                                    })
                            continue

                        previews = [
                            response for response in dialog_responses
                            if response.get("status_code") is not None
                            and 101 <= response["status_code"] < 200
                            and not _header_has_token(response, "require", "100rel")
                        ]
                        for preview in previews:
                            sdp_preview_records.append({
                                "role": "unreliable_provisional_preview",
                                "call_id": tx_key[0],
                                "cseq_number": tx_key[3],
                                "dialog_tags": dialog_tags,
                                "offer_frame": offer_message["frame"],
                                "preview_frame": preview["frame"],
                                "preview_status_code": preview.get("status_code"),
                                "reliable_answer_frame": None,
                                "reliable_answer_status_code": None,
                                "consistent_with_reliable_answer": None,
                                "state": "awaiting_reliable_answer",
                            })
                        pending_sdp_negotiations.append({
                            "call_id": tx_key[0],
                            "cseq_number": tx_key[3],
                            "method": "INVITE",
                            "frame": offer_message["frame"],
                            "dialog_tags": dialog_tags,
                            "status": "offer_answer_pending",
                            "reason": (
                                "This INVITE Dialog branch carried an SDP offer, but no reliable provisional or "
                                "2xx INVITE SDP answer was observed for its To-tag. Any unreliable 1xx SDP is "
                                "retained as a branch-specific preview only and does not activate a media contract."
                            ),
                        })
                    continue

                if offer_method == "PRACK":
                    rack = offer_message.get("rack") or {}
                    tags = dialog_tag_pair(offer_message)
                    matched_provisionals = [
                        message for message in call_messages
                        if message.get("message_type") == "response"
                        and message.get("status_code") is not None
                        and 101 <= message["status_code"] < 200
                        and _header_has_token(message, "require", "100rel")
                        and message.get("rseq") is not None
                        and message.get("rseq") == rack.get("rseq")
                        and (message.get("cseq") or {}).get("number") == rack.get("cseq")
                        and (message.get("cseq") or {}).get("method") == rack.get("method") == "INVITE"
                        and tags is not None
                        and dialog_tag_pair(message) == tags
                        and (message["timestamp"], message["frame"]) <
                            (offer_message["timestamp"], offer_message["frame"])
                    ]
                    matched_provisional = (
                        min(matched_provisionals, key=lambda item: (item["timestamp"], item["frame"]))
                        if matched_provisionals else None
                    )
                    prior_invite_answer = None
                    if matched_provisional is not None:
                        prior_invite_answer = next((
                            negotiation for negotiation in reversed(sdp_negotiations)
                            if negotiation.get("call_id") == tx_key[0]
                            and negotiation.get("answer_frame") == matched_provisional["frame"]
                            and negotiation.get("offer_method") == "INVITE"
                            and negotiation.get("exchange_type") == "invite_offer_reliable_provisional_answer"
                            and tuple(negotiation.get("dialog_tags", [])) == tuple(sorted(tags or ()))
                        ), None)

                    if matched_provisional is None:
                        pending_status = "prack_offer_rack_unmatched"
                        reason = (
                            "The PRACK carries an SDP offer, but its RAck did not match an earlier reliable provisional "
                            "INVITE response by RSeq, INVITE CSeq, method and exact directional Dialog tags."
                        )
                    elif prior_invite_answer is None:
                        pending_status = "prack_offer_requires_reliable_invite_answer"
                        reason = (
                            "RFC 6337 Pattern 5 permits a PRACK offer only when the reliable provisional response "
                            "being acknowledged contains the answer to the previous INVITE offer."
                        )
                    else:
                        prack_answers = [
                            response for response in response_sdp_messages
                            if response.get("status_code") is not None
                            and 200 <= response["status_code"] < 300
                            and (response.get("cseq") or {}).get("method") == "PRACK"
                            and dialog_tag_pair(response) == tags
                            and (response["timestamp"], response["frame"]) >
                                (offer_message["timestamp"], offer_message["frame"])
                        ]
                        answer_message = (
                            min(prack_answers, key=lambda item: (item["timestamp"], item["frame"]))
                            if prack_answers else None
                        )
                        if answer_message is None:
                            pending_status = "prack_offer_answer_pending_200_prack"
                            reason = (
                                "A Pattern 5 PRACK offer was observed after a valid reliable INVITE answer, "
                                "but no SDP-bearing 2xx response to the same PRACK transaction was captured."
                            )
                        else:
                            offer_answer_pairs.append((
                                offer_message,
                                answer_message,
                                "pattern_5_prack_offer_200_prack_answer",
                            ))
                            prack_offer_contexts[offer_message["frame"]] = {
                                "reliable_response_frame": matched_provisional["frame"],
                                "rseq": matched_provisional.get("rseq"),
                                "invite_cseq": (matched_provisional.get("cseq") or {}).get("number"),
                                "prior_invite_negotiation_id": prior_invite_answer.get("negotiation_id"),
                                "early_media": bool(prior_invite_answer.get("early_media")),
                            }
                            continue

                    pending_sdp_negotiations.append({
                        "call_id": tx_key[0],
                        "cseq_number": tx_key[3],
                        "method": "PRACK",
                        "frame": offer_message["frame"],
                        "status": pending_status,
                        "reason": reason,
                        "rack": rack,
                        "reliable_response_frame": matched_provisional.get("frame") if matched_provisional else None,
                    })
                    continue

                later_answers = [
                    response for response in response_sdp_messages
                    if (response["timestamp"], response["frame"]) >
                       (offer_message["timestamp"], offer_message["frame"])
                ]
                if not later_answers:
                    if offer_method == "ACK":
                        pending_sdp_negotiations.append({
                            "call_id": tx_key[0],
                            "cseq_number": tx_key[3],
                            "method": "ACK",
                            "frame": offer_message["frame"],
                            "status": "answer_without_matching_delayed_offer",
                            "reason": (
                                "ACK carried SDP, but no preceding delayed SDP offer with the same Call-ID, "
                                "INVITE CSeq and exact directional Dialog tags could be proven."
                            ),
                        })
                    else:
                        pending_sdp_negotiations.append({
                            "call_id": tx_key[0],
                            "cseq_number": tx_key[3],
                            "method": tx_key[4],
                            "frame": offer_message["frame"],
                            "status": "offer_answer_pending",
                            "reason": "No later SDP-bearing response was observed in this transaction.",
                        })
                    continue
                offer_answer_pairs.extend(
                    (offer_message, answer_message, "same_transaction")
                    for answer_message in later_answers
                )
        elif response_sdp_messages:
            call_messages = calls_by_id.get(str(tx_key[0]), []) if tx_key[0] else []
            for offer_message in response_sdp_messages:
                status_code = offer_message.get("status_code")
                cseq_number = (offer_message.get("cseq") or {}).get("number")
                cseq_method = (offer_message.get("cseq") or {}).get("method") or tx_key[4]
                tags = dialog_tag_pair(offer_message)
                answer_message = None
                exchange_type = None
                delayed_offer_key: tuple[Any, ...] | None = None

                if tags and cseq_method == "INVITE" and status_code is not None and 200 <= status_code < 300:
                    delayed_offer_key = (tx_key[0], tags, cseq_number, "2xx-ACK")
                    if delayed_offer_key in seen_delayed_offer_keys:
                        continue
                    seen_delayed_offer_keys.add(delayed_offer_key)
                    ack_candidates = [
                        message for message in call_messages
                        if message.get("message_type") == "request"
                        and message.get("method") == "ACK"
                        and (message.get("cseq") or {}).get("method") == "ACK"
                        and (message.get("cseq") or {}).get("number") == cseq_number
                        and dialog_tag_pair(message) == tags
                        and isinstance(message.get("sdp"), dict)
                        and (message["timestamp"], message["frame"]) >
                            (offer_message["timestamp"], offer_message["frame"])
                        and message["frame"] not in paired_delayed_answer_frames
                    ]
                    if ack_candidates:
                        answer_message = min(ack_candidates, key=lambda item: (item["timestamp"], item["frame"]))
                        exchange_type = "delayed_offer_2xx_ack"
                elif (
                    tags and cseq_method == "INVITE"
                    and status_code is not None and 101 <= status_code < 200
                    and _header_has_token(offer_message, "require", "100rel")
                ):
                    rseq = offer_message.get("rseq")
                    delayed_offer_key = (tx_key[0], tags, cseq_number, "100rel-PRACK", rseq)
                    if delayed_offer_key in seen_delayed_offer_keys:
                        continue
                    seen_delayed_offer_keys.add(delayed_offer_key)
                    if rseq is not None:
                        prack_candidates = [
                            message for message in call_messages
                            if message.get("message_type") == "request"
                            and message.get("method") == "PRACK"
                            and (message.get("rack") or {}).get("rseq") == rseq
                            and (message.get("rack") or {}).get("cseq") == cseq_number
                            and (message.get("rack") or {}).get("method") == "INVITE"
                            and dialog_tag_pair(message) == tags
                            and isinstance(message.get("sdp"), dict)
                            and (message["timestamp"], message["frame"]) >
                                (offer_message["timestamp"], offer_message["frame"])
                            and message["frame"] not in paired_delayed_answer_frames
                        ]
                        if prack_candidates:
                            answer_message = min(prack_candidates, key=lambda item: (item["timestamp"], item["frame"]))
                            exchange_type = "delayed_offer_reliable_provisional_prack"

                if answer_message is not None and exchange_type is not None:
                    paired_delayed_answer_frames.add(answer_message["frame"])
                    offer_answer_pairs.append((offer_message, answer_message, exchange_type))
                else:
                    if cseq_method == "INVITE" and status_code is not None and 200 <= status_code < 300:
                        pending_status = "late_offer_answer_pending_ack"
                        reason = "A 2xx INVITE response carried a delayed SDP offer, but no later SDP-bearing ACK with the same CSeq and exact Dialog tags was observed."
                    elif (
                        cseq_method == "INVITE" and status_code is not None
                        and 101 <= status_code < 200 and _header_has_token(offer_message, "require", "100rel")
                    ):
                        pending_status = "late_offer_answer_pending_prack"
                        reason = "A reliable provisional response carried a delayed SDP offer, but no later SDP-bearing PRACK with a matching RAck RSeq/CSeq/method and exact Dialog tags was observed."
                    else:
                        pending_status = "late_offer_or_unmatched_answer"
                        reason = "SDP was observed in a SIP response, but no valid delayed-offer ACK/PRACK answer could be correlated."
                    pending_sdp_negotiations.append({
                        "call_id": tx_key[0],
                        "cseq_number": tx_key[3],
                        "method": tx_key[4],
                        "frame": offer_message["frame"],
                        "status": pending_status,
                        "reason": reason,
                    })

        for offer_message, answer_message, exchange_type in offer_answer_pairs:
            offer_sdp = offer_message.get("sdp") or {}
            answer_sdp = answer_message.get("sdp") or {}
            offerer_tag = (
                offer_message.get("from_tag")
                if offer_message.get("message_type") == "request"
                else offer_message.get("to_tag")
            )
            answerer_tag = (
                answer_message.get("from_tag")
                if answer_message.get("message_type") == "request"
                else answer_message.get("to_tag")
            )
            prack_offer_context = prack_offer_contexts.get(offer_message["frame"], {})
            offer_method = (offer_message.get("cseq") or {}).get("method") or offer_message.get("method")
            initial_invite_cseq = initial_invite_cseq_by_call.get(str(tx_key[0]))
            offer_cseq_number = (offer_message.get("cseq") or {}).get("number")
            belongs_to_initial_invite = (
                offer_method == "INVITE"
                and initial_invite_cseq is not None
                and offer_cseq_number == initial_invite_cseq
            )
            if exchange_type == "pattern_5_prack_offer_200_prack_answer":
                early_media = bool(prack_offer_context.get("early_media"))
            else:
                early_media = bool(
                    belongs_to_initial_invite
                    and any(
                        message.get("message_type") == "response"
                        and message.get("status_code") is not None
                        and 101 <= message["status_code"] < 200
                        for message in (offer_message, answer_message)
                    )
                )
            answer_method = (answer_message.get("cseq") or {}).get("method") or answer_message.get("method")
            dialog_tags = sorted({
                tag for tag in (
                    offer_message.get("from_tag"), offer_message.get("to_tag"),
                    answer_message.get("from_tag"), answer_message.get("to_tag"),
                ) if tag
            })
            negotiation_id = (
                f"{tx_key[0] or 'unknown'}::{','.join(dialog_tags) or 'untagged'}::"
                f"{tx_key[3]}::{tx_key[4]}::{answer_message['frame']}"
            )
            negotiation = {
                "negotiation_id": negotiation_id,
                "call_id": tx_key[0],
                "dialog_tags": dialog_tags,
                "cseq_number": tx_key[3],
                "method": tx_key[4],
                "exchange_type": exchange_type,
                "offer_message_type": offer_message.get("message_type"),
                "answer_message_type": answer_message.get("message_type"),
                "offer_method": offer_method,
                "answer_method": answer_method,
                "offerer_tag": offerer_tag,
                "answerer_tag": answerer_tag,
                "early_media": early_media,
                "offer_status_code": offer_message.get("status_code"),
                "answer_status_code": answer_message.get("status_code"),
                "offer_rseq": offer_message.get("rseq") if offer_message.get("message_type") == "response" else None,
                "triggering_reliable_response_frame": prack_offer_context.get("reliable_response_frame"),
                "triggering_rseq": prack_offer_context.get("rseq"),
                "triggering_invite_cseq": prack_offer_context.get("invite_cseq"),
                "prior_invite_negotiation_id": prack_offer_context.get("prior_invite_negotiation_id"),
                "offer_frame": offer_message["frame"],
                "answer_frame": answer_message["frame"],
                "offer_timestamp": offer_message["timestamp"],
                "answer_timestamp": answer_message["timestamp"],
                "effective_from": answer_message["timestamp"],
                "offer_origin_session_id": offer_sdp.get("origin_session_id"),
                "offer_origin_version": offer_sdp.get("origin_version"),
                "answer_origin_session_id": answer_sdp.get("origin_session_id"),
                "answer_origin_version": answer_sdp.get("origin_version"),
                "status": "complete" if offer_sdp.get("status") == "ok" and answer_sdp.get("status") == "ok" else "partial",
                "media_contract_count": 0,
                "duplicate_of": None,
            }
            signature = (
                tuple(dialog_tags),
                tx_key[3], tx_key[4], exchange_type,
                offer_sdp.get("origin_session_id"), offer_sdp.get("origin_version"),
                answer_sdp.get("origin_session_id"), answer_sdp.get("origin_version"),
                answer_sdp.get("media", []),
            )
            duplicate = next(
                (
                    existing for existing in reversed(sdp_negotiations)
                    if (
                        tuple(existing.get("dialog_tags", [])),
                        existing.get("cseq_number"), existing.get("method"), existing.get("exchange_type"),
                        existing.get("offer_origin_session_id"), existing.get("offer_origin_version"),
                        existing.get("answer_origin_session_id"), existing.get("answer_origin_version"),
                        existing.get("_answer_media_signature", []),
                    ) == signature
                ),
                None,
            )
            if duplicate is not None:
                negotiation["duplicate_of"] = duplicate["negotiation_id"]
                negotiation["status"] = "repeated_answer_same_sdp_version"
                negotiation["_answer_media_signature"] = answer_sdp.get("media", [])
                sdp_negotiations.append(negotiation)
                continue
            sdp_negotiations.append(negotiation)
            offer_media = offer_sdp.get("media", [])
            answer_media = answer_sdp.get("media", [])
            media_section_count_matches = len(offer_media) == len(answer_media)
            negotiation["media_section_count_matches"] = media_section_count_matches
            negotiation["_answer_media_signature"] = answer_media
            if len(answer_media) > len(offer_media):
                # RFC 3264 requires the answer to contain exactly the same
                # number of m-lines as the offer. Do not silently ignore
                # unoffered answer sections beyond the end of the offer.
                for answer_media_index in range(len(offer_media), len(answer_media)):
                    pending_sdp_negotiations.append({
                        "call_id": tx_key[0],
                        "cseq_number": tx_key[3],
                        "method": tx_key[4],
                        "frame": answer_message["frame"],
                        "status": "answer_media_section_unoffered",
                        "media_index": answer_media_index,
                        "negotiation_id": negotiation_id,
                    })
            for media_index, offer_section in enumerate(offer_media):
                if media_index >= len(answer_media):
                    pending_sdp_negotiations.append({
                        "call_id": tx_key[0],
                        "cseq_number": tx_key[3],
                        "method": tx_key[4],
                        "frame": answer_message["frame"],
                        "status": "answer_media_section_missing",
                        "media_index": media_index,
                        "negotiation_id": negotiation_id,
                    })
                    continue
                answer_section = answer_media[media_index]
                offer_mid, answer_mid = offer_section.get("mid"), answer_section.get("mid")
                if offer_section.get("media") != answer_section.get("media") or (
                    offer_mid and answer_mid and offer_mid != answer_mid
                ):
                    pending_sdp_negotiations.append({
                        "call_id": tx_key[0],
                        "cseq_number": tx_key[3],
                        "method": tx_key[4],
                        "frame": answer_message["frame"],
                        "status": "offer_answer_media_identity_mismatch",
                        "media_index": media_index,
                        "offer_mid": offer_mid,
                        "answer_mid": answer_mid,
                        "negotiation_id": negotiation_id,
                    })
                    continue
                offer_connection = offer_section.get("connection") or {}
                answer_connection = answer_section.get("connection") or {}
                offer_port, answer_port = offer_section.get("port"), answer_section.get("port")
                offer_rtp = (
                    (offer_connection.get("address"), int(offer_port))
                    if offer_connection.get("address") and offer_port not in (None, 0)
                    and offer_section.get("rtp_media") else None
                )
                answer_rtp = (
                    (answer_connection.get("address"), int(answer_port))
                    if answer_connection.get("address") and answer_port not in (None, 0)
                    and answer_section.get("rtp_media") else None
                )
                offer_rtcp_connection = offer_section.get("rtcp_connection") or offer_connection
                answer_rtcp_connection = answer_section.get("rtcp_connection") or answer_connection
                offer_rtcp_port = offer_section.get("rtcp_port")
                answer_rtcp_port = answer_section.get("rtcp_port")
                offer_rtcp = (
                    (offer_rtcp_connection.get("address"), int(offer_rtcp_port))
                    if offer_rtcp_connection.get("address") and offer_rtcp_port is not None
                    else None
                )
                answer_rtcp = (
                    (answer_rtcp_connection.get("address"), int(answer_rtcp_port))
                    if answer_rtcp_connection.get("address") and answer_rtcp_port is not None
                    else None
                )
                offer_port_count = offer_section.get("port_count", 1)
                answer_port_count = answer_section.get("port_count", 1)
                offer_rtp_endpoints, offer_rtcp_endpoints, offer_port_status, offer_port_reason = (
                    _sdp_rtp_port_endpoint_sets(offer_section, offer_rtp, offer_rtcp)
                )
                answer_rtp_endpoints, answer_rtcp_endpoints, answer_port_status, answer_port_reason = (
                    _sdp_rtp_port_endpoint_sets(answer_section, answer_rtp, answer_rtcp)
                )
                multiport_endpoint_status = "single_port"
                multiport_endpoint_reason = None
                if offer_port_count != answer_port_count:
                    multiport_endpoint_status = "unknown"
                    multiport_endpoint_reason = "offer_answer_port_count_mismatch"
                elif offer_port_count != 1:
                    if (
                        offer_port_status == "supported_rtp_rtcp_pairs"
                        and answer_port_status == "supported_rtp_rtcp_pairs"
                    ):
                        multiport_endpoint_status = "supported_rtp_rtcp_pairs"
                    else:
                        multiport_endpoint_status = "unknown"
                        multiport_endpoint_reason = offer_port_reason or answer_port_reason or "multiport_semantics_unresolved"
                if multiport_endpoint_status == "unknown":
                    # Preserve the negotiated SDP facts but do not associate
                    # media with a guessed base port or default RTCP mapping.
                    offer_rtp_endpoints = []
                    answer_rtp_endpoints = []
                    offer_rtcp_endpoints = []
                    answer_rtcp_endpoints = []
                offer_pts = set(offer_section.get("payload_types", []))
                answer_pts = set(answer_section.get("payload_types", []))
                accepted_pts = sorted(
                    offer_pts.intersection(answer_pts),
                    key=lambda value: (str(type(value)), str(value)),
                )
                identity_matches = (
                    offer_section.get("media") == answer_section.get("media")
                    and not (offer_mid and answer_mid and offer_mid != answer_mid)
                )
                protocol_matches = (
                    str(offer_section.get("protocol") or "").upper()
                    == str(answer_section.get("protocol") or "").upper()
                )
                both_rtp_media = bool(
                    offer_section.get("rtp_media") and answer_section.get("rtp_media")
                )
                both_sdp_valid = (
                    offer_sdp.get("status") == "ok"
                    and answer_sdp.get("status") == "ok"
                )
                both_media_ports_active = (
                    offer_port not in (None, 0) and answer_port not in (None, 0)
                )
                direction_contract = _sdp_media_direction_contract(
                    offer_section.get("direction"), answer_section.get("direction")
                )
                media_accepted = bool(
                    media_section_count_matches and identity_matches and protocol_matches and both_rtp_media
                    and both_sdp_valid and both_media_ports_active and accepted_pts
                    and direction_contract["compatible"]
                )
                rtp_active = bool(
                    media_accepted and direction_contract["rtp_allowed_directions"]
                )
                rtcp_eligible = bool(
                    media_accepted and both_rtp_media
                    and (offer_rtcp_endpoints or answer_rtcp_endpoints)
                )
                if not media_section_count_matches:
                    media_contract_state = "offer_answer_media_section_count_mismatch"
                elif not identity_matches:
                    media_contract_state = "offer_answer_media_identity_mismatch"
                elif not protocol_matches:
                    media_contract_state = "offer_answer_transport_mismatch"
                elif not both_rtp_media:
                    media_contract_state = "not_rtp_media"
                elif not both_sdp_valid:
                    media_contract_state = "invalid_or_partial_sdp"
                elif not both_media_ports_active:
                    media_contract_state = "media_rejected_or_disabled"
                elif not direction_contract["compatible"]:
                    media_contract_state = "offer_answer_direction_mismatch"
                elif not accepted_pts:
                    media_contract_state = "no_common_payload_type"
                elif not direction_contract["rtp_allowed_directions"]:
                    media_contract_state = "inactive"
                elif multiport_endpoint_status == "unknown":
                    media_contract_state = "multiport_endpoint_association_unresolved"
                else:
                    media_contract_state = "negotiated"
                media_contract = {
                    "negotiation_id": negotiation_id,
                    "call_id": tx_key[0],
                    "dialog_tags": dialog_tags,
                    "cseq_number": tx_key[3],
                    "method": tx_key[4],
                    "exchange_type": exchange_type,
                    "offer_message_type": offer_message.get("message_type"),
                    "answer_message_type": answer_message.get("message_type"),
                    "offer_method": offer_method,
                    "answer_method": answer_method,
                    "offerer_tag": offerer_tag,
                    "answerer_tag": answerer_tag,
                    "early_media": early_media,
                    "offer_status_code": offer_message.get("status_code"),
                    "answer_status_code": answer_message.get("status_code"),
                    "offer_frame": offer_message["frame"],
                    "answer_frame": answer_message["frame"],
                    "effective_from": answer_message["timestamp"],
                    "effective_until": None,
                    "media_index": media_index,
                    "media_section_count_matches": media_section_count_matches,
                    "mid": answer_mid or offer_mid,
                    "offer_origin_session_id": offer_sdp.get("origin_session_id"),
                    "offer_origin_version": offer_sdp.get("origin_version"),
                    "answer_origin_session_id": answer_sdp.get("origin_session_id"),
                    "answer_origin_version": answer_sdp.get("origin_version"),
                    "media": answer_section.get("media") or offer_section.get("media"),
                    "protocol": answer_section.get("protocol") or offer_section.get("protocol"),
                    "active": rtp_active,
                    "negotiated": media_accepted,
                    "rtcp_eligible": rtcp_eligible,
                    "state": media_contract_state,
                    "direction_negotiation_state": direction_contract["state"],
                    "offer_direction": direction_contract["offer_direction"],
                    "answer_direction": direction_contract["answer_direction"],
                    "rtp_allowed_directions": direction_contract["rtp_allowed_directions"],
                    "offer_rtp_endpoint": offer_rtp,
                    "answer_rtp_endpoint": answer_rtp,
                    "offer_port_count": offer_port_count,
                    "answer_port_count": answer_port_count,
                    "multiport_endpoint_status": multiport_endpoint_status,
                    "multiport_endpoint_reason": multiport_endpoint_reason,
                    "offer_rtp_endpoints": offer_rtp_endpoints,
                    "answer_rtp_endpoints": answer_rtp_endpoints,
                    "rtp_endpoints": sorted(
                        set(offer_rtp_endpoints).union(answer_rtp_endpoints)
                    ),
                    "offer_rtcp_endpoint": offer_rtcp,
                    "answer_rtcp_endpoint": answer_rtcp,
                    "offer_rtcp_endpoints": offer_rtcp_endpoints,
                    "answer_rtcp_endpoints": answer_rtcp_endpoints,
                    "rtcp_endpoints": sorted(
                        set(offer_rtcp_endpoints).union(answer_rtcp_endpoints)
                    ),
                    "rtcp_mux": bool(offer_section.get("rtcp_mux") or answer_section.get("rtcp_mux")),
                    "payload_types": accepted_pts,
                    "offer_rtpmap": offer_section.get("rtpmap", {}),
                    "answer_rtpmap": answer_section.get("rtpmap", {}),
                    "ptime_ms": answer_section.get("ptime_ms") or offer_section.get("ptime_ms"),
                }
                effective_media_contracts.append(media_contract)
                negotiation["media_contract_count"] += 1

    # Derive non-overlapping effective intervals per Dialog and m-line. A newer
    # accepted/rejected offer-answer changes the contract only from its answer time.
    contracts_by_logical_media: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for contract in effective_media_contracts:
        logical_key = (
            contract.get("call_id"), tuple(contract.get("dialog_tags", [])),
            contract.get("media_index"), contract.get("mid"), contract.get("media"),
        )
        contracts_by_logical_media[logical_key].append(contract)
    for contracts in contracts_by_logical_media.values():
        contracts.sort(key=lambda item: (item["effective_from"], item["answer_frame"]))
        for index, contract in enumerate(contracts):
            contract["effective_until"] = (
                contracts[index + 1]["effective_from"] if index + 1 < len(contracts) else None
            )
            contract["release_frame"] = None
            contract["release_response_code"] = None

    # A successful in-dialog BYE closes the media contract for that exact
    # Call-ID + directional tag pair. Without this boundary, a later call that
    # reuses the same RTP/RTCP tuple can be falsely ambiguous with a stale SDP
    # contract from an already released Dialog. Require the matching BYE 2xx;
    # a BYE request or an unobserved/failed response alone is not enough.
    dialog_release_events: dict[tuple[str, tuple[str, ...]], list[dict[str, Any]]] = defaultdict(list)
    for tx_key, tx_group in transactions_by_key.items():
        bye_requests = [
            message for message in tx_group
            if message.get("message_type") == "request"
            and message.get("method") == "BYE"
            and (message.get("cseq") or {}).get("method") == "BYE"
        ]
        bye_responses = [
            message for message in tx_group
            if message.get("message_type") == "response"
            and (message.get("cseq") or {}).get("method") == "BYE"
            and message.get("status_code") is not None
            and 200 <= int(message["status_code"]) < 300
        ]
        for request in bye_requests:
            request_tags = dialog_tag_pair(request)
            if request_tags is None or not tx_key[0]:
                continue
            matching_responses = [
                response for response in bye_responses
                if dialog_tag_pair(response) == request_tags
                and (response["timestamp"], response["frame"]) >
                    (request["timestamp"], request["frame"])
            ]
            if not matching_responses:
                continue
            response = min(
                matching_responses,
                key=lambda item: (item["timestamp"], item["frame"]),
            )
            release_key = (str(tx_key[0]), tuple(sorted(request_tags)))
            dialog_release_events[release_key].append({
                "timestamp": response["timestamp"],
                "frame": response["frame"],
                "response_code": response["status_code"],
            })

    for contract in effective_media_contracts:
        release_key = (
            str(contract.get("call_id")),
            tuple(sorted(contract.get("dialog_tags", []))),
        )
        existing_until = contract.get("effective_until")
        releases = [
            event for event in dialog_release_events.get(release_key, [])
            if (event["timestamp"], event["frame"]) >
                (contract["effective_from"], contract["answer_frame"])
            and (
                existing_until is None
                or event["timestamp"] < existing_until
            )
        ]
        if releases:
            release = min(releases, key=lambda item: (item["timestamp"], item["frame"]))
            contract["effective_until"] = release["timestamp"]
            contract["release_frame"] = release["frame"]
            contract["release_response_code"] = release["response_code"]

    # Remove internal comparison-only payload signatures from the public report.
    for negotiation in sdp_negotiations:
        negotiation.pop("_answer_media_signature", None)

    def _sip_header_values(message: dict[str, Any], name: str) -> list[str]:
        headers = message.get("headers")
        raw = headers.get(name) if isinstance(headers, dict) else None
        if isinstance(raw, str):
            return [raw]
        if isinstance(raw, list):
            return [item for item in raw if isinstance(item, str)]
        return []

    def _split_contact_header_values(values: list[str]) -> list[str]:
        """Split Contact values without splitting commas inside quoted names or <URI>."""
        result: list[str] = []
        for value in values:
            start = 0
            angle_depth = 0
            in_quotes = False
            escaped = False
            for index, char in enumerate(value):
                if escaped:
                    escaped = False
                    continue
                if char == "\\" and in_quotes:
                    escaped = True
                    continue
                if char == '"':
                    in_quotes = not in_quotes
                elif not in_quotes:
                    if char == "<":
                        angle_depth += 1
                    elif char == ">" and angle_depth:
                        angle_depth -= 1
                    elif char == "," and angle_depth == 0:
                        item = value[start:index].strip()
                        if item:
                            result.append(item)
                        start = index + 1
            item = value[start:].strip()
            if item:
                result.append(item)
        return result

    def _contact_uri_and_expires(value: str) -> tuple[str | None, int | None, bool]:
        """Return a private in-memory Contact key, Contact expires param and wildcard."""
        token = value.strip()
        if token == "*":
            return None, None, True
        left = token.find("<")
        right = token.find(">", left + 1) if left >= 0 else -1
        if left >= 0 and right > left:
            uri = token[left + 1:right].strip()
            parameters = token[right + 1:]
        else:
            # A bare addr-spec is the URI itself; RFC Contact header parameters
            # require name-addr brackets when parameters are present.
            uri = token
            parameters = ""
        if not uri:
            return None, None, False
        match = re.search(r"(?:^|;)\s*expires\s*=\s*(\d+)", parameters, re.IGNORECASE)
        expiry = int(match.group(1)) if match else None
        return uri, expiry, False

    registrations = []
    for key, group in registrations_by_key.items():
        group.sort(key=lambda item: (item["timestamp"], item["frame"]))
        requests = [
            m for m in group
            if m.get("message_type") == "request" and m.get("method") == "REGISTER"
        ]
        responses = [
            m for m in group
            if m.get("message_type") == "response"
            and (m.get("cseq") or {}).get("method") == "REGISTER"
        ]
        requests.sort(key=lambda item: (item["timestamp"], item["frame"]))
        responses.sort(key=lambda item: (item["timestamp"], item["frame"]))

        registration_transactions = []
        successful_binding_seen = False
        challenge_retry_pairs = []
        # Raw Contact URIs remain in-memory only; public reports use opaque
        # references scoped to this registration group and capture analysis.
        contact_refs: dict[str, str] = {}
        challenge_responses = [m for m in responses if m.get("status_code") in {401, 407}]
        all_request_frames = {m["frame"] for m in requests}

        for request in requests:
            cseq = request.get("cseq") or {}
            tx_key = transaction_key(request)
            tx_group = sorted(
                transactions_by_key.get(tx_key, []),
                key=lambda item: (item["timestamp"], item["frame"]),
            )
            tx_responses = [m for m in tx_group if m.get("message_type") == "response"]
            final_responses = [
                m for m in tx_responses
                if m.get("status_code") is not None and 200 <= m["status_code"] <= 699
            ]
            final = final_responses[-1] if final_responses else None
            expires = request.get("expires")
            contact_values = _sip_header_values(request, "contact")
            contact_items = _split_contact_header_values(contact_values)
            processed_contact_items = contact_items[:32]
            contact_list_truncated = len(contact_items) > len(processed_contact_items)
            requested_bindings: list[dict[str, Any]] = []
            wildcard_contact = False
            contact_expires: list[int] = []
            for contact_value in processed_contact_items:
                contact_uri, contact_expiry, is_wildcard = _contact_uri_and_expires(contact_value)
                if is_wildcard:
                    wildcard_contact = True
                    requested_bindings.append({
                        "contact_ref": "all_contacts",
                        "requested_expires_seconds": expires,
                        "requested_action": (
                            "remove_all" if expires == 0 and len(contact_items) == 1 and not contact_list_truncated
                            else "invalid_wildcard_combination" if len(contact_items) != 1 or contact_list_truncated
                            else "wildcard_without_zero_expiry"
                        ),
                    })
                    continue
                if not contact_uri:
                    continue
                contact_ref = contact_refs.get(contact_uri)
                if contact_ref is None:
                    contact_ref = f"contact-{len(contact_refs) + 1:03d}"
                    contact_refs[contact_uri] = contact_ref
                requested_expiry = contact_expiry if contact_expiry is not None else expires
                if contact_expiry is not None:
                    contact_expires.append(contact_expiry)
                requested_bindings.append({
                    "contact_ref": contact_ref,
                    "requested_expires_seconds": requested_expiry,
                    "requested_action": (
                        "remove" if requested_expiry == 0
                        else "register_or_refresh" if requested_expiry is not None
                        else "requested_expiry_unspecified"
                    ),
                })
            wildcard_contact_valid = (
                wildcard_contact and expires == 0
                and len(contact_items) == 1 and not contact_list_truncated
            )
            wildcard_contact_invalid = wildcard_contact and not wildcard_contact_valid
            wildcard_unregister = wildcard_contact_valid
            specific_contact_removal = (not wildcard_contact) and any(
                item.get("requested_action") == "remove" for item in requested_bindings
            )
            # Removing one Contact binding does not mean that the AoR is
            # globally unregistered. Only the wildcard form removes all bindings.
            unregister_requested = wildcard_unregister
            if wildcard_unregister:
                unregister_scope = "all_bindings"
            elif wildcard_contact_invalid:
                unregister_scope = "invalid_wildcard_request"
            elif specific_contact_removal:
                unregister_scope = "listed_contacts"
            elif expires == 0 and not contact_values:
                unregister_scope = "no_contact_header_not_confirmed"
            else:
                unregister_scope = None
            previous_success = successful_binding_seen
            if final is None:
                request_state = "final_response_not_observed"
            elif 200 <= final["status_code"] < 300:
                request_state = (
                    "unregistration_observed" if unregister_requested
                    else "contact_removal_observed" if specific_contact_removal
                    else "success_observed"
                )
                if unregister_requested:
                    successful_binding_seen = False
                elif not specific_contact_removal:
                    successful_binding_seen = True
            elif final["status_code"] in {401, 407}:
                request_state = "challenge_observed"
            else:
                request_state = "failure_observed"

            granted_contact_values = (
                _sip_header_values(final, "contact")
                if final is not None and 200 <= int(final.get("status_code") or 0) < 300
                else []
            )
            granted_bindings: list[dict[str, Any]] = []
            for contact_value in _split_contact_header_values(granted_contact_values)[:32]:
                contact_uri, granted_expiry, is_wildcard = _contact_uri_and_expires(contact_value)
                if is_wildcard or not contact_uri:
                    continue
                contact_ref = contact_refs.get(contact_uri)
                if contact_ref is None:
                    contact_ref = f"contact-{len(contact_refs) + 1:03d}"
                    contact_refs[contact_uri] = contact_ref
                granted_bindings.append({
                    "contact_ref": contact_ref,
                    "granted_expires_seconds": granted_expiry,
                    "expiry_observed": granted_expiry is not None,
                    "binding_state": (
                        "active" if granted_expiry is not None and granted_expiry > 0
                        else "removed" if granted_expiry == 0
                        else "binding_observed_expiry_unknown"
                    ),
                })
            registration_transactions.append({
                "cseq_number": cseq.get("number"),
                "request_frame": request["frame"],
                "response_frames": [m["frame"] for m in tx_responses],
                "response_codes": [m.get("status_code") for m in tx_responses],
                "final_response_code": final.get("status_code") if final else None,
                "request_state": request_state,
                "request_role": (
                    "unregister" if unregister_requested
                    else "contact_removal" if specific_contact_removal
                    else "refresh" if previous_success else "initial_or_auth_retry"
                ),
                "expires": expires,
                "contact_expires": contact_expires,
                "contact_observed": bool(contact_values),
                "contact_list_truncated": contact_list_truncated,
                "wildcard_contact_valid": wildcard_contact_valid if wildcard_contact else None,
                "requested_bindings": requested_bindings,
                "unregistration_scope": unregister_scope,
                "granted_bindings": granted_bindings,
                "granted_binding_snapshot_status": (
                    "observed" if granted_contact_values else
                    "contact_list_not_observed" if final is not None and 200 <= int(final.get("status_code") or 0) < 300
                    else "not_applicable"
                ),
                "registrar_expires_header": (
                    final.get("expires") if final is not None and 200 <= int(final.get("status_code") or 0) < 300
                    else None
                ),
                "authorization_present": bool(request.get("authorization_present")),
                "proxy_authorization_present": bool(request.get("proxy_authorization_present")),
                "transaction_correlation_quality": next(
                    (item["correlation_quality"] for item in transactions
                     if item["request_frame"] == request["frame"]),
                    "insufficient",
                ),
            })

        for challenge in challenge_responses:
            challenge_cseq = (challenge.get("cseq") or {}).get("number")
            expected_auth = (
                "proxy_authorization_present" if challenge.get("status_code") == 407
                else "authorization_present"
            )
            retries = [
                request for request in requests
                if request["timestamp"] > challenge["timestamp"]
                and (request.get("cseq") or {}).get("number") is not None
                and challenge_cseq is not None
                and (request.get("cseq") or {}).get("number") > challenge_cseq
                and request.get(expected_auth)
            ]
            retry = min(retries, key=lambda item: (item["timestamp"], item["frame"])) if retries else None
            challenge_retry_pairs.append({
                "challenge_frame": challenge["frame"],
                "challenge_code": challenge.get("status_code"),
                "challenge_cseq": challenge_cseq,
                "authenticated_retry_frame": retry["frame"] if retry else None,
                "authenticated_retry_cseq": (retry.get("cseq") or {}).get("number") if retry else None,
                "matched": retry is not None,
            })

        latest_request = requests[-1] if requests else None
        latest_tx = None
        if latest_request:
            latest_tx = next(
                (item for item in registration_transactions if item["request_frame"] == latest_request["frame"]),
                None,
            )
        latest_final_code = latest_tx.get("final_response_code") if latest_tx else None
        previous_success_observed = any(
            item["request_state"] == "success_observed"
            for item in registration_transactions[:-1]
        )
        latest_authenticated_retry = bool(
            latest_tx and (latest_tx.get("authorization_present") or latest_tx.get("proxy_authorization_present"))
        )
        latest_request_after_challenge = bool(
            latest_request and any(
                challenge["timestamp"] < latest_request["timestamp"]
                and (challenge.get("cseq") or {}).get("number") is not None
                and (latest_request.get("cseq") or {}).get("number") is not None
                and (latest_request.get("cseq") or {}).get("number") >
                    (challenge.get("cseq") or {}).get("number")
                for challenge in challenge_responses
            )
        )
        if not requests:
            state = "response_without_request_observed"
        elif latest_final_code is not None and 200 <= latest_final_code < 300:
            state = "unregistration_observed" if latest_tx and latest_tx["request_state"] == "unregistration_observed" else "success_observed"
        elif latest_final_code is not None and latest_final_code in {401, 407}:
            state = "challenge_pending"
        elif latest_final_code is not None and latest_final_code >= 300:
            state = "refresh_failure_observed" if previous_success_observed else "failure_observed"
        elif latest_request and challenge_responses and max(
            challenge_responses, key=lambda item: (item["timestamp"], item["frame"])
        )["timestamp"] > latest_request["timestamp"]:
            state = "challenge_pending"
        elif latest_request_after_challenge and latest_authenticated_retry:
            state = "authenticated_retry_pending"
        elif previous_success_observed:
            state = "refresh_pending"
        else:
            state = "request_pending_or_capture_incomplete"

        retry_frames = sorted({
            pair["authenticated_retry_frame"] for pair in challenge_retry_pairs
            if pair.get("authenticated_retry_frame") is not None
        })
        registrations.append({
            "call_id": key[0],
            "from_uri": key[1],
            "to_uri": key[2],
            "request_count": len(requests),
            "request_frames": [m["frame"] for m in requests],
            "response_frames": [m["frame"] for m in responses],
            "challenge_frames": [m["frame"] for m in challenge_responses],
            "authenticated_retry_frames": retry_frames,
            "challenge_retry_pairs": challenge_retry_pairs,
            "response_codes": [m.get("status_code") for m in responses],
            "challenge_observed": bool(challenge_responses),
            "authenticated_retry_observed": bool(retry_frames),
            "previous_success_observed": previous_success_observed,
            "last_cseq_number": (latest_request.get("cseq") or {}).get("number") if latest_request else None,
            "latest_response_code": latest_final_code,
            "transactions": registration_transactions,
            "latest_granted_bindings": next(
                (
                    item["granted_bindings"]
                    if item["granted_binding_snapshot_status"] == "observed"
                    else None
                    for item in reversed(registration_transactions)
                    if item["final_response_code"] is not None
                    and 200 <= item["final_response_code"] < 300
                ),
                None,
            ),
            "latest_granted_binding_snapshot_status": next(
                (
                    item["granted_binding_snapshot_status"]
                    for item in reversed(registration_transactions)
                    if item["final_response_code"] is not None
                    and 200 <= item["final_response_code"] < 300
                ),
                "not_observed",
            ),
            "state": state,
            "expires_values": [m.get("expires") for m in requests if m.get("expires") is not None],
        })
    registrations.sort(key=lambda item: (item["request_frames"][0] if item["request_frames"] else 10**18))

    sdp_evidence_by_frame: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for negotiation in sdp_negotiations:
        common_evidence = {
            "negotiation_id": negotiation["negotiation_id"],
            "exchange_type": negotiation.get("exchange_type"),
            "early_media": bool(negotiation.get("early_media")),
        }
        sdp_evidence_by_frame[negotiation["offer_frame"]].append({
            **common_evidence, "role": "offer",
        })
        sdp_evidence_by_frame[negotiation["answer_frame"]].append({
            **common_evidence, "role": "answer",
        })

    calls = []
    for call_id, group in calls_by_id.items():
        group.sort(key=lambda item: (item["timestamp"], item["frame"]))
        methods = [
            m.get("method") for m in group
            if m.get("message_type") == "request" and m.get("method")
        ]
        codes = [m.get("status_code") for m in group if m.get("message_type") == "response"]
        initial_invites = [
            m for m in group
            if m.get("message_type") == "request"
            and m.get("method") == "INVITE"
            and m.get("from_tag")
            and not m.get("to_tag")
        ]
        tagged_pairs = sorted({
            tuple(sorted((m.get("from_tag"), m.get("to_tag"))))
            for m in group if m.get("from_tag") and m.get("to_tag")
        })
        dialogs = []
        for tag_a, tag_b in tagged_pairs:
            candidate_roots = [
                root for root in initial_invites
                if root.get("from_tag") in {tag_a, tag_b}
            ]
            root = candidate_roots[0] if candidate_roots else None
            if root:
                initiating_tag = root.get("from_tag")
                responding_tag = tag_b if tag_a == initiating_tag else tag_a
                role_source = "initial_invite_from_to_tags"
            else:
                first_tagged_request = next(
                    (m for m in group
                     if m.get("message_type") == "request"
                     and m.get("from_tag") in {tag_a, tag_b}
                     and m.get("to_tag") in {tag_a, tag_b}
                     and m.get("from_tag") != m.get("to_tag")),
                    None,
                )
                if first_tagged_request:
                    initiating_tag = first_tagged_request.get("from_tag")
                    responding_tag = first_tagged_request.get("to_tag")
                    role_source = "first_observed_tagged_request"
                else:
                    initiating_tag = None
                    responding_tag = None
                    role_source = "insufficient_tag_direction_evidence"

            dialog_messages = [
                m for m in group
                if (
                    m.get("from_tag") and m.get("to_tag")
                    and tuple(sorted((m.get("from_tag"), m.get("to_tag")))) == (tag_a, tag_b)
                )
            ]
            # An initial INVITE has no remote To-tag. Attach only the request(s)
            # whose From-tag and transaction identifiers led to this tagged fork.
            if root and initiating_tag:
                root_key = transaction_key(root)
                dialog_messages.extend(
                    m for m in initial_invites
                    if transaction_key(m) == root_key and m.get("from_tag") == initiating_tag
                )
                # CANCEL belongs to the pending INVITE transaction but has its own
                # CSeq method and receives a separate response. Keep it attached
                # to the originating fork without treating CANCEL/200 as INVITE success.
                root_cseq_number = (root.get("cseq") or {}).get("number")
                root_branch = root.get("via_branch")
                root_sent_by = root.get("via_sent_by")
                related_cancel = [
                    m for m in group
                    if (
                        (m.get("method") == "CANCEL"
                         or (m.get("cseq") or {}).get("method") == "CANCEL")
                        and (m.get("cseq") or {}).get("number") == root_cseq_number
                        and m.get("via_branch") == root_branch
                        and m.get("via_sent_by") == root_sent_by
                        and m.get("from_tag") == initiating_tag
                    )
                ]
                dialog_messages.extend(related_cancel)
            dialog_messages = sorted(
                {item["frame"]: item for item in dialog_messages}.values(),
                key=lambda item: (item["timestamp"], item["frame"]),
            )

            dialog_media_contracts = [
                contract for contract in effective_media_contracts
                if contract.get("call_id") == call_id
                and tuple(contract.get("dialog_tags", [])) == (tag_a, tag_b)
            ]
            early_media_contracts = [
                contract for contract in dialog_media_contracts
                if contract.get("early_media")
            ]
            early_media_summary = {
                "state": (
                    "early_media_active" if any(item.get("active") for item in early_media_contracts)
                    else ("early_media_negotiated_inactive" if early_media_contracts else "not_observed")
                ),
                "offer_frames": sorted({item["offer_frame"] for item in early_media_contracts}),
                "answer_frames": sorted({item["answer_frame"] for item in early_media_contracts}),
                "media_contract_count": len(early_media_contracts),
                "active_media_contract_count": sum(1 for item in early_media_contracts if item.get("active")),
                "effective_from": min(
                    (item["effective_from"] for item in early_media_contracts), default=None
                ),
            }
            reliable_provisionals = [
                m for m in dialog_messages
                if m.get("message_type") == "response"
                and m.get("status_code") is not None
                and 101 <= m["status_code"] < 200
                and _header_has_token(m, "require", "100rel")
                and (m.get("cseq") or {}).get("method") == "INVITE"
            ]
            prack_requests = [
                m for m in dialog_messages
                if m.get("message_type") == "request" and m.get("method") == "PRACK"
            ]
            prack_results = []
            matched_prack_frames = set()
            for provisional in reliable_provisionals:
                invite_cseq = (provisional.get("cseq") or {}).get("number")
                matching_pracks = [
                    request for request in prack_requests
                    if provisional.get("rseq") is not None
                    and (request.get("rack") or {}).get("rseq") == provisional.get("rseq")
                    and (request.get("rack") or {}).get("cseq") == invite_cseq
                    and (request.get("rack") or {}).get("method") == "INVITE"
                    and request.get("from_tag") and request.get("to_tag")
                    and tuple(sorted((request.get("from_tag"), request.get("to_tag")))) == (tag_a, tag_b)
                ]
                prack = matching_pracks[0] if matching_pracks else None
                prack_final = None
                if prack:
                    matched_prack_frames.update(item["frame"] for item in matching_pracks)
                    prack_tx = sorted(
                        transactions_by_key.get(transaction_key(prack), []),
                        key=lambda item: (item["timestamp"], item["frame"]),
                    )
                    prack_final = next(
                        (item for item in reversed(prack_tx)
                         if item.get("message_type") == "response"
                         and item.get("status_code") is not None
                         and 200 <= item["status_code"] <= 699),
                        None,
                    )
                if provisional.get("rseq") is None:
                    prack_state = "rseq_missing_or_invalid"
                elif not prack:
                    prack_state = "prack_not_observed_in_capture"
                elif prack_final is None:
                    prack_state = "prack_response_not_observed"
                elif 200 <= prack_final["status_code"] < 300:
                    prack_state = "prack_2xx_observed"
                else:
                    prack_state = "prack_failure_observed"
                sdp_prack_negotiation = next(
                    (
                        item for item in sdp_negotiations
                        if item.get("exchange_type") == "delayed_offer_reliable_provisional_prack"
                        and item.get("call_id") == call_id
                        and item.get("cseq_number") == invite_cseq
                        and tuple(item.get("dialog_tags", [])) == (tag_a, tag_b)
                        and item.get("offer_rseq") == provisional.get("rseq")
                        and prack is not None
                        and item.get("answer_frame") == prack["frame"]
                    ),
                    None,
                )
                sdp_invite_answer_negotiation = next(
                    (
                        item for item in sdp_negotiations
                        if item.get("exchange_type") == "invite_offer_reliable_provisional_answer"
                        and item.get("call_id") == call_id
                        and item.get("cseq_number") == invite_cseq
                        and tuple(item.get("dialog_tags", [])) == tuple(sorted((tag_a, tag_b)))
                        and item.get("answer_frame") == provisional["frame"]
                    ),
                    None,
                )
                pattern5_negotiation = next(
                    (
                        item for item in sdp_negotiations
                        if item.get("exchange_type") == "pattern_5_prack_offer_200_prack_answer"
                        and item.get("call_id") == call_id
                        and item.get("triggering_reliable_response_frame") == provisional["frame"]
                    ),
                    None,
                )
                preview_record = next(
                    (
                        item for item in sdp_preview_records
                        if item.get("preview_frame") == provisional["frame"]
                    ),
                    None,
                )
                provisional_has_sdp = isinstance(provisional.get("sdp"), dict)
                provisional_sdp_role = (
                    "answer" if sdp_invite_answer_negotiation
                    else ("offer" if sdp_prack_negotiation else
                          ("preview" if preview_record else ("unclassified" if provisional_has_sdp else "none")))
                )
                prack_results.append({
                    "reliable_response_frame": provisional["frame"],
                    "rseq": provisional.get("rseq"),
                    "invite_cseq": invite_cseq,
                    "matching_prack_frame": prack.get("frame") if prack else None,
                    "prack_response_frame": prack_final.get("frame") if prack_final else None,
                    "prack_response_code": prack_final.get("status_code") if prack_final else None,
                    "sdp_observed": provisional_has_sdp,
                    "sdp_message_role": provisional_sdp_role,
                    "sdp_offer_observed": bool(sdp_prack_negotiation),
                    "sdp_offer_frame": sdp_prack_negotiation.get("offer_frame") if sdp_prack_negotiation else None,
                    "sdp_answer_observed": bool(sdp_invite_answer_negotiation),
                    "sdp_answer_frame": (
                        sdp_invite_answer_negotiation.get("answer_frame")
                        if sdp_invite_answer_negotiation else (
                            sdp_prack_negotiation.get("answer_frame") if sdp_prack_negotiation else None
                        )
                    ),
                    "sdp_negotiation_id": (
                        sdp_invite_answer_negotiation.get("negotiation_id")
                        if sdp_invite_answer_negotiation else (
                            sdp_prack_negotiation.get("negotiation_id") if sdp_prack_negotiation else None
                        )
                    ),
                    "sdp_answer_state": (
                        "answer_to_invite_offer_observed" if sdp_invite_answer_negotiation
                        else ("answer_in_prack_observed" if sdp_prack_negotiation
                              else ("preview_waiting_for_reliable_answer" if preview_record else
                                    ("offer_answer_pending" if provisional_has_sdp else "no_sdp")))
                    ),
                    "prack_offer_frame": pattern5_negotiation.get("offer_frame") if pattern5_negotiation else None,
                    "prack_offer_answer_frame": pattern5_negotiation.get("answer_frame") if pattern5_negotiation else None,
                    "prack_offer_negotiation_id": pattern5_negotiation.get("negotiation_id") if pattern5_negotiation else None,
                    "prack_offer_state": "answer_observed" if pattern5_negotiation else (
                        "pending" if prack and isinstance(prack.get("sdp"), dict) else "not_observed"
                    ),
                    "preview_consistent_with_reliable_answer": (
                        preview_record.get("consistent_with_reliable_answer") if preview_record else None
                    ),
                    "state": prack_state,
                })
            unmatched_prack_frames = [
                request["frame"] for request in prack_requests
                if request["frame"] not in matched_prack_frames
            ]
            non_2xx_ack = _non_2xx_ack_facts(dialog_messages)
            timeline = []
            for message in dialog_messages[:2000]:
                # A SIP response retains the request's From/To tag roles but
                # travels in the reverse packet direction.
                is_response = message.get("message_type") == "response"
                if is_response and initiating_tag and message.get("from_tag") == initiating_tag:
                    direction = "responder_to_initiator"
                elif is_response and initiating_tag and message.get("to_tag") == initiating_tag:
                    direction = "initiator_to_responder"
                elif not is_response and initiating_tag and message.get("from_tag") == initiating_tag:
                    direction = "initiator_to_responder"
                elif not is_response and initiating_tag and message.get("to_tag") == initiating_tag:
                    direction = "responder_to_initiator"
                else:
                    direction = "unknown"
                frame_sdp_evidence = sdp_evidence_by_frame.get(message["frame"], [])
                timeline.append({
                    "frame": message["frame"],
                    "timestamp": message["timestamp"],
                    "message": _message_label(message),
                    "sdp_roles": sorted({item["role"] for item in frame_sdp_evidence}),
                    "sdp_negotiation_ids": sorted({item["negotiation_id"] for item in frame_sdp_evidence}),
                    "early_media_negotiated": any(item["early_media"] for item in frame_sdp_evidence),
                    "cseq": message.get("cseq"),
                    "from_tag": message.get("from_tag"),
                    "to_tag": message.get("to_tag"),
                    "via_branch": message.get("via_branch"),
                    "via_sent_by": message.get("via_sent_by"),
                    "rseq": message.get("rseq"),
                    "rack": message.get("rack"),
                    "reliable_100rel": (
                        message.get("message_type") == "response"
                        and _header_has_token(message, "require", "100rel")
                    ),
                    "dialog_direction": direction,
                })
            dialogs.append({
                "dialog_id": f"{call_id}::{initiating_tag or 'unknown'}::{responding_tag or 'unknown'}",
                "local_or_remote_tags": [tag for tag in (tag_a, tag_b) if tag],
                "initiating_tag": initiating_tag,
                "responding_tag": responding_tag,
                "tag_role_source": role_source,
                "tag_role_confidence": "high" if role_source == "initial_invite_from_to_tags" else "limited",
                "initial_invite_frame": root.get("frame") if root else None,
                "message_count": len(dialog_messages),
                "state": _dialog_state(dialog_messages),
                "early_media": early_media_summary,
                "first_frame": min((m["frame"] for m in dialog_messages), default=None),
                "last_frame": max((m["frame"] for m in dialog_messages), default=None),
                "provisional_response_codes": [
                    m.get("status_code") for m in dialog_messages
                    if m.get("message_type") == "response"
                    and m.get("status_code") is not None and 100 <= m["status_code"] < 200
                ],
                "reliable_provisional_responses": prack_results,
                "unmatched_prack_frames": unmatched_prack_frames,
                "non_2xx_ack": non_2xx_ack,
                "timeline": timeline,
            })
        timeline_direction_by_frame = {
            event["frame"]: event.get("dialog_direction", "unknown")
            for dialog in dialogs for event in dialog.get("timeline", [])
        }
        calls.append({
            "call_id": call_id,
            "message_count": len(group),
            "request_methods": sorted(set(methods)),
            "response_codes": codes,
            "dialog_count": len(dialogs),
            "dialogs": dialogs,
            "sdp_revision_count": sum(1 for m in group if m.get("sdp")),
            "first_frame": group[0]["frame"],
            "last_frame": group[-1]["frame"],
            "started_at": group[0]["timestamp"],
            "last_observed_at": group[-1]["timestamp"],
            "state": _call_group_state(dialogs, group),
            "provisional_responses": [
                {
                    "frame": m["frame"],
                    "timestamp": m["timestamp"],
                    "status_code": m.get("status_code"),
                    "reason": m.get("reason"),
                    "reliable": "100rel" in str(((m.get("headers") or {}).get("require") or "")).lower(),
                    "rseq": m.get("rseq"),
                    "sdp_observed": isinstance(m.get("sdp"), dict),
                }
                for m in group
                if m.get("message_type") == "response"
                and m.get("status_code") is not None and 100 <= m["status_code"] < 200
            ],
            "timeline": [
                {"frame": m["frame"], "timestamp": m["timestamp"], "message": _message_label(m),
                 "cseq": m.get("cseq"), "from_tag": m.get("from_tag"), "to_tag": m.get("to_tag"),
                 "via_branch": m.get("via_branch"), "rseq": m.get("rseq"), "rack": m.get("rack"),
                 "sdp_roles": sorted({
                     item["role"] for item in sdp_evidence_by_frame.get(m["frame"], [])
                 }),
                 "early_media_negotiated": any(
                     item["early_media"] for item in sdp_evidence_by_frame.get(m["frame"], [])
                 ),
                 "reliable_100rel": (
                     m.get("message_type") == "response"
                     and _header_has_token(m, "require", "100rel")
                 ),
                 "dialog_direction": timeline_direction_by_frame.get(m["frame"], "unknown")}
                for m in group[:2000]
            ],
        })
    calls.sort(key=lambda item: item["first_frame"])

    # Build media endpoints from every SDP revision. Each m-line remains independent.
    media_sections = []
    for revision_index, revision in enumerate(sdp_revisions):
        for media_index, media in enumerate(revision.get("media", [])):
            connection = media.get("connection") or {}
            address = connection.get("address")
            port = media.get("port")
            if not address or port in (None, 0) or not media.get("rtp_media"):
                continue
            rtp_endpoint = (address, int(port))
            rtcp_connection = media.get("rtcp_connection") or connection
            rtcp_address = rtcp_connection.get("address") or address
            rtcp_port = media.get("rtcp_port")
            media_sections.append({
                "revision_index": revision_index,
                "sdp_frame": revision["frame"],
                "call_id": revision.get("call_id"),
                "media_index": media_index,
                "media": media.get("media"),
                "mid": media.get("mid"),
                "protocol": media.get("protocol"),
                "connection": address,
                "rtp_port": int(port),
                "rtcp_connection": rtcp_address,
                "rtcp_port": int(rtcp_port) if rtcp_port is not None else None,
                "rtcp_port_source": media.get("rtcp_port_source"),
                "direction": media.get("direction"),
                "payload_types": media.get("payload_types", []),
                "rtpmap": media.get("rtpmap", {}),
                "ptime_ms": media.get("ptime_ms"),
                "rtcp_mux": media.get("rtcp_mux", False),
                "rtp_endpoint": rtp_endpoint,
                "rtcp_endpoint": (rtcp_address, int(rtcp_port)) if rtcp_port is not None else None,
            })

    rtp_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    unlinked_rtp_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    rtp_match_mismatch_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    rtp_match_mismatch_contracts: dict[tuple[Any, ...], dict[str, Any]] = {}
    media_direction_counts: dict[tuple[Any, ...], Counter[tuple[Any, ...]]] = defaultdict(Counter)
    confirmed_rtp = 0

    def effective_contracts_at(timestamp: float) -> list[dict[str, Any]]:
        return [
            contract for contract in effective_media_contracts
            if contract.get("active")
            and timestamp >= contract["effective_from"]
            and (
                contract.get("effective_until") is None
                or timestamp < contract["effective_until"]
            )
        ]

    def effective_rtcp_contracts_at(timestamp: float) -> list[dict[str, Any]]:
        return [
            contract for contract in effective_media_contracts
            if (
                contract.get("rtcp_eligible")
                or contract.get("multiport_endpoint_status") == "unknown"
            )
            and timestamp >= contract["effective_from"]
            and (
                contract.get("effective_until") is None
                or timestamp < contract["effective_until"]
            )
        ]

    def media_section_identity(contract: dict[str, Any]) -> tuple[Any, ...]:
        """Keep m-lines distinct within one SDP negotiation.

        A negotiation can contain several media sections. Negotiation identity
        alone is not sufficient to confirm a shared RTP/RTCP endpoint or PT.
        """
        return (
            contract.get("call_id"),
            contract.get("negotiation_id"),
            contract.get("media_index"),
            contract.get("mid"),
        )

    for item in rtp_candidates:
        item["application"].setdefault("rtp_confirmed_by_sdp", False)
        item["application"].setdefault("rtcp_confirmed_by_sdp", False)
        rtp = item.get("rtp") or {}
        if rtp.get("status") != "candidate":
            continue
        endpoints = {
            (item.get("src_ip"), item.get("src_port")),
            (item.get("dst_ip"), item.get("dst_port")),
        }
        payload_type = rtp.get("payload_type")
        timestamp = float(item.get("timestamp", 0.0))
        active_contracts = effective_contracts_at(timestamp)
        endpoint_matches = {
            media_section_identity(contract): contract
            for contract in active_contracts
            if endpoints.intersection(set(contract.get("rtp_endpoints") or []))
        }
        payload_matches = {
            media_section_identity(contract): contract
            for contract in active_contracts
            if contract.get("payload_types")
            and payload_type in set(contract.get("payload_types") or [])
        }
        unknown_payload_contracts = {
            media_section_identity(contract): contract
            for contract in active_contracts
            if not contract.get("payload_types")
        }
        candidate_ips = {item.get("src_ip"), item.get("dst_ip")}
        unresolved_multiport_contracts = {
            media_section_identity(contract): contract
            for contract in active_contracts
            if contract.get("multiport_endpoint_status") == "unknown"
            and candidate_ips.intersection({
                tuple(endpoint)[0]
                for endpoint in (
                    contract.get("offer_rtp_endpoint"),
                    contract.get("answer_rtp_endpoint"),
                )
                if endpoint and len(tuple(endpoint)) == 2 and tuple(endpoint)[0] is not None
            })
            and (
                not contract.get("payload_types")
                or payload_type in set(contract.get("payload_types") or [])
            )
        }
        matched: list[tuple[dict[str, Any], str]] = []
        direction_ambiguous_count = 0
        destination = (item.get("dst_ip"), item.get("dst_port"))
        for contract in active_contracts:
            if not endpoints.intersection(set(contract.get("rtp_endpoints") or [])):
                continue
            if contract.get("payload_types") and payload_type not in contract["payload_types"]:
                continue
            permitted_directions = []
            answer_rtp_destinations = {
                tuple(endpoint) for endpoint in contract.get("answer_rtp_endpoints", [])
            }
            offer_rtp_destinations = {
                tuple(endpoint) for endpoint in contract.get("offer_rtp_endpoints", [])
            }
            if (
                "offerer_to_answerer" in contract.get("rtp_allowed_directions", [])
                and destination in answer_rtp_destinations
            ):
                permitted_directions.append("offerer_to_answerer")
            if (
                "answerer_to_offerer" in contract.get("rtp_allowed_directions", [])
                and destination in offer_rtp_destinations
            ):
                permitted_directions.append("answerer_to_offerer")
            if len(permitted_directions) == 1:
                matched.append((contract, permitted_directions[0]))
            elif len(permitted_directions) > 1:
                direction_ambiguous_count += 1
        unique_matches = {
            media_section_identity(contract): (contract, direction)
            for contract, direction in matched
        }
        if len(unique_matches) == 1:
            matched_contract, matched_rtp_direction = next(iter(unique_matches.values()))
            mapped_codec = (
                matched_contract.get("answer_rtpmap", {}).get(payload_type)
                or matched_contract.get("offer_rtpmap", {}).get(payload_type)
                or {}
            )
            static_codec = {
                0: "PCMU", 3: "GSM", 4: "G723", 5: "DVI4-8000",
                8: "PCMA", 9: "G722", 18: "G729",
            }.get(payload_type)
            item["application"]["rtp_confirmed_by_sdp"] = True
            item["application"]["media_match"] = {
                "negotiation_id": matched_contract["negotiation_id"],
                "offer_frame": matched_contract["offer_frame"],
                "answer_frame": matched_contract["answer_frame"],
                "effective_from": matched_contract["effective_from"],
                "effective_until": matched_contract["effective_until"],
                "media_index": matched_contract["media_index"],
                "mid": matched_contract["mid"],
                "call_id": matched_contract["call_id"],
                "dialog_tags": matched_contract["dialog_tags"],
                "codec": mapped_codec.get("encoding") or static_codec,
                "clock_rate": mapped_codec.get("clock_rate") or (8000 if static_codec else None),
                "rtp_direction": matched_rtp_direction,
            }
            confirmed_rtp += 1
            item["application"]["rtp_classification"] = "RTP"
            packet = next((p for p in packets if p.index == item["frame"]), None)
            if packet is not None:
                for label in ("RTP candidate", "RTP/RTCP candidate"):
                    if label in packet.protocol_stack:
                        packet.protocol_stack[packet.protocol_stack.index(label)] = "RTP"
            key = (
                matched_contract["call_id"], matched_contract["negotiation_id"],
                matched_contract["media_index"], matched_contract["mid"],
                item.get("src_ip"), item.get("src_port"), item.get("dst_ip"), item.get("dst_port"),
                rtp.get("ssrc"), payload_type,
            )
            rtp_groups[key].append(item)
            matched_key = (
                matched_contract["call_id"], matched_contract["negotiation_id"],
                matched_contract["media_index"], matched_contract["mid"],
            )
            media_direction_counts[matched_key][(
                item.get("src_ip"), item.get("src_port"), item.get("dst_ip"), item.get("dst_port")
            )] += 1
        else:
            item["application"]["rtp_confirmed_by_sdp"] = False
            item["application"]["rtp_classification"] = "RTP candidate"
            mismatch_type = None
            mismatch_contract = None
            payload_type_mismatch_contracts = {}
            for candidate_contract in active_contracts:
                expected_endpoints = set(candidate_contract.get("rtp_endpoints") or [])
                if not expected_endpoints or endpoints != expected_endpoints:
                    continue
                permitted_destinations = set()
                permitted_directions = set(candidate_contract.get("rtp_allowed_directions") or [])
                if "offerer_to_answerer" in permitted_directions:
                    permitted_destinations.add(
                        tuple(candidate_contract.get("answer_rtp_endpoint") or ())
                    )
                if "answerer_to_offerer" in permitted_directions:
                    permitted_destinations.add(
                        tuple(candidate_contract.get("offer_rtp_endpoint") or ())
                    )
                if destination not in permitted_destinations:
                    continue
                accepted_payload_types = set(candidate_contract.get("payload_types") or [])
                if accepted_payload_types and payload_type not in accepted_payload_types:
                    payload_type_mismatch_contracts[
                        media_section_identity(candidate_contract)
                    ] = candidate_contract
            if (
                not unique_matches
                and len(payload_type_mismatch_contracts) == 1
                and not unknown_payload_contracts
            ):
                mismatch_type = "payload_type_mismatch_candidate"
                mismatch_contract = next(iter(payload_type_mismatch_contracts.values()))
            elif (
                not unique_matches and not endpoint_matches
                and len(payload_matches) == 1 and not unknown_payload_contracts
            ):
                payload_contract = next(iter(payload_matches.values()))
                if payload_contract.get("rtp_endpoints"):
                    mismatch_type = "endpoint_mismatch_candidate"
                    mismatch_contract = payload_contract

            if mismatch_type and mismatch_contract is not None:
                item["application"]["sdp_match_status"] = mismatch_type
                mismatch_key = (
                    mismatch_type,
                    media_section_identity(mismatch_contract),
                    item.get("src_ip"), item.get("src_port"),
                    item.get("dst_ip"), item.get("dst_port"),
                    rtp.get("ssrc"), payload_type,
                )
                rtp_match_mismatch_groups[mismatch_key].append(item)
                rtp_match_mismatch_contracts[mismatch_key] = mismatch_contract
            else:
                endpoint_candidate_ids = set(endpoint_matches)
                candidate_contract_ids = (
                    endpoint_candidate_ids
                    | set(payload_matches)
                    | set(unknown_payload_contracts)
                )
                unresolved_multiport_ids = set(unresolved_multiport_contracts)
                competing_contract_scope = (
                    bool(endpoint_candidate_ids)
                    and bool(candidate_contract_ids - endpoint_candidate_ids)
                )
                competing_multiport_scope = (
                    bool(unresolved_multiport_ids)
                    and bool(candidate_contract_ids - unresolved_multiport_ids)
                )
                if (
                    len(unique_matches) > 1
                    or len(endpoint_matches) > 1
                    or competing_contract_scope
                    or len(unresolved_multiport_contracts) > 1
                    or competing_multiport_scope
                ):
                    candidate_reason = "ambiguous_effective_sdp_contract"
                elif not active_contracts:
                    candidate_reason = "no_active_sdp_contract"
                elif unresolved_multiport_contracts:
                    candidate_reason = "multiport_endpoint_association_unresolved"
                elif not endpoint_matches:
                    candidate_reason = "endpoint_mismatch"
                elif not payload_matches and unknown_payload_contracts:
                    candidate_reason = "payload_type_mapping_unknown"
                elif not payload_matches:
                    candidate_reason = "payload_type_mismatch"
                elif direction_ambiguous_count:
                    candidate_reason = "direction_ambiguous"
                else:
                    candidate_reason = "direction_not_permitted"

                candidate_counts = {
                    "active_sdp_contract_count": len(active_contracts),
                    "endpoint_candidate_count": len(endpoint_matches),
                    "payload_type_candidate_count": len(payload_matches),
                    "direction_match_candidate_count": len(matched),
                    "direction_ambiguous_candidate_count": direction_ambiguous_count,
                    "unknown_payload_map_count": len(unknown_payload_contracts),
                    "unresolved_multiport_contract_count": sum(
                        contract.get("multiport_endpoint_status") == "unknown"
                        for contract in active_contracts
                    ),
                    "unresolved_multiport_candidate_count": len(unresolved_multiport_contracts),
                }
                item["application"]["sdp_candidate_reason"] = candidate_reason
                item["application"]["sdp_candidate_counts"] = candidate_counts
                item["application"]["sdp_match_status"] = (
                    "multiport_endpoint_association_unresolved"
                    if candidate_reason == "multiport_endpoint_association_unresolved"
                    else (
                        "ambiguous_effective_sdp_contract"
                        if len(unique_matches) > 1
                        else "no_effective_sdp_contract_at_packet_time"
                    )
                )
                # Keep structurally valid RTP candidates visible without assigning
                # them to a call. Specific unique endpoint/PT mismatches are emitted
                # by RTP-MATCH-001; multi-port uncertainty remains explicitly unknown.
                unlinked_key = (
                    item["application"]["sdp_match_status"],
                    candidate_reason,
                    item.get("src_ip"), item.get("src_port"),
                    item.get("dst_ip"), item.get("dst_port"),
                    rtp.get("ssrc"), payload_type,
                )
                unlinked_rtp_groups[unlinked_key].append(item)

    rtcp_type_counts: Counter[str] = Counter()
    confirmed_rtcp_type_counts: Counter[str] = Counter()
    rtcp_receiver_reports = 0
    confirmed_rtcp_receiver_reports = 0
    rtcp_report_blocks = []
    receiver_report_blocks = []
    confirmed_rtcp_report_blocks = []
    confirmed_receiver_report_blocks = []
    confirmed_rtcp = 0
    for item in rtcp_candidates:
        item["application"].setdefault("rtp_confirmed_by_sdp", False)
        item["application"].setdefault("rtcp_confirmed_by_sdp", False)
        rtcp = item.get("rtcp") or {}
        if rtcp.get("status") != "candidate":
            continue
        endpoints = {
            (item.get("src_ip"), item.get("src_port")),
            (item.get("dst_ip"), item.get("dst_port")),
        }
        timestamp = float(item.get("timestamp", 0.0))
        matched = []
        for contract in effective_rtcp_contracts_at(timestamp):
            expected_rtcp_endpoints = set(contract.get("rtcp_endpoints", []))
            if contract.get("rtcp_mux"):
                expected_rtcp_endpoints.update(contract.get("rtp_endpoints", []))
            if endpoints.intersection(expected_rtcp_endpoints):
                matched.append(contract)
        unique_matches = {
            media_section_identity(contract): contract for contract in matched
        }
        if len(unique_matches) == 1:
            matched_contract = next(iter(unique_matches.values()))
            item["application"]["rtcp_confirmed_by_sdp"] = True
            item["application"]["rtcp_classification"] = "RTCP"
            item["application"]["media_match"] = {
                "negotiation_id": matched_contract["negotiation_id"],
                "offer_frame": matched_contract["offer_frame"],
                "answer_frame": matched_contract["answer_frame"],
                "effective_from": matched_contract["effective_from"],
                "effective_until": matched_contract["effective_until"],
                "media_index": matched_contract["media_index"],
                "mid": matched_contract["mid"],
                "call_id": matched_contract["call_id"],
                "dialog_tags": matched_contract["dialog_tags"],
                "offer_rtp_endpoint": matched_contract.get("offer_rtp_endpoint"),
                "answer_rtp_endpoint": matched_contract.get("answer_rtp_endpoint"),
                "offer_rtcp_endpoint": matched_contract.get("offer_rtcp_endpoint"),
                "answer_rtcp_endpoint": matched_contract.get("answer_rtcp_endpoint"),
                "offer_rtp_endpoints": matched_contract.get("offer_rtp_endpoints", []),
                "answer_rtp_endpoints": matched_contract.get("answer_rtp_endpoints", []),
                "offer_rtcp_endpoints": matched_contract.get("offer_rtcp_endpoints", []),
                "answer_rtcp_endpoints": matched_contract.get("answer_rtcp_endpoints", []),
                "multiport_endpoint_status": matched_contract.get("multiport_endpoint_status", "single_port"),
                "payload_types": matched_contract.get("payload_types", []),
                "offer_rtpmap": matched_contract.get("offer_rtpmap", {}),
                "answer_rtpmap": matched_contract.get("answer_rtpmap", {}),
                "rtcp_mux": matched_contract.get("rtcp_mux", False),
            }
            confirmed_rtcp += 1
            packet = next((p for p in packets if p.index == item["frame"]), None)
            if packet is not None:
                for label in ("RTCP candidate", "RTP/RTCP candidate"):
                    if label in packet.protocol_stack:
                        packet.protocol_stack[packet.protocol_stack.index(label)] = "RTCP"
        else:
            item["application"]["rtcp_confirmed_by_sdp"] = False
            item["application"]["rtcp_classification"] = "RTCP candidate"
            unresolved_multiport = any(
                contract.get("multiport_endpoint_status") == "unknown"
                for contract in effective_rtcp_contracts_at(timestamp)
            )
            item["application"]["sdp_match_status"] = (
                "ambiguous_effective_sdp_contract" if len(unique_matches) > 1
                else "multiport_endpoint_association_unresolved" if unresolved_multiport
                else "no_effective_sdp_contract_at_packet_time"
            )
        for rtcp_packet in rtcp.get("packets", []):
            name = rtcp_packet.get("name", "unknown")
            rtcp_type_counts[name] += 1
            reporter_ssrc = rtcp_packet.get("ssrc")
            is_sdp_linked = bool(item["application"].get("rtcp_confirmed_by_sdp"))
            media_match = item["application"].get("media_match") or {}
            if name == "RR":
                rtcp_receiver_reports += 1
            if is_sdp_linked:
                confirmed_rtcp_type_counts[name] += 1
                if name == "RR":
                    confirmed_rtcp_receiver_reports += 1
            if name in {"SR", "RR"}:
                for block in rtcp_packet.get("report_blocks", []):
                    report_evidence = {
                        **block,
                        "report_type": name,
                        "rtcp_packet_offset": rtcp_packet.get("packet_offset"),
                        "rtcp_packet_length": rtcp_packet.get("length"),
                        "reporter_ssrc": reporter_ssrc,
                        "report_target_ssrc": block.get("ssrc"),
                        "frame": item.get("frame"),
                        "timestamp": item.get("timestamp"),
                        "wall_timestamp": item.get("wall_timestamp"),
                        "timestamp_available": item.get("timestamp_available", True),
                        "reporter_ip": item.get("src_ip"),
                        "reporter_port": item.get("src_port"),
                        "peer_ip": item.get("dst_ip"),
                        "peer_port": item.get("dst_port"),
                        "rtcp_confirmed_by_sdp": is_sdp_linked,
                        "media_match": media_match if is_sdp_linked else None,
                    }
                    rtcp_report_blocks.append(report_evidence)
                    if name == "RR":
                        receiver_report_blocks.append(report_evidence)
                    if is_sdp_linked:
                        confirmed_rtcp_report_blocks.append(report_evidence)
                    if is_sdp_linked and name == "RR":
                        confirmed_receiver_report_blocks.append(report_evidence)

    rtp_flows = []
    for key, group in rtp_groups.items():
        media_match = (group[0].get("application") or {}).get("media_match") or {}
        flow = {
            "call_id": key[0], "negotiation_id": key[1],
            "media_index": key[2], "mid": key[3],
            "src_ip": key[4], "src_port": key[5], "dst_ip": key[6], "dst_port": key[7],
            "ssrc": key[8], "payload_type": key[9],
            "codec": media_match.get("codec"),
            "clock_rate": media_match.get("clock_rate"),
            "media_match": media_match,
            **_sequence_stats(group),
            "first_packet_frame": group[0]["frame"],
            "last_packet_frame": group[-1]["frame"],
            "evidence_frames": [item["frame"] for item in group[:32]],
        }
        rtp_flows.append(flow)
    rtp_flows.sort(key=lambda item: (-item["packet_count"], item["src_ip"] or ""))

    # Resolve each RTCP report target against the RTP SSRC observed in the same
    # negotiated media revision. Jitter is in RTP clock ticks; convert only when
    # the referenced stream supplies an unambiguous clock rate.
    for report in confirmed_rtcp_report_blocks:
        media_match = report.get("media_match") or {}
        call_id = media_match.get("call_id")
        negotiation_id = media_match.get("negotiation_id")
        media_index = media_match.get("media_index")
        mid = media_match.get("mid")
        target_ssrc = report.get("report_target_ssrc")
        matched_streams = [
            flow for flow in rtp_flows
            if flow.get("call_id") == call_id
            and flow.get("negotiation_id") == negotiation_id
            and flow.get("media_index") == media_index
            and flow.get("mid") == mid
            and flow.get("ssrc") == target_ssrc
        ]
        reporter_endpoint = (report.get("reporter_ip"), report.get("reporter_port"))
        offer_rtcp_endpoint = tuple(media_match.get("offer_rtcp_endpoint") or ())
        answer_rtcp_endpoint = tuple(media_match.get("answer_rtcp_endpoint") or ())
        offer_rtp_endpoint = tuple(media_match.get("offer_rtp_endpoint") or ())
        answer_rtp_endpoint = tuple(media_match.get("answer_rtp_endpoint") or ())
        expected_offer_rtcp_endpoints = {
            tuple(endpoint)
            for endpoint in (media_match.get("offer_rtcp_endpoints") or [])
            if isinstance(endpoint, (tuple, list)) and len(endpoint) == 2
        }
        expected_answer_rtcp_endpoints = {
            tuple(endpoint)
            for endpoint in (media_match.get("answer_rtcp_endpoints") or [])
            if isinstance(endpoint, (tuple, list)) and len(endpoint) == 2
        }
        expected_offer_rtp_endpoints = {
            tuple(endpoint)
            for endpoint in (media_match.get("offer_rtp_endpoints") or [])
            if isinstance(endpoint, (tuple, list)) and len(endpoint) == 2
        }
        expected_answer_rtp_endpoints = {
            tuple(endpoint)
            for endpoint in (media_match.get("answer_rtp_endpoints") or [])
            if isinstance(endpoint, (tuple, list)) and len(endpoint) == 2
        }
        if not expected_offer_rtcp_endpoints and len(offer_rtcp_endpoint) == 2:
            expected_offer_rtcp_endpoints.add(offer_rtcp_endpoint)
        if not expected_answer_rtcp_endpoints and len(answer_rtcp_endpoint) == 2:
            expected_answer_rtcp_endpoints.add(answer_rtcp_endpoint)
        if not expected_offer_rtp_endpoints and len(offer_rtp_endpoint) == 2:
            expected_offer_rtp_endpoints.add(offer_rtp_endpoint)
        if not expected_answer_rtp_endpoints and len(answer_rtp_endpoint) == 2:
            expected_answer_rtp_endpoints.add(answer_rtp_endpoint)
        if media_match.get("rtcp_mux"):
            expected_offer_rtcp_endpoints.update(expected_offer_rtp_endpoints)
            expected_answer_rtcp_endpoints.update(expected_answer_rtp_endpoints)

        reporter_is_offerer = reporter_endpoint in expected_offer_rtcp_endpoints
        reporter_is_answerer = reporter_endpoint in expected_answer_rtcp_endpoints
        reporter_side = (
            "offerer" if reporter_is_offerer and not reporter_is_answerer
            else (
                "answerer" if reporter_is_answerer and not reporter_is_offerer
                else "unresolved"
            )
        )
        report["reporter_side"] = reporter_side

        # An RR/SR report block describes an RTP source received by the
        # reporter. Resolve that direction using both negotiated endpoint
        # pairs, not the reporter IP alone: the two SDP media endpoints may
        # share an IP while using distinct RTP/RTCP ports (or an SSRC may be
        # reused by competing directional candidates).
        expected_inbound_sources: set[tuple[Any, ...]] = set()
        expected_inbound_destinations: set[tuple[Any, ...]] = set()
        if media_match.get("multiport_endpoint_status") != "unknown":
            if reporter_side == "offerer":
                expected_inbound_sources = expected_answer_rtp_endpoints
                expected_inbound_destinations = expected_offer_rtp_endpoints
            elif reporter_side == "answerer":
                expected_inbound_sources = expected_offer_rtp_endpoints
                expected_inbound_destinations = expected_answer_rtp_endpoints
        matching_destination_streams = [
            flow for flow in matched_streams
            if (flow.get("src_ip"), flow.get("src_port")) in expected_inbound_sources
            and (flow.get("dst_ip"), flow.get("dst_port")) in expected_inbound_destinations
        ]
        observed_clock_rates = {
            flow.get("clock_rate") for flow in matched_streams
            if flow.get("clock_rate") is not None
        }
        negotiated_clock_rates = set()
        for payload_type in media_match.get("payload_types", []):
            mapping = (
                (media_match.get("answer_rtpmap") or {}).get(payload_type)
                or (media_match.get("offer_rtpmap") or {}).get(payload_type)
                or {}
            )
            clock_rate = mapping.get("clock_rate")
            if clock_rate is not None:
                negotiated_clock_rates.add(clock_rate)
        clock_rates = observed_clock_rates or negotiated_clock_rates
        report["reported_stream_count"] = len(matched_streams)
        report["reported_stream_direction"] = (
            "inbound_to_reporter" if matching_destination_streams
            else ("stream_observed_but_reporter_direction_unresolved" if matched_streams else "target_stream_not_observed")
        )
        report["reported_stream_evidence_frames"] = sorted({
            frame for flow in matching_destination_streams or matched_streams
            for frame in flow.get("evidence_frames", [])
        })[:32]
        report["clock_rate"] = next(iter(clock_rates)) if len(clock_rates) == 1 else None
        report["interarrival_jitter_ticks"] = report.get("interarrival_jitter")
        report["interarrival_jitter_ms"] = (
            report["interarrival_jitter"] * 1000.0 / report["clock_rate"]
            if report.get("interarrival_jitter") is not None and report.get("clock_rate")
            else None
        )
        report["fraction_lost_percent"] = (
            report["fraction_lost"] * 100.0 / 256.0
            if report.get("fraction_lost") is not None else None
        )

    # Media-only candidate flows deliberately carry no inferred Call-ID,
    # codec or SDP direction. Sequence counters remain capture observations.
    rtp_unlinked_flows = []
    for key, group in unlinked_rtp_groups.items():
        count_names = (
            "active_sdp_contract_count",
            "endpoint_candidate_count",
            "payload_type_candidate_count",
            "direction_match_candidate_count",
            "direction_ambiguous_candidate_count",
            "unknown_payload_map_count",
            "unresolved_multiport_contract_count",
            "unresolved_multiport_candidate_count",
        )
        candidate_counts = {
            name: max(
                int(((item.get("application") or {}).get("sdp_candidate_counts") or {}).get(name, 0) or 0)
                for item in group
            )
            for name in count_names
        }
        flow = {
            "classification": "unlinked_rtp_candidate",
            "sdp_match_status": key[0],
            "sdp_candidate_reason": key[1],
            "sdp_candidate_counts": candidate_counts,
            "src_ip": key[2], "src_port": key[3],
            "dst_ip": key[4], "dst_port": key[5],
            "ssrc": key[6], "payload_type": key[7],
            "codec": None, "clock_rate": None,
            **_sequence_stats(group),
            "evidence_frames": [item["frame"] for item in group[:32]],
        }
        rtp_unlinked_flows.append(flow)
    rtp_unlinked_flows.sort(
        key=lambda item: (-item["packet_count"], item["src_ip"] or "", item["dst_ip"] or "")
    )

    # Distinguish a unique SDP endpoint or PT mismatch from a fully unlinked
    # media-only candidate. These remain candidates, never confirmed MediaLegs.
    rtp_match_mismatch_flows = []
    for key, group in rtp_match_mismatch_groups.items():
        contract = rtp_match_mismatch_contracts[key]
        expected_endpoints = sorted(
            set(contract.get("rtp_endpoints") or []),
            key=lambda endpoint: (str(endpoint[0]), int(endpoint[1])),
        )
        rtp_match_mismatch_flows.append({
            "classification": "rtp_" + key[0],
            "mismatch_type": key[0],
            "media_index": contract.get("media_index"),
            "mid": contract.get("mid"),
            "offer_frame": contract.get("offer_frame"),
            "answer_frame": contract.get("answer_frame"),
            "expected_rtp_endpoints": [
                {"ip": address, "port": port} for address, port in expected_endpoints
            ],
            "accepted_payload_types": sorted(set(contract.get("payload_types") or [])),
            "src_ip": key[2], "src_port": key[3],
            "dst_ip": key[4], "dst_port": key[5],
            "ssrc": key[6], "payload_type": key[7],
            "packet_count": len(group),
            "evidence_frames": [item["frame"] for item in group[:32]],
            "evidence_count": len(group),
            "evidence_truncated": len(group) > 32,
        })
    rtp_match_mismatch_flows.sort(
        key=lambda item: (
            item["mismatch_type"], item["src_ip"] or "", item["src_port"] or 0,
            item["dst_ip"] or "", item["dst_port"] or 0, item["ssrc"] or 0,
        )
    )

    # Diameter transaction matching is scoped to one SCTP association
    # generation, the application/command/Hop-by-Hop tuple and reversed peers.
    # End-to-End identifiers are retained as an independent consistency check.
    diameter_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for item in diameter_messages:
        dia = item.get("diameter", {})
        sctp_message = item.get("sctp_message") or {}
        association_id = sctp_message.get("association_id")
        key = (
            association_id,
            dia.get("application_id"), dia.get("command_code"), dia.get("hop_by_hop"),
            tuple(sorted(((item.get("src_ip"), item.get("src_port")),
                          (item.get("dst_ip"), item.get("dst_port"))))),
        )
        diameter_groups[key].append(item)
    diameter_transactions = []
    for key, group in diameter_groups.items():
        requests = [item for item in group if item["diameter"].get("request")]
        answers = [item for item in group if not item["diameter"].get("request")]
        sample = group[0]["diameter"]
        request_e2e = sorted({
            item["diameter"].get("end_to_end") for item in requests
            if item["diameter"].get("end_to_end") is not None
        })
        answer_e2e = sorted({
            item["diameter"].get("end_to_end") for item in answers
            if item["diameter"].get("end_to_end") is not None
        })
        e2e_consistent = (
            not requests or not answers
            or set(request_e2e) == set(answer_e2e)
        )
        transaction_state = (
            "answer_identifier_mismatch" if requests and answers and not e2e_consistent
            else "answered_observed" if answers
            else "request_without_answer_in_capture" if requests
            else "answer_only_in_capture"
        )
        diameter_transactions.append({
            "association_id": key[0],
            "application_id": key[1],
            "command_code": key[2],
            "command_name": sample.get("command_name"),
            "hop_by_hop": key[3],
            "end_to_end": {
                "request_ids": request_e2e,
                "answer_ids": answer_e2e,
                "consistent": e2e_consistent,
            },
            "request_frames": [item["frame"] for item in requests],
            "answer_frames": [item["frame"] for item in answers],
            "result_codes": [
                code for item in answers for code in item["diameter"].get("result_codes", [])
            ],
            "state": transaction_state,
            "avp_names": sorted({
                avp.get("name") for item in group for avp in item["diameter"].get("avps", [])
            }),
        })
    diameter_transactions.sort(key=lambda item: (
        item["request_frames"][0] if item["request_frames"] else item["answer_frames"][0]
    ))

    communication_diagnostics = []
    session_timer_422_records: list[dict[str, Any]] = []

    def session_timer_context(message: dict[str, Any]) -> tuple[Any, ...]:
        call_id = message.get("call_id")
        from_tag, to_tag = message.get("from_tag"), message.get("to_tag")
        if from_tag and to_tag:
            return ("dialog", call_id, tuple(sorted((str(from_tag), str(to_tag)))))
        return ("initial_invite", call_id)

    def required_min_se_before_422(
        request: dict[str, Any], response: dict[str, Any], request_method: str
    ) -> int:
        """Return RFC 4028's largest applicable minimum known before this retry."""
        minimums = [90]
        response_time = (response["timestamp"], response["frame"])
        context = session_timer_context(request)
        if context[0] == "dialog":
            for message in sip_messages:
                if message.get("call_id") != request.get("call_id"):
                    continue
                if session_timer_context(message) != context:
                    continue
                if (message["timestamp"], message["frame"]) > response_time:
                    continue
                method = ((message.get("cseq") or {}).get("method") or message.get("method"))
                if message.get("message_type") == "response" and message.get("status_code") == 422:
                    # A response To-tag alone does not prove that the request
                    # established a Dialog. Initial INVITE 422 responses may
                    # carry a To-tag but remain in the pre-Dialog Call-ID scope.
                    response_transaction = transactions_by_key.get(transaction_key(message), [])
                    established_dialog_request = any(
                        item.get("message_type") == "request"
                        and item.get("from_tag") and item.get("to_tag")
                        and tuple(sorted((str(item.get("from_tag")), str(item.get("to_tag"))))) == context[2]
                        for item in response_transaction
                    )
                    if not established_dialog_request:
                        continue
                    value = message.get("min_se_seconds")
                    if value is not None:
                        minimums.append(int(value))
                elif message.get("message_type") == "request" and method in {"INVITE", "UPDATE"}:
                    value = message.get("min_se_seconds")
                    if value is not None:
                        minimums.append(int(value))
        elif request_method == "INVITE":
            # Before a Dialog exists, RFC 4028 §7.4 uses all 422 Min-SE values
            # returned for INVITEs with the same Call-ID.
            for candidate_key, candidate_group in transactions_by_key.items():
                if candidate_key[0] != request.get("call_id") or candidate_key[4] != "INVITE":
                    continue
                candidate_requests = [
                    item for item in candidate_group
                    if item.get("message_type") == "request"
                    and item.get("method") == "INVITE"
                    and not item.get("to_tag")
                    and item.get("from_tag") == request.get("from_tag")
                ]
                if not candidate_requests:
                    continue
                for message in candidate_group:
                    if (
                        message.get("message_type") == "response"
                        and message.get("status_code") == 422
                        and (message["timestamp"], message["frame"]) <= response_time
                    ):
                        value = message.get("min_se_seconds")
                        if value is not None:
                            minimums.append(int(value))
        return max(minimums)

    for tx_key, tx_group in transactions_by_key.items():
        tx_group.sort(key=lambda item: (item["timestamp"], item["frame"]))
        requests = [
            item for item in tx_group
            if item.get("message_type") == "request"
            and ((item.get("cseq") or {}).get("method") or item.get("method")) in {"INVITE", "UPDATE"}
        ]
        responses_422 = [
            item for item in tx_group
            if item.get("message_type") == "response" and item.get("status_code") == 422
        ]
        for request in requests:
            request_method = (request.get("cseq") or {}).get("method") or request.get("method")
            request_cseq = (request.get("cseq") or {}).get("number")
            if request.get("session_expires_seconds") is None or request_cseq is None:
                continue
            for response in responses_422:
                if (response["timestamp"], response["frame"]) <= (request["timestamp"], request["frame"]):
                    continue
                if response.get("from_tag") != request.get("from_tag"):
                    continue
                if request.get("to_tag") and response.get("to_tag") != request.get("to_tag"):
                    continue
                response_min_se = response.get("min_se_seconds")
                response_headers = response.get("headers") or {}
                response_min_values = response_headers.get("min-se")
                response_min_present = response_min_values is not None
                response_min_duplicate = isinstance(response_min_values, list) and len(response_min_values) != 1
                required_min_se = required_min_se_before_422(request, response, request_method)
                record: dict[str, Any] = {
                    "call_id": tx_key[0],
                    "method": request_method,
                    "cseq_number": request_cseq,
                    "dialog_from_tag": request.get("from_tag"),
                    "dialog_to_tag": request.get("to_tag"),
                    "request_frame": request["frame"],
                    "response_frame": response["frame"],
                    "request_session_expires_seconds": request.get("session_expires_seconds"),
                    "request_session_expires_refresher": request.get("session_expires_refresher"),
                    "response_min_se_seconds": response_min_se,
                    "required_min_se_seconds": required_min_se,
                    "retry_frame": None,
                    "retry_cseq_number": None,
                    "retry_session_expires_seconds": None,
                    "retry_min_se_seconds": None,
                    "retry_min_se_present": None,
                    "retry_response_frame": None,
                    "retry_response_code": None,
                }
                if not response_min_present:
                    record["state"] = "422_missing_min_se"
                    session_timer_422_records.append(record)
                    continue
                if response_min_duplicate or response_min_se is None:
                    record["state"] = "422_invalid_min_se"
                    session_timer_422_records.append(record)
                    continue
                if response_min_se < 90:
                    record["state"] = "422_min_se_below_90"
                    session_timer_422_records.append(record)
                    continue

                retry_candidates = [
                    item for item in sip_messages
                    if item.get("message_type") == "request"
                    and item.get("call_id") == request.get("call_id")
                    and ((item.get("cseq") or {}).get("method") or item.get("method")) == request_method
                    and (item.get("cseq") or {}).get("number") == request_cseq + 1
                    and item.get("from_tag") == request.get("from_tag")
                    and item.get("to_tag") == request.get("to_tag")
                    and item.get("from_uri") == request.get("from_uri")
                    and item.get("to_uri") == request.get("to_uri")
                    and (item["timestamp"], item["frame"]) > (response["timestamp"], response["frame"])
                ]
                retry = min(retry_candidates, key=lambda item: (item["timestamp"], item["frame"])) if retry_candidates else None
                if retry is None:
                    record["state"] = "retry_not_observed_in_capture"
                else:
                    record["retry_frame"] = retry["frame"]
                    record["retry_cseq_number"] = (retry.get("cseq") or {}).get("number")
                    record["retry_session_expires_seconds"] = retry.get("session_expires_seconds")
                    record["retry_min_se_seconds"] = retry.get("min_se_seconds")
                    retry_headers = retry.get("headers") or {}
                    retry_min_values = retry_headers.get("min-se")
                    record["retry_min_se_present"] = retry_min_values is not None
                    retry_min_duplicate = isinstance(retry_min_values, list) and len(retry_min_values) != 1
                    retry_tx = transactions_by_key.get(transaction_key(retry), [])
                    retry_responses = [
                        item for item in retry_tx
                        if item.get("message_type") == "response"
                        and (item["timestamp"], item["frame"]) > (retry["timestamp"], retry["frame"])
                        and item.get("status_code") is not None
                    ]
                    if retry_responses:
                        retry_final = next(
                            (item for item in retry_responses if item.get("status_code", 0) >= 200),
                            retry_responses[0],
                        )
                        record["retry_response_frame"] = retry_final["frame"]
                        record["retry_response_code"] = retry_final.get("status_code")

                    retry_session_expires = retry.get("session_expires_seconds")
                    retry_min_se = retry.get("min_se_seconds")
                    if not record["retry_min_se_present"]:
                        record["state"] = "retry_min_se_missing"
                    elif retry_min_duplicate or retry_min_se is None:
                        record["state"] = "retry_min_se_invalid"
                    elif retry_min_se < required_min_se:
                        record["state"] = "retry_below_required_minimum"
                    elif retry_session_expires is None:
                        record["state"] = "retry_timer_fields_not_observed"
                    elif retry_session_expires < required_min_se:
                        record["state"] = "retry_below_required_minimum"
                    else:
                        record["state"] = "retry_meets_observed_minimum"
                session_timer_422_records.append(record)

    for timer_record in session_timer_422_records:
        state = timer_record.get("state")
        if state == "422_missing_min_se":
            code = "IMS_SIP_SESSION_TIMER_422_MIN_SE_MISSING"
            severity = "warning"
            detail = (
                "A matching SIP 422 Session Interval Too Small response was observed, but the required Min-SE "
                "header was not present in the parsed response headers."
            )
            recommendation = "Inspect the complete 422 response bytes and verify that Min-SE is present as required by RFC 4028; check SIP framing, header truncation and duplicate/conflicting headers before attributing a peer defect."
        elif state == "422_invalid_min_se":
            code = "IMS_SIP_SESSION_TIMER_422_MIN_SE_INVALID"
            severity = "warning"
            detail = "The matching 422 response contained a Min-SE header, but its delta-seconds value could not be parsed or the header was duplicated."
            recommendation = "Inspect the raw Min-SE field, duplicate headers and SIP framing before attributing the invalid value to the peer."
        elif state == "422_min_se_below_90":
            code = "IMS_SIP_SESSION_TIMER_MIN_SE_BELOW_90"
            severity = "warning"
            detail = (
                f"The matching 422 response carried Min-SE {timer_record.get('response_min_se_seconds')} seconds. "
                "RFC 4028 requires Min-SE values in requests and responses to be at least 90 seconds."
            )
            recommendation = "Verify the complete 422 response and Min-SE value; check for malformed or duplicate Min-SE headers before attributing the value to the peer."
        elif state == "retry_min_se_missing":
            code = "IMS_SIP_SESSION_TIMER_RETRY_MIN_SE_MISSING"
            severity = "warning"
            detail = (
                "A next-CSeq retry was observed after the 422 response, but the retry request did not contain "
                "the Min-SE header required by RFC 4028 §7.4."
            )
            recommendation = "Verify the retry is the same Call-ID/From/To and method with the next CSeq, then inspect the complete header block. A truncated or partial request may hide Min-SE."
        elif state == "retry_min_se_invalid":
            code = "IMS_SIP_SESSION_TIMER_RETRY_MIN_SE_INVALID"
            severity = "warning"
            detail = (
                "A Min-SE header was present in the next-CSeq retry, but its delta-seconds value could not be parsed or the header was duplicated."
            )
            recommendation = "Inspect the Min-SE raw field, duplicate headers and framing before attributing the invalid value to the peer."
        elif state == "retry_below_required_minimum":
            code = "IMS_SIP_SESSION_TIMER_RETRY_BELOW_MINIMUM"
            severity = "warning"
            detail = (
                f"The next-CSeq retry used Min-SE {timer_record.get('retry_min_se_seconds')} seconds and "
                f"Session-Expires {timer_record.get('retry_session_expires_seconds')} seconds; the minimum "
                f"known before this 422 retry was {timer_record.get('required_min_se_seconds')} seconds."
            )
            recommendation = "Compare the retry against the largest Min-SE observed so far for this Call-ID (before a Dialog exists) or for this Dialog (after establishment), and verify the retry Session-Expires and final response."
        elif state == "retry_timer_fields_not_observed":
            code = "IMS_SIP_SESSION_TIMER_422_OBSERVED"
            severity = "info"
            detail = "A new same-dialog request with the next CSeq was observed after 422 with a valid Min-SE, but its Session-Expires value was not available to verify the session interval."
            recommendation = "Inspect the complete retry request and its final response. Session-Expires on an in-dialog refresh is recommended; do not infer session-timer acceptance from the request alone."
        elif state == "retry_meets_observed_minimum":
            code = "IMS_SIP_SESSION_TIMER_422_OBSERVED"
            severity = "info"
            detail = (
                f"The request's Session-Expires was {timer_record.get('request_session_expires_seconds')} seconds; "
                f"the matching 422 advertised Min-SE {timer_record.get('response_min_se_seconds')} seconds. "
                f"A new CSeq retry used Session-Expires {timer_record.get('retry_session_expires_seconds')} "
                f"seconds and Min-SE {timer_record.get('retry_min_se_seconds')} seconds; the largest "
                f"minimum observed before the retry was {timer_record.get('required_min_se_seconds')} seconds."
            )
            recommendation = "Verify the retry's matching final response and, when accepted, the Session-Expires value and refresher role in the 2xx response. A 422 followed by a compliant retry is session-timer negotiation, not by itself a media-path fault."
        else:
            code = "IMS_SIP_SESSION_TIMER_422_OBSERVED"
            severity = "info"
            detail = (
                f"The {timer_record.get('method')} request with Session-Expires "
                f"{timer_record.get('request_session_expires_seconds')} seconds received a matching 422 "
                f"with Min-SE {timer_record.get('response_min_se_seconds')} seconds. No matching next-CSeq retry "
                "was observed in this capture window."
            )
            recommendation = "Check whether the endpoint retries the request with the required Min-SE and Session-Expires values, then inspect the new transaction's final response. Absence of that retry in this capture is not proof that the endpoint never retried."
        evidence = [
            frame for frame in (
                timer_record.get("request_frame"),
                timer_record.get("response_frame"),
                timer_record.get("retry_frame"),
                timer_record.get("retry_response_frame"),
            ) if frame is not None
        ]
        communication_diagnostics.append({
            "severity": severity,
            "code": code,
            "confidence": "high" if state in {
                "422_missing_min_se", "422_invalid_min_se", "422_min_se_below_90",
                "retry_min_se_missing", "retry_min_se_invalid", "retry_below_required_minimum",
            } else "medium",
            "title": "SIP session timer minimum interval negotiation (422)",
            "detail": detail,
            "recommendation": recommendation,
            "standard": "RFC 4028 §§5–7.4",
            "evidence": evidence,
            "caveats": [
                "A 422 is a valid SIP session-timer response, not by itself proof that a call failed or media was interrupted.",
                "A single capture point cannot prove that no retry occurred on another path or outside the capture window.",
                "The required minimum uses 90 seconds plus all earlier applicable Min-SE values observed on this Call-ID or Dialog; later, unseen proxy requirements cannot be inferred."
            ],
            "metrics": {
                "request_session_expires_seconds": timer_record.get("request_session_expires_seconds"),
                "response_min_se_seconds": timer_record.get("response_min_se_seconds"),
                "required_min_se_seconds": timer_record.get("required_min_se_seconds"),
                "retry_session_expires_seconds": timer_record.get("retry_session_expires_seconds"),
                "retry_min_se_seconds": timer_record.get("retry_min_se_seconds"),
                "retry_response_code": timer_record.get("retry_response_code"),
            },
        })

    for preview in sdp_preview_records:
        if preview.get("consistent_with_reliable_answer") is False:
            communication_diagnostics.append({
                "severity": "warning",
                "code": "IMS_SDP_PREVIEW_FINAL_MISMATCH",
                "confidence": "high",
                "title": "Unreliable provisional SDP preview differs from the reliable INVITE answer",
                "detail": (
                    "An unreliable provisional response carried an SDP preview that differs from the first reliable "
                    "non-failure SDP answer for the same INVITE transaction and Dialog. The reliable answer is used "
                    "for the effective media contract; the preview does not activate or replace that contract."
                ),
                "recommendation": "Compare the preview and reliable answer m-lines, media endpoints, direction, codec/PT mapping and origin version. Check the SIP proxy/SBC path for SDP rewriting or inconsistent provisional response generation.",
                "standard": "RFC 6337 §3.1.1; RFC 3261 §13.2.1",
                "evidence": [
                    frame for frame in (
                        preview.get("offer_frame"),
                        preview.get("preview_frame"),
                        preview.get("reliable_answer_frame"),
                    ) if frame is not None
                ],
                "caveats": [
                    "The finding identifies inconsistent SDP descriptions in one observed transaction; it does not by itself identify which network element modified the SDP.",
                    "Only the first reliable non-failure response SDP is treated as the real answer for this INVITE offer/answer exchange."
                ],
            })
    for pending in pending_sdp_negotiations:
        if pending.get("status") == "offer_answer_rejected_491_glare":
            method = pending.get("method") or "in-dialog request"
            communication_diagnostics.append({
                "severity": "info",
                "code": "IMS_SDP_OFFER_REJECTED_491_GLARE",
                "confidence": "high",
                "title": "In-dialog SDP offer received 491 Request Pending (glare)",
                "detail": (
                    f"The {method} transaction received a matching 491 final response in the same Dialog. "
                    "The response is not an SDP Answer and does not activate the proposed media revision; "
                    "the previously accepted session parameters remain in effect."
                ),
                "recommendation": (
                    "Compare both directions of in-dialog INVITE/UPDATE signaling for overlapping outstanding "
                    "offers. Let the endpoint follow its SIP glare retry policy, then verify any later retry with "
                    "a new CSeq and its own final response/SDP answer. Do not treat this response as a codec or RTP-path failure."
                ),
                "standard": "RFC 3261 §§14.1–14.2; RFC 3311 §§5.2–5.3",
                "evidence": [
                    frame for frame in (pending.get("frame"), pending.get("response_frame"))
                    if frame is not None
                ],
                "caveats": [
                    "The 491 response confirms the transaction outcome, but a single capture cannot prove which peer originated the competing offer or whether a later retry succeeded.",
                    "Retry delay is not inferred because Call-ID ownership and endpoint timer policy are not established by this finding."
                ],
            })
    for ignored in sdp_ignored_response_records:
        if ignored.get("role") == "ignored_after_reliable_answer":
            communication_diagnostics.append({
                "severity": "info",
                "code": "IMS_SDP_RESPONSE_AFTER_RELIABLE_ANSWER",
                "confidence": "high",
                "title": "Later INVITE response SDP was ignored after the reliable answer",
                "detail": (
                    "An SDP body was observed in a later response to the same INVITE after the first reliable "
                    "non-failure SDP answer had already completed the offer/answer exchange."
                ),
                "recommendation": "Inspect the SIP ladder and compare the later response with the first reliable answer; verify that the UAS/proxy does not restart or replace the completed INVITE offer/answer exchange in a subsequent response.",
                "standard": "RFC 6337 §3.1.1",
                "evidence": [ignored.get("answer_frame"), ignored.get("frame")],
                "caveats": ["The later SDP is retained as observed evidence but is not used to create or replace an effective media contract."]
            })
    for pending in pending_sdp_negotiations:
        if str(pending.get("status", "")).startswith("prack_offer_"):
            communication_diagnostics.append({
                "severity": "warning" if pending.get("status") != "prack_offer_answer_pending_200_prack" else "info",
                "code": "IMS_CALL_PRACK_PATTERN5_NOT_ESTABLISHED",
                "confidence": "medium",
                "title": "PRACK SDP offer did not complete a valid RFC 6337 Pattern 5 exchange",
                "detail": pending.get("reason", "The PRACK offer could not be linked to a completed reliable INVITE offer/answer exchange."),
                "recommendation": "Verify the PRACK RAck RSeq/CSeq/method against the earlier reliable 1xx, confirm that this 1xx carried the answer to the INVITE offer, and inspect the 2xx response to the PRACK transaction.",
                "standard": "RFC 6337 §§2.2, 3.2; RFC 3262 §§4–5",
                "evidence": [
                    frame for frame in (
                        pending.get("frame"),
                        pending.get("reliable_response_frame"),
                    ) if frame is not None
                ],
                "caveats": ["A related reliable response or PRACK response may be outside the capture window or absent at this observation point."]
            })
    # A deliberately conservative media-sequence threshold: one confirmed
    # SDP-linked SSRC/PT/direction flow, at least 10 packets, then at least
    # 3 sequence-gap candidates or 2 duplicate / out-of-order candidates.
    # This is a capture-point observation, not a packet-loss verdict.
    for flow in rtp_flows:
        packet_count = int(flow.get("packet_count") or 0)
        gap_count = int(flow.get("sequence_gap_candidates") or 0)
        duplicate_count = int(flow.get("duplicate_sequence_candidates") or 0)
        reorder_count = int(flow.get("out_of_order_candidates") or 0)
        if packet_count < 10 or not (
            gap_count >= 3 or duplicate_count >= 2 or reorder_count >= 2
        ):
            continue
        communication_diagnostics.append({
            "severity": "info",
            "code": "IMS_MEDIA_RTP_SEQUENCE_ANOMALY_CANDIDATE",
            "confidence": "low",
            "title": "RTP sequence anomaly candidate observed in one confirmed media flow",
            "detail": (
                f"An SDP-confirmed RTP flow with SSRC {flow.get('ssrc')} / PT {flow.get('payload_type')} "
                f"contains {packet_count} observed packets, {gap_count} sequence-gap candidates, "
                f"{duplicate_count} duplicate-sequence candidates and {reorder_count} out-of-order candidates."
            ),
            "recommendation": "Compare the same SSRC and time window at a second observation point; check NIC/SPAN capture-drop counters, reordering, duplication, relay behavior and corresponding RTCP RR/XR before attributing impact.",
            "standard": "RFC 3550 §§5.1, 6.4.1, 6.4.2",
            "evidence": flow.get("evidence_frames", [])[:32],
            "caveats": [
                "Threshold is at least 10 packets and 3 sequence-gap candidates or 2 duplicate/out-of-order candidates within one SDP-confirmed flow.",
                "A sequence gap at one capture point is not proof of network packet loss; capture drops, asymmetric paths, reordering, duplication and relay behavior are alternatives.",
                "This finding is not a one-way-audio verdict and does not calculate MOS or receiver quality.",
            ],
            "metrics": {
                "packet_count": packet_count,
                "sequence_gap_candidates": gap_count,
                "duplicate_sequence_candidates": duplicate_count,
                "out_of_order_candidates": reorder_count,
                "median_interarrival_ms": flow.get("median_interarrival_ms"),
                "ssrc": flow.get("ssrc"),
                "payload_type": flow.get("payload_type"),
                "negotiation_id": flow.get("negotiation_id"),
                "media_index": flow.get("media_index"),
            },
        })
    for report in confirmed_receiver_report_blocks:
        if report.get("reported_stream_direction") == "target_stream_not_observed":
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_MEDIA_RTCP_REPORT_TARGET_NOT_OBSERVED",
                "confidence": "low",
                "title": "RTCP Receiver Report references an RTP source SSRC not observed in this capture",
                "detail": (
                    "The RR report-block source SSRC "
                    + str(report.get("report_target_ssrc"))
                    + " was not found among SDP-confirmed RTP streams in the same effective media negotiation."
                ),
                "recommendation": "Check both RTP directions and the capture window around the report; verify whether the source SSRC was active before capture start, changed at an SBC/relay, or was observed at another interface.",
                "standard": "RFC 3550 §6.4.2; RFC 3264",
                "evidence": [report.get("frame")] if report.get("frame") is not None else [],
                "caveats": [
                    "An RTP source absent from this bounded capture is not proof that the sender stopped transmitting or that packets were lost.",
                    "The receiver may report an SSRC whose RTP packets occurred before the capture window or on an unobserved path.",
                    "The finding does not calculate MOS or infer end-user audio quality."
                ],
            })
    for incomplete in sctp_reassembly.get("incomplete_messages", [])[:200]:
        status = str(incomplete.get("status") or "incomplete").lower()
        diameter_message_issue = status in {
            "resource_limit_or_empty",
            "invalid_diameter_user_message",
            "incomplete_diameter_stream",
        }
        if diameter_message_issue:
            communication_diagnostics.append({
                "severity": "warning",
                "code": "IMS_DIAMETER_MESSAGE_" + status.upper(),
                "confidence": "high" if status == "invalid_diameter_user_message" else "medium",
                "title": "Diameter user message could not be structurally decoded",
                "detail": incomplete.get("reason", "The complete SCTP user message did not contain a complete, valid Diameter message."),
                "recommendation": "Inspect the cited user-message frames and verify the Diameter header length, message boundary and AVP lengths/alignment before attributing the problem to a peer.",
                "standard": "RFC 6733 §§3, 4",
                "evidence": incomplete.get("frame_indices", []),
                "caveats": [
                    "The SCTP user message was reassembled, but its Diameter payload was not accepted as a complete valid message.",
                    "A parser-level structure finding does not by itself establish which endpoint or intermediate device caused the malformed payload.",
                ],
            })
        else:
            communication_diagnostics.append({
                "severity": "warning" if status != "unsupported_idata" else "info",
                "code": "IMS_SCTP_DATA_" + status.upper(),
                "confidence": "high" if status == "conflicting_tsn" else "medium",
                "title": "SCTP DATA user message could not be fully reassembled",
                "detail": incomplete.get("reason", "The capture does not contain a complete, unambiguous SCTP user message."),
                "recommendation": "Check both association directions, DATA TSN continuity, B/E flags, duplicate/conflicting chunks and whether I-DATA interleaving is present.",
                "standard": "RFC 9260 §§6.1–6.6; RFC 8260",
                "evidence": incomplete.get("frame_indices", []),
                "caveats": ["A missing fragment in this capture is not proof that the sender or receiver dropped the message."],
            })
    for incomplete in tcp_sip.get("incomplete_streams", []):
        status = incomplete.get("status", "incomplete")
        severity = "error" if status == "overlap_conflict" else "warning"
        communication_diagnostics.append({
            "severity": severity,
            "code": f"IMS_CALL_SIP_TCP_{status.upper()}",
            "confidence": "high" if status == "overlap_conflict" else "medium",
            "title": {
                "overlap_conflict": "SIP over TCP contains conflicting retransmission bytes",
                "resource_limit": "SIP over TCP extraction reached a resource limit",
                "incomplete_message": "SIP over TCP message is incomplete in this capture",
            }.get(status, "SIP over TCP stream is incomplete"),
            "detail": incomplete.get("reason", "A complete SIP message could not be reconstructed from this TCP stream."),
            "recommendation": (
                "Do not trust SIP messages from the conflicting direction. Compare both capture points and inspect retransmissions."
                if status == "overlap_conflict" else
                "Capture the missing sequence range or increase the bounded capture window only after reviewing resource usage."
            ),
            "standard": "RFC 9293; RFC 3261",
            "evidence": incomplete.get("frame_indices", [])[:64],
            "caveats": [
                "A capture gap or conflicting overlap is an observation-point fact; it does not by itself prove network loss or endpoint failure."
            ],
        })
    if tcp_sip.get("encrypted_connection_count", 0):
        communication_diagnostics.append({
            "severity": "info", "code": "IMS_CALL_SIP_TCP_TLS_OPAQUE",
            "confidence": "high",
            "title": "Encrypted SIP/TLS connection observed",
            "detail": f"{tcp_sip['encrypted_connection_count']} TCP connection(s) on the SIP-TLS candidate port were not decoded because the payload remained encrypted.",
            "recommendation": "Use signaling metadata available from an authorized TLS termination point or provide a separately authorized, decrypted capture. Do not disable encryption solely for this analyzer.",
            "standard": "RFC 5630; RFC 5922; 3GPP TS 24.229",
            "evidence": [],
            "caveats": ["TLS payload is not decrypted, and port-based classification is only an encrypted-connection candidate."],
        })
    for transaction in diameter_transactions:
        if transaction["state"] == "answer_identifier_mismatch":
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_DIAMETER_END_TO_END_MISMATCH",
                "confidence": "high",
                "title": "Diameter Answer End-to-End identifier does not match the Request",
                "detail": "The request and answer share the association-scoped Hop-by-Hop transaction key, but their End-to-End identifiers do not overlap: request " + ", ".join(str(x) for x in transaction["end_to_end"]["request_ids"]) + "; answer " + ", ".join(str(x) for x in transaction["end_to_end"]["answer_ids"]) + ".",
                "recommendation": "Verify transaction correlation at the peer and inspect possible stale, replayed or incorrectly associated Diameter messages. Do not treat this Answer as a confirmed match.",
                "standard": "RFC 6733 §3",
                "evidence": transaction["request_frames"] + transaction["answer_frames"],
                "caveats": ["A capture may omit a retransmission or related message; the mismatch is limited to the observed frames."],
            })
        if transaction["state"] == "request_without_answer_in_capture":
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_DIAMETER_NO_ANSWER",
                "confidence": "medium",
                "title": "Diameter request has no matching answer in this capture",
                "detail": "A complete Diameter request was decoded, but no Answer with the same SCTP association generation, Application-ID, Command-Code, Hop-by-Hop identifier and reversed peer endpoints was observed.",
                "recommendation": "Check the SCTP association in both directions, peer reachability, HSS/AS processing and whether the capture ends before the answer.",
                "standard": "RFC 6733 §3; 3GPP TS 29.228 / TS 29.329",
                "evidence": transaction["request_frames"],
                "caveats": ["A missing answer in a bounded capture is not proof that the peer failed to respond."],
            })
        # RFC 6733 §7.1: 1xxx is informational, 2xxx is success,
        # and 3xxx–5xxx are error classes. Redirect results are handled as
        # routing instructions rather than as ordinary terminal failures.
        result_codes = transaction["result_codes"]
        informational_codes = [code for code in result_codes if 1000 <= code < 2000]
        redirect_codes = [code for code in result_codes if code in {3006, 3011}]
        failed_codes = [
            code for code in result_codes
            if not (1000 <= code < 3000 or code in {3006, 3011})
        ]
        if informational_codes:
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_DIAMETER_INFORMATIONAL_RESULT",
                "confidence": "high",
                "title": "Diameter informational result observed; follow-up may be required",
                "detail": "Result-Code value(s) " + ", ".join(str(code) for code in informational_codes) + " are in the 1xxx informational class. Code 1001 means multi-round authentication and is not a terminal failure.",
                "recommendation": "Correlate subsequent request/answer rounds before judging the Cx/Sh procedure; for 1001, verify that the next authentication round is present.",
                "standard": "RFC 6733 §7.1.1",
                "evidence": transaction["answer_frames"],
                "caveats": ["A bounded capture may omit the follow-up round."],
            })
        if redirect_codes:
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_DIAMETER_REDIRECT_INDICATION",
                "confidence": "high",
                "title": "Diameter redirect indication observed",
                "detail": "Result-Code value(s) " + ", ".join(str(code) for code in redirect_codes) + " request the initiator to route the request to another Diameter peer.",
                "recommendation": "Inspect Redirect-Host AVP 292 and verify that the initiator sends the next request to the indicated peer. Raw host values are intentionally not exposed.",
                "standard": "RFC 6733 §6.12 / §7.1; RFC 7075",
                "evidence": transaction["answer_frames"],
                "caveats": ["A redirect response does not prove that the follow-up request was or was not sent in this capture."],
            })
        if failed_codes:
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_DIAMETER_RESULT_FAILURE",
                "confidence": "high",
                "title": "Diameter answer returned a protocol or application failure result",
                "detail": "The matched Diameter answer contains failure-class or unrecognized Result-Code value(s): " + ", ".join(str(code) for code in failed_codes) + ".",
                "recommendation": "Inspect the sanitized error context and the HSS/AS application log for the matching command and peer.",
                "standard": "RFC 6733 §7.1",
                "evidence": transaction["answer_frames"],
                "caveats": ["Vendor-specific and Experimental-Result AVPs are not fully decoded by this POC."],
            })
    for registration in registrations:
        if (
            registration["state"] == "success_observed"
            and registration["challenge_observed"]
            and registration["authenticated_retry_observed"]
        ):
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_REGISTER_AUTH_CHALLENGE_HANDLED",
                "confidence": "high",
                "title": "Registration challenge and authenticated retry succeeded",
                "detail": "A 401/407 challenge was followed by an authenticated REGISTER retry and a successful final response for the latest observed transaction.",
                "recommendation": "Check Contact binding and expiry; do not raise an alarm solely because the registrar issued an initial challenge.",
                "standard": "RFC 3261 §§10, 22; 3GPP TS 24.229",
                "evidence": registration["request_frames"] + registration["response_frames"],
                "caveats": ["Authentication values are not retained or displayed; success is limited to the observed REGISTER transaction."],
            })
        elif registration["state"] == "unregistration_observed":
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_REGISTER_UNREGISTER_OBSERVED",
                "confidence": "high",
                "title": "Successful registration removal observed",
                "detail": "The latest REGISTER transaction succeeded with Expires: 0 or Contact expires=0.",
                "recommendation": "Confirm that this unregister operation is intentional and not an unexpected loss of the registration binding.",
                "standard": "RFC 3261 §10.2.2",
                "evidence": registration["request_frames"] + registration["response_frames"],
                "caveats": ["This describes the latest observed operation, not the registrar's current database state."],
            })
        elif registration["state"] != "success_observed":
            registration_detail = {
                "refresh_failure_observed": "An earlier successful REGISTER binding was observed, but the latest refresh received a failure response.",
                "authenticated_retry_pending": "A challenge was followed by an authenticated REGISTER retry, but its final response was not observed.",
                "challenge_pending": "A 401/407 challenge was observed without a later matching authenticated REGISTER retry in this capture.",
                "refresh_pending": "An earlier successful binding was observed, but the latest refresh has no final response in this capture.",
            }.get(
                registration["state"],
                "A successful 2xx response for the latest REGISTER transaction was not observed.",
            )
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_REGISTER_NOT_CONFIRMED",
                "confidence": "medium",
                "title": "IMS registration or refresh is not confirmed by the latest transaction",
                "detail": registration_detail,
                "recommendation": "Inspect ordered REGISTER transactions, challenge/retry CSeq numbers, Contact binding and Expires; compare both directions and registrar/P-CSCF logs.",
                "standard": "RFC 3261 §10, §22; 3GPP TS 24.229",
                "evidence": registration["request_frames"] + registration["response_frames"],
                "caveats": ["A missing response in a bounded capture does not prove that the registrar failed to respond."],
            })
    for call in calls:
        methods = set(call["request_methods"])
        if "INVITE" not in methods:
            continue
        for dialog in call["dialogs"]:
            non_2xx_ack = dialog.get("non_2xx_ack") or {}
            if non_2xx_ack.get("status") == "ack_not_observed":
                communication_diagnostics.append({
                    "severity": "warning", "code": "IMS_CALL_NON_2XX_ACK_NOT_OBSERVED",
                    "confidence": "medium",
                    "title": "Non-2xx INVITE final response observed without its transaction ACK",
                    "detail": "A 3xx–6xx final INVITE response was captured, but no ACK request with matching CSeq, Via branch, sent-by and Dialog tags was observed for one or more final responses.",
                    "recommendation": "Inspect the ACK for the same INVITE CSeq and original Via branch; verify the return path, proxy transaction handling and capture coverage after the final response.",
                    "standard": "RFC 3261 §§17.1.1.3, 21",
                    "evidence": non_2xx_ack.get("final_response_frames", []),
                    "caveats": [
                        "The ACK may be outside the capture window or on an unobserved path.",
                        "This finding is distinct from the 2xx ACK used to confirm a successful Dialog.",
                    ],
                })
            for prack_result in dialog.get("reliable_provisional_responses", []):
                state = prack_result.get("state")
                if state == "prack_2xx_observed":
                    continue
                if state == "rseq_missing_or_invalid":
                    code = "IMS_CALL_100REL_RSEQ_INVALID"
                    title = "Reliable provisional response has no valid RSeq"
                    detail = "A 101–199 response requires reliable provisional handling, but its RSeq header is missing or is not a valid positive 31-bit integer."
                elif state == "prack_failure_observed":
                    code = "IMS_CALL_PRACK_REJECTED"
                    title = "PRACK received a final failure response"
                    detail = "A reliable provisional response was followed by a matching PRACK, but the PRACK transaction received a non-2xx final response."
                elif state == "prack_response_not_observed":
                    code = "IMS_CALL_PRACK_RESPONSE_NOT_OBSERVED"
                    title = "Matching PRACK request observed without its final response"
                    detail = "The PRACK RAck matched the observed reliable provisional response, but no final PRACK response was captured."
                else:
                    code = "IMS_CALL_PRACK_NOT_OBSERVED"
                    title = "Required PRACK not observed for a reliable provisional response"
                    detail = "A provisional response carried Require: 100rel and RSeq, but no matching PRACK with the corresponding RAck was observed."
                evidence = [prack_result["reliable_response_frame"]]
                if prack_result.get("matching_prack_frame") is not None:
                    evidence.append(prack_result["matching_prack_frame"])
                if prack_result.get("prack_response_frame") is not None:
                    evidence.append(prack_result["prack_response_frame"])
                communication_diagnostics.append({
                    "severity": "warning", "code": code, "confidence": "medium",
                    "title": title, "detail": detail,
                    "recommendation": (
                        "Verify the RSeq header value and ensure each reliable provisional response is uniquely sequenced before checking the corresponding PRACK RAck."
                        if state == "rseq_missing_or_invalid" else
                        "Match RAck RSeq/CSeq/method to the reliable 1xx and inspect the PRACK transaction's own CSeq, Via branch and response. Verify both signaling directions and capture coverage."
                    ),
                    "standard": "RFC 3262 §§3–5; RFC 3261",
                    "evidence": evidence,
                    "caveats": ["A missing PRACK or response may be outside the capture window or on an unobserved path."],
                })
            if dialog.get("unmatched_prack_frames"):
                communication_diagnostics.append({
                    "severity": "info", "code": "IMS_CALL_PRACK_RACK_UNMATCHED",
                    "confidence": "medium",
                    "title": "PRACK RAck did not match a reliable provisional response in this Dialog",
                    "detail": "Observed PRACK RAck values could not be matched by RSeq, CSeq and method to an observed reliable provisional response.",
                    "recommendation": "Inspect the full SIP ladder for this Call-ID and tag pair, including reliable 1xx retransmissions and RSeq values.",
                    "standard": "RFC 3262 §4",
                    "evidence": dialog.get("unmatched_prack_frames", []),
                    "caveats": ["The matching reliable 1xx may be outside the capture window or absent from the observation point."],
                })
        call_messages = [item for item in sip_messages if item.get("call_id") == call["call_id"]]
        invite_responses = [
            item for item in call_messages
            if (item.get("cseq") or {}).get("method") == "INVITE"
            and item.get("message_type") == "response"
        ]
        successful_invite = any(
            item.get("status_code") is not None and 200 <= item["status_code"] < 300
            for item in invite_responses
        )
        accepted_cancel_keys = {
            (
                (request.get("cseq") or {}).get("number"),
                request.get("via_branch"), request.get("via_sent_by"),
            )
            for request in call_messages
            if request.get("message_type") == "request" and request.get("method") == "CANCEL"
            and any(
                response.get("message_type") == "response"
                and (response.get("cseq") or {}).get("method") == "CANCEL"
                and (response.get("cseq") or {}).get("number") == (request.get("cseq") or {}).get("number")
                and response.get("via_branch") == request.get("via_branch")
                and response.get("via_sent_by") == request.get("via_sent_by")
                and response.get("status_code") is not None and 200 <= response["status_code"] < 300
                for response in call_messages
            )
        }
        cancelled_invite_keys = {
            (
                (response.get("cseq") or {}).get("number"),
                response.get("via_branch"), response.get("via_sent_by"),
            )
            for response in invite_responses
            if response.get("status_code") == 487
            and (
                (response.get("cseq") or {}).get("number"),
                response.get("via_branch"), response.get("via_sent_by"),
            ) in accepted_cancel_keys
        }
        failed_invite = any(
            item.get("status_code") is not None and item["status_code"] >= 300
            and not (
                item.get("status_code") == 487
                and (
                    (item.get("cseq") or {}).get("number"),
                    item.get("via_branch"), item.get("via_sent_by"),
                ) in cancelled_invite_keys
            )
            for item in invite_responses
        )
        invite_frames = [
            item["frame"] for item in call_messages
            if item.get("message_type") == "request" and item.get("method") == "INVITE"
        ]
        if call["state"] == "partially_released":
            dialog_frames = sorted({
                frame
                for dialog in call["dialogs"]
                for frame in (dialog.get("first_frame"), dialog.get("last_frame"))
                if frame is not None
            })
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_CALL_FORK_PARTIALLY_RELEASED",
                "confidence": "high",
                "title": "One or more SIP fork Dialogs released while another branch remains active or incomplete",
                "detail": "This Call-ID has multiple To-tag Dialogs. At least one branch has a matching successful BYE response, while another branch is still established, awaiting release, or has an incomplete setup.",
                "recommendation": "Review each To-tag Dialog independently. Do not mark the whole Call-ID group released until every active branch is either released or otherwise conclusively terminated.",
                "standard": "RFC 3261 §§12, 13, 15",
                "evidence": dialog_frames[:64],
                "caveats": ["Call-ID grouping is not proof of one business call or one dispatch task; proxy forking may create multiple SIP Dialogs."],
            })
        if call["state"] == "cancelled_observed":
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_CALL_CANCELLED_OBSERVED",
                "confidence": "high",
                "title": "INVITE cancellation completed in the observed signaling flow",
                "detail": "A matching 2xx response to CANCEL and 487 final response to the original INVITE were observed for the same CSeq and Via transaction identity.",
                "recommendation": "Treat this as an observed cancelled setup rather than a successful call or an unexplained INVITE failure; investigate who initiated the cancel only with endpoint/application context.",
                "standard": "RFC 3261 §§9, 15",
                "evidence": [
                    item["frame"] for item in call_messages
                    if (item.get("method") == "CANCEL"
                        or (item.get("cseq") or {}).get("method") in {"CANCEL", "INVITE"})
                ],
                "caveats": ["The signaling outcome does not identify the human or application reason for the cancellation."],
            })
        elif failed_invite and not successful_invite:
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_CALL_SETUP_REJECTED",
                "confidence": "high",
                "title": "INVITE received a final failure response",
                "detail": "A final response with status code 300 or higher was observed for an INVITE in this Call-ID group.",
                "recommendation": "Inspect the final SIP response, Reason/Warning headers and the immediately preceding proxy/AS hop.",
                "standard": "RFC 3261 §21; 3GPP TS 24.229",
                "evidence": invite_frames + [item["frame"] for item in sip_messages
                    if item.get("call_id") == call["call_id"]
                    and (item.get("cseq") or {}).get("method") == "INVITE"
                    and item.get("status_code") is not None and item.get("status_code") >= 300],
                "caveats": ["A different forked Dialog may still succeed; Call-ID-level aggregation is not a single-dialog outcome."],
            })
        elif not successful_invite:
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_CALL_SETUP_INCOMPLETE",
                "confidence": "medium",
                "title": "INVITE success was not observed",
                "detail": "The capture contains an INVITE but no correlated 2xx INVITE response.",
                "recommendation": "Check provisional/final responses, routing and application-server processing; capture both signaling directions.",
                "standard": "RFC 3261 §§13, 21; 3GPP TS 24.229",
                "evidence": invite_frames,
                "caveats": ["This can also be caused by an early capture stop or missing network observation point."],
            })
        elif any(dialog.get("state") == "invite_2xx_ack_pending" for dialog in call["dialogs"]):
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_CALL_ACK_NOT_OBSERVED",
                "confidence": "medium",
                "title": "ACK after successful INVITE response was not observed",
                "detail": "A 2xx INVITE response was observed, but no ACK request was present in this Call-ID group.",
                "recommendation": "Check the UAS/UAC dialog route set, Contact target and return-path visibility.",
                "standard": "RFC 3261 §13.2.2.4",
                "evidence": invite_frames,
                "caveats": ["The ACK may be outside the capture or belong to a different capture segment."],
            })
        elif "BYE" in methods and call["state"] == "release_pending":
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_CALL_RELEASE_INCOMPLETE",
                "confidence": "medium",
                "title": "BYE request observed without a successful matching response",
                "detail": "A BYE request is present, but no corresponding 2xx BYE response was captured for the same CSeq number.",
                "recommendation": "Check the reverse signaling path, matching CSeq/Call-ID, proxy/AS response and whether the capture ends before the response.",
                "standard": "RFC 3261 §15",
                "evidence": [item["frame"] for item in sip_messages
                    if item.get("call_id") == call["call_id"]
                    and (item.get("method") == "BYE" or (item.get("cseq") or {}).get("method") == "BYE")],
                "caveats": ["A missing response in the capture does not prove the remote endpoint failed to release the call."],
            })
        elif "BYE" not in methods and call["state"] != "cancelled_observed":
            communication_diagnostics.append({
                "severity": "info", "code": "IMS_CALL_RELEASE_NOT_OBSERVED",
                "confidence": "low",
                "title": "Call release was not observed in this capture",
                "detail": "No BYE request was captured for this Call-ID group.",
                "recommendation": "Extend the capture through call release before concluding the call remained active.",
                "standard": "RFC 3261 §15",
                "evidence": invite_frames,
                "caveats": ["Absence of BYE in a bounded capture does not prove that the live call was not released."],
            })

    for pending in pending_sdp_negotiations:
        pending_status = pending.get("status")
        if pending_status in {
            "offer_answer_pending", "late_offer_answer_pending_ack", "late_offer_answer_pending_prack",
        }:
            code = "IMS_SDP_OFFER_ANSWER_NOT_OBSERVED"
            severity = "warning"
            title = "SDP offer has no matching answer in this capture"
            detail_by_status = {
                "offer_answer_pending": "An SDP offer was observed in a SIP request, but no later SDP-bearing response in that transaction was captured.",
                "late_offer_answer_pending_ack": "A 2xx INVITE response carried a delayed SDP offer, but no SDP answer in a matching 2xx ACK was observed for the same CSeq and exact Dialog tags.",
                "late_offer_answer_pending_prack": "A reliable provisional response carried a delayed SDP offer, but no SDP answer in a PRACK with the matching RAck RSeq/CSeq/method and exact Dialog tags was observed.",
            }
            detail = detail_by_status[pending_status]
            recommendation = "Inspect the complete INVITE/183/PRACK/200/ACK ladder; verify Call-ID, CSeq, To-tag Dialog branch, RAck and both signaling directions. Do not activate media endpoints until the answer frame is proven."
            caveats = ["The answer may be outside the capture window or on an unobserved signaling path."]
        elif pending_status in {"late_offer_or_unmatched_answer", "answer_without_matching_delayed_offer"}:
            code = "IMS_SDP_ANSWER_WITHOUT_CAPTURED_OFFER"
            severity = "info"
            title = "SDP answer or delayed-offer message has no uniquely captured offer"
            detail = str(pending.get("reason") or "The SDP-bearing response/request could not be paired to one unique offer in this Dialog.")
            recommendation = "Inspect the full INVITE/183/PRACK/200/ACK exchange; verify exact Call-ID, CSeq, Dialog tags and RAck correlation before assigning a media contract."
            caveats = ["A one-sided or partial capture may omit the matching offer or answer; no media identity is inferred."]
        elif pending_status in {
            "answer_media_section_missing", "answer_media_section_unoffered",
            "offer_answer_media_identity_mismatch",
        }:
            code = "IMS_SDP_MEDIA_SECTION_MISMATCH"
            severity = "warning"
            title = "SDP offer and answer media sections do not align"
            if pending_status == "answer_media_section_unoffered":
                detail = "The SDP answer contains an m-line that has no corresponding m-line in the offer; RFC 3264 requires the same m-line count and order."
            elif pending_status == "answer_media_section_missing":
                detail = "The SDP answer is missing an m-line present in the offer; RFC 3264 requires the same m-line count and order."
            else:
                detail = "An SDP answer was captured, but the media type or MID at the corresponding m-line index does not safely match the offer."
            recommendation = "Compare the number and order of m-lines, media types and MID values in the exact offer/answer pair; inspect Content-Length/framing, retransmissions and any subsequent re-INVITE/UPDATE."
            caveats = ["A partial or one-sided capture may hide the corresponding media section; the finding identifies a protocol consistency issue, not the network element responsible."]
        else:
            code = "IMS_SDP_NEGOTIATION_INCOMPLETE"
            severity = "info"
            title = "SDP negotiation remains incomplete or ambiguous"
            detail = str(pending.get("reason") or pending_status)
            recommendation = "Review the SDP offer/answer frames and the related SIP transaction before attributing a media fault."
            caveats = ["The required message may be outside the capture window."]
        communication_diagnostics.append({
            "severity": severity, "code": code, "confidence": "medium",
            "title": title, "detail": detail, "recommendation": recommendation,
            "standard": "RFC 3264; RFC 8866; RFC 3261",
            "evidence": [pending.get("frame")] if pending.get("frame") is not None else [],
            "caveats": caveats,
        })

    for contract in effective_media_contracts:
        contract_state = contract.get("state")
        if contract_state not in {
            "no_common_payload_type", "offer_answer_transport_mismatch",
            "invalid_or_partial_sdp", "offer_answer_direction_mismatch",
        }:
            continue
        state_details = {
            "no_common_payload_type": (
                "The SDP offer and answer do not share a common payload type for this media section.",
                "Compare offered and accepted PT values and their rtpmap/fmtp/clock-rate parameters on the same m-line.",
            ),
            "offer_answer_transport_mismatch": (
                "The SDP offer and answer use different media types or transport profiles for the same m-line.",
                "Compare m-line media and transport protocol values, then check the endpoint's supported media profile.",
            ),
            "invalid_or_partial_sdp": (
                "The SDP parser could not validate both sides of the offer/answer pair.",
                "Inspect the raw SDP body and Content-Length/framing boundaries; verify that the message is not truncated.",
            ),
            "offer_answer_direction_mismatch": (
                "The SDP answer direction is not permitted for the direction offered on this media section under RFC 3264.",
                "Compare the session-level and media-level sendrecv/sendonly/recvonly/inactive attributes on the paired offer and answer. Verify the offerer/answerer direction and the latest accepted SDP revision before attributing a media fault.",
            ),
        }
        detail, recommendation = state_details[contract_state]
        communication_diagnostics.append({
            "severity": "warning", "code": "IMS_SDP_OFFER_ANSWER_INCOMPATIBLE",
            "confidence": "high" if contract_state == "no_common_payload_type" else "medium",
            "title": "SDP offer/answer did not produce an active compatible media contract",
            "detail": detail,
            "recommendation": recommendation,
            "standard": "RFC 3264; RFC 8866",
            "evidence": [contract.get("offer_frame"), contract.get("answer_frame")],
            "caveats": ["The report describes the observed negotiated media section; it does not identify the vendor/device root cause."],
        })

    for flow in rtp_unlinked_flows:
        reason = flow.get("sdp_candidate_reason")
        reason_details = {
            "no_active_sdp_contract": (
                "No effective SDP media contract was active at the RTP candidate packet time.",
                "Check whether SIP/SDP signaling is absent, filtered, encrypted or outside the capture window, or whether this is a media-only capture. Do not assign a Call-ID from endpoint proximity alone.",
            ),
            "endpoint_mismatch": (
                "The RTP candidate payload type is present in active SDP media sections, but its observed IP/port tuple does not intersect any effective RTP endpoint pair.",
                "Compare the full tuple with each active c=/m= endpoint at the same packet time. Check NAT, SBC/media-relay anchoring, port reuse and capture point; compare an authorized adjacent capture before assigning a call-path fault.",
            ),
            "payload_type_mismatch": (
                "The candidate overlaps an active SDP endpoint, but its payload type is not accepted by the candidate media section; no unique full endpoint/PT/direction mapping is proven.",
                "Compare the RTP PT with the accepted format list and rtpmap/fmtp in the exact offer/answer revision. Confirm the full source/destination tuple and direction; do not assign a codec from PT alone.",
            ),
            "payload_type_mapping_unknown": (
                "An active SDP section overlaps the candidate endpoint, but its payload-type map is unavailable, so the candidate PT cannot be verified against that section.",
                "Obtain the complete, untruncated SDP offer/answer and inspect the m= format list plus rtpmap/fmtp. Keep codec identity unknown until the mapping is explicit or safely standardized.",
            ),
            "direction_not_permitted": (
                "The candidate overlaps an active SDP section and accepted payload type, but the observed packet direction is not permitted by the effective offer/answer direction contract.",
                "Compare session-level and media-level sendrecv/sendonly/recvonly/inactive attributes, offerer/answerer roles, hold/resume and the latest accepted SDP revision. Check capture direction before reporting a media fault.",
            ),
            "direction_ambiguous": (
                "The candidate overlaps an active SDP section, but the observed tuple resolves to more than one permitted media direction.",
                "Inspect symmetric or duplicate endpoint tuples, MID/m-line identity, offer/answer roles and the effective SDP revision. Keep direction unknown until one direction is unambiguous.",
            ),
            "ambiguous_effective_sdp_contract": (
                "The RTP candidate remains compatible with more than one effective SDP media contract or more than one unresolved association scope at that packet time.",
                "Disambiguate the active Dialog/fork, MID and media index, SDP revision and relay endpoint mapping. Do not choose a media section solely by matching PT or nearest frame.",
            ),
            "multiport_endpoint_association_unresolved": (
                "The RTP candidate shares an address scope and compatible payload type with an active multi-port SDP media section, but that section's RTP/RTCP endpoint mapping is unresolved. The candidate cannot be bound to a specific negotiated port pair.",
                "Inspect the exact offer/answer port-count, a=rtcp and rtcp-mux attributes, c= address scope and capture point. Obtain complete SDP or an authorized relay mapping; do not associate by the base port or infer a network fault.",
            ),
        }
        detail, recommendation = reason_details.get(
            reason,
            (
                "A structurally valid RTP-header candidate was observed without a unique active SDP media contract at that packet time.",
                "Check signaling visibility, effective SDP endpoints/PT/direction and capture scope before assigning this candidate to a call.",
            ),
        )
        communication_diagnostics.append({
            "severity": "info",
            "code": "IMS_MEDIA_RTP_UNLINKED_CANDIDATE",
            "confidence": "low",
            "finding_basis": "DERIVED",
            "title": "RTP candidate stream is visible without a unique SIP/SDP association",
            "detail": detail,
            "recommendation": recommendation,
            "standard": "RFC 3550; RFC 3264; RFC 8866",
            "evidence": flow.get("evidence_frames", [])[:32],
            "metrics": {
                "candidate_reason": reason,
                "candidate_counts": flow.get("sdp_candidate_counts", {}),
                "candidate_count_aggregation": "maximum candidate-contract counts at any packet time in this grouped flow",
                "src_ip": flow.get("src_ip"),
                "src_port": flow.get("src_port"),
                "dst_ip": flow.get("dst_ip"),
                "dst_port": flow.get("dst_port"),
                "ssrc": flow.get("ssrc"),
                "payload_type": flow.get("payload_type"),
                "packet_count": flow.get("packet_count", 0),
                "evidence_frame_count": len(flow.get("evidence_frames", [])),
            },
            "caveats": [
                "RTP header structure alone is a candidate classification, not proof that this UDP payload belongs to a call.",
                "No Call-ID, codec, negotiated media direction or business identity is inferred.",
                "A multi-port unresolved reason indicates an association limitation, not proof that the candidate belongs to that call or media section.",
                "Unique endpoint/PT mismatch cases are emitted separately by RTP-MATCH-001.",
                "Sequence gaps and interarrival intervals are observation-point statistics, not proof of network loss or end-user media quality.",
            ],
        })

    for flow in rtp_match_mismatch_flows:
        endpoint_mismatch = flow["mismatch_type"] == "endpoint_mismatch_candidate"
        code = (
            "IMS_MEDIA_RTP_ENDPOINT_MISMATCH_CANDIDATE"
            if endpoint_mismatch else
            "IMS_MEDIA_RTP_PAYLOAD_TYPE_MISMATCH_CANDIDATE"
        )
        if endpoint_mismatch:
            detail = (
                "The RTP-header candidate uses a payload type accepted by one unique active SDP media section, "
                "but its observed source/destination tuple does not match that section's advertised RTP endpoints."
            )
            recommendation = (
                "Compare the candidate tuple with the effective SDP c=/m= endpoints at the same capture time. "
                "Check whether an SBC, media relay, NAT or firewall rewrote the tuple, and compare an authorized "
                "adjacent capture point before assigning a call-path fault."
            )
        else:
            detail = (
                "The RTP-header candidate overlaps one unique active SDP media endpoint, but its payload type "
                "is not in that media section's accepted payload-type set."
            )
            recommendation = (
                "Compare the RTP PT with the accepted payload types and rtpmap/fmtp in the effective offer/answer. "
                "Check for a relay rewriting PT, an overlapping media service or another SDP revision before "
                "attributing a codec-negotiation fault."
            )
        evidence = sorted(set(
            [frame for frame in (flow.get("offer_frame"), flow.get("answer_frame")) if frame is not None]
            + list(flow.get("evidence_frames") or [])
        ))[:34]
        communication_diagnostics.append({
            "severity": "info",
            "code": code,
            "confidence": "low",
            "finding_basis": "DERIVED",
            "title": (
                "RTP candidate endpoint differs from the unique active SDP media section"
                if endpoint_mismatch else
                "RTP candidate payload type is outside the unique active SDP media section"
            ),
            "detail": detail,
            "recommendation": recommendation,
            "standard": "RFC 3550; RFC 3264; RFC 8866",
            "evidence": evidence,
            "caveats": [
                "This is a unique-section matching candidate, not confirmation that the UDP payload belongs to that call or MediaLeg.",
                "NAT, SBC/media-relay anchoring, port reuse, PT rewriting or a capture point on a different side of the relay can explain the mismatch.",
                "Missing signaling, concurrent calls, capture filters and incomplete observation scope can hide the correct SDP section.",
                "This finding does not prove network packet loss, endpoint playback failure or MOS degradation.",
            ],
            "metrics": {
                "packet_count": flow.get("packet_count"),
                "observed_tuple": {
                    "src_ip": flow.get("src_ip"), "src_port": flow.get("src_port"),
                    "dst_ip": flow.get("dst_ip"), "dst_port": flow.get("dst_port"),
                },
                "expected_rtp_endpoints": flow.get("expected_rtp_endpoints", []),
                "payload_type": flow.get("payload_type"),
                "accepted_payload_types": flow.get("accepted_payload_types", []),
                "ssrc": flow.get("ssrc"),
                "media_index": flow.get("media_index"),
                "mid": flow.get("mid"),
                "evidence_truncated": flow.get("evidence_truncated", False),
            },
        })

    latest_event_order = max(
        (_event_order_timestamp(packet, frame_order_fallback) for packet in packets),
        default=0.0,
    )
    active_media = [
        contract for contract in effective_contracts_at(latest_event_order)
        if contract.get("rtp_endpoints")
    ]
    if active_media and confirmed_rtp == 0:
        communication_diagnostics.append({
            "severity": "warning", "code": "IMS_MEDIA_RTP_NOT_OBSERVED",
            "confidence": "medium",
            "title": "No RTP packet matched the active SDP media endpoints",
            "detail": "The capture contains active SDP media sections, but no UDP payload was confirmed as RTP by endpoint and payload-type matching.",
            "recommendation": "Check negotiated c=/m= addresses and ports, media routing/ACL/NAT, capture interfaces, RTP/SRTP profile and whether media was present during the capture.",
            "standard": "RFC 3264; RFC 3550; 3GPP TS 24.229",
            "evidence": sorted({
                frame
                for contract in active_media
                for frame in (contract.get("offer_frame"), contract.get("answer_frame"))
                if frame is not None
            }),
            "caveats": ["This reports capture visibility only; it does not prove that the media network dropped packets."],
        })
    for media_key, directions in media_direction_counts.items():
        matching_contracts = [
            contract for contract in effective_media_contracts
            if media_section_identity(contract) == media_key and contract.get("active")
        ]
        # One visible direction is only anomalous when the negotiated SDP
        # contract permits both directions. sendonly/recvonly negotiations
        # intentionally permit one direction and must not raise this finding.
        if len(matching_contracts) != 1:
            continue
        allowed_directions = set(
            matching_contracts[0].get("rtp_allowed_directions") or []
        )
        if len(allowed_directions) < 2:
            continue
        if len(directions) == 1 and sum(directions.values()) >= 3:
            communication_diagnostics.append({
                "severity": "warning", "code": "IMS_MEDIA_ONE_DIRECTION_VISIBLE",
                "confidence": "low",
                "title": "Only one RTP direction is visible although SDP permits both",
                "detail": "The effective SDP offer/answer permits RTP in both directions, but only one source-to-destination direction is visible in this observation scope.",
                "recommendation": "Verify whether the capture point sees both ingress and egress directions; then compare reverse-path routing, ACL/NAT and relay behavior at an authorized adjacent observation point.",
                "standard": "RFC 3550; RFC 3264",
                "evidence": [item["frame"] for item in rtp_candidates
                    if (item.get("application") or {}).get("media_match", {}).get("call_id") == media_key[0]
                    and (item.get("application") or {}).get("media_match", {}).get("negotiation_id") == media_key[1]
                    and (item.get("application") or {}).get("media_match", {}).get("media_index") == media_key[2]][:64],
                "caveats": [
                    "This is a capture-direction observation, not proof of one-way audio at the endpoints.",
                    "A negotiated sendonly/recvonly contract intentionally permits one RTP direction and does not trigger this finding.",
                ],
            })

    sip_responses = [m for m in sip_messages if m.get("message_type") == "response"]
    sip_requests = [m for m in sip_messages if m.get("message_type") == "request"]
    report = {
        "status": "analyzed",
        "chronology": {
            "source": "capture_timestamp" if timestamps_complete else "capture_frame_order_fallback",
            "timestamp_completeness": "complete" if timestamps_complete else "partial",
            "timing_metrics_status": "available" if timestamps_complete else "partial_or_unavailable",
            "missing_timestamp_frames": [
                int(packet.index) for packet in packets if not _packet_has_timestamp(packet)
            ][:256],
            "caveat": (
                "All decoded packets have capture timestamps."
                if timestamps_complete else
                "Some capture records have no timestamp. Cross-protocol ordering uses capture-file frame order; wall-clock durations, transaction timing and media inter-arrival metrics are unavailable when their evidence is incomplete."
            ),
        },
        "scope": "SIP over observed UDP datagrams and bounded TCP stream runs; SDP/RTP/RTCP correlation",
        "sip": {
            "message_count": len(sip_messages),
            "request_count": len(sip_requests),
            "response_count": len(sip_responses),
            "methods": dict(Counter(m.get("method") for m in sip_requests if m.get("method"))),
            "response_codes": dict(Counter(str(m.get("status_code")) for m in sip_responses if m.get("status_code") is not None)),
            "transaction_count": len(transactions),
            "transactions": transactions[:2000],
            "messages": [
                {
                    "frame": m["frame"], "frame_indices": m.get("frame_indices", [m["frame"]]),
                    "timestamp": m["timestamp"],
                    "wall_timestamp": m.get("wall_timestamp"),
                    "timestamp_available": m.get("timestamp_available", True),
                    "transport": m.get("transport", "UDP"),
                    "message": _message_label(m), "call_id": m.get("call_id"),
                    "cseq": m.get("cseq"), "from_uri": m.get("from_uri"), "to_uri": m.get("to_uri"),
                    "from_tag": m.get("from_tag"), "to_tag": m.get("to_tag"),
                    "via_branch": m.get("via_branch"), "via_sent_by": m.get("via_sent_by"),
                    "rseq": m.get("rseq"), "rack": m.get("rack"),
                    "require_100rel": _header_has_token(m, "require", "100rel"),
                    "authorization_present": bool(m.get("authorization_present")),
                    "proxy_authorization_present": bool(m.get("proxy_authorization_present")),
                    "content_type": m.get("content_type"), "sdp_media_count": len((m.get("sdp") or {}).get("media", [])),
                    "parse_status": m.get("status"), "error": m.get("error"),
                }
                for m in sip_messages[:5000]
            ],
        },
        "registration": {
            "transaction_group_count": len(registrations),
            "successful_groups": sum(1 for item in registrations if item["state"] == "success_observed"),
            "challenged_groups": sum(1 for item in registrations if item["challenge_observed"]),
            "groups": registrations[:500],
        },
        "calls": {
            "call_id_group_count": len(calls),
            "groups": calls[:500],
            "association_caveat": "Different Call-IDs are kept separate. GroupAS forks or service-chain relationships require explicit SIP/header/topology evidence and are not automatically merged."
        },
        "sdp": {
            "revision_count": len(sdp_revisions),
            "media_section_count": len(media_sections),
            "negotiation_count": sum(1 for item in sdp_negotiations if item.get("duplicate_of") is None),
            "effective_media_contract_count": len(effective_media_contracts),
            "pending_negotiation_count": len(pending_sdp_negotiations),
            "revisions": sdp_revisions[:1000],
            "negotiations": sdp_negotiations[:1000],
            "pending_negotiations": pending_sdp_negotiations[:1000],
            "preview_records": sdp_preview_records[:1000],
            "ignored_response_records": sdp_ignored_response_records[:1000],
            "effective_media_contracts": [
                {k: v for k, v in contract.items()}
                for contract in effective_media_contracts[:2000]
            ],
            "media_sections": [
                {k: v for k, v in section.items() if k not in {"rtp_endpoint", "rtcp_endpoint"}}
                for section in media_sections[:2000]
            ],
        },
        "tcp_sip": {
            "status": tcp_sip.get("status"),
            "candidate_connection_count": tcp_sip.get("candidate_connection_count", 0),
            "message_count": tcp_sip.get("message_count", 0),
            "incomplete_streams": tcp_sip.get("incomplete_streams", []),
            "encrypted_connection_count": tcp_sip.get("encrypted_connection_count", 0),
            "directions": tcp_sip.get("directions", []),
            "messages": [
                {
                    "frame": message.get("frame"),
                    "frame_indices": message.get("frame_indices", []),
                    "timestamp": message.get("timestamp"),
                    "wall_timestamp": message.get("wall_timestamp"),
                    "timestamp_available": message.get("timestamp_available", True),
                    "transport": message.get("transport", "TCP"),
                    "message": _message_label(message),
                    "message_type": message.get("message_type"),
                    "method": message.get("method"),
                    "status_code": message.get("status_code"),
                    "reason": message.get("reason"),
                    "call_id": message.get("call_id"),
                    "cseq": message.get("cseq"),
                    "from_tag": message.get("from_tag"),
                    "to_tag": message.get("to_tag"),
                    "via_branch": message.get("via_branch"),
                    "via_sent_by": message.get("via_sent_by"),
                    "rseq": message.get("rseq"),
                    "rack": message.get("rack"),
                    "require_100rel": _header_has_token(message, "require", "100rel"),
                    "parse_status": message.get("status"),
                }
                for message in tcp_sip.get("messages", [])[:5000]
            ],
            "limits": tcp_sip.get("limits"),
            "reason": tcp_sip.get("reason"),
        },
        "sctp": {
            "packet_count": sctp_packet_count,
            "chunk_counts": dict(sctp_chunk_counts),
            "association_count": sctp_reassembly.get("association_count", 0),
            "associations": sctp_reassembly.get("associations", []),
            "complete_user_message_count": sctp_reassembly.get("complete_user_message_count", 0),
            "diameter_user_message_count": sctp_reassembly.get("diameter_user_message_count", 0),
            "diameter_message_count": len(diameter_messages),
            "duplicate_tsn_count": sctp_reassembly.get("duplicate_tsn_count", 0),
            "conflicting_tsn_count": sctp_reassembly.get("conflicting_tsn_count", 0),
            "unsupported_idata_chunk_count": sctp_reassembly.get("unsupported_idata_chunk_count", 0),
            "incomplete_messages": sctp_reassembly.get("incomplete_messages", [])[:500],
        },
        "diameter": {
            "message_count": len(diameter_messages),
            "application_counts": dict(Counter(str(item["diameter"].get("application_id")) for item in diameter_messages)),
            "command_counts": dict(Counter(
                item["diameter"].get("command_name") or str(item["diameter"].get("command_code"))
                for item in diameter_messages
            )),
            "transactions": diameter_transactions[:2000],
            "unanswered_request_count": sum(1 for item in diameter_transactions if item["state"] == "request_without_answer_in_capture"),
        },
        "media": {
            "rtp_candidate_packets": len(rtp_candidates),
            "rtp_confirmed_by_sdp_packets": confirmed_rtp,
            "rtp_flow_count": len(rtp_flows),
            "rtp_flows": rtp_flows[:1000],
            "rtp_unlinked_candidate_flow_count": len(rtp_unlinked_flows),
            "rtp_unlinked_candidate_flows": rtp_unlinked_flows[:1000],
            "rtp_match_mismatch_candidate_flow_count": len(rtp_match_mismatch_flows),
            "rtp_match_mismatch_candidate_flows": rtp_match_mismatch_flows[:1000],
            "rtcp_candidate_datagrams": len(rtcp_candidates),
            "rtcp_confirmed_by_sdp_datagrams": confirmed_rtcp,
            "rtcp_packet_type_counts": dict(rtcp_type_counts),
            "rtcp_confirmed_packet_type_counts": dict(confirmed_rtcp_type_counts),
            "receiver_report_packet_count": rtcp_receiver_reports,
            "confirmed_receiver_report_packet_count": confirmed_rtcp_receiver_reports,
            "unmatched_receiver_report_packet_count": max(0, rtcp_receiver_reports - confirmed_rtcp_receiver_reports),
            "rtcp_report_blocks": rtcp_report_blocks[:2000],
            "receiver_report_blocks": receiver_report_blocks[:2000],
            "confirmed_rtcp_report_blocks": confirmed_rtcp_report_blocks[:2000],
            "confirmed_receiver_report_blocks": confirmed_receiver_report_blocks[:2000],
            "quality_limitations": (
                ["No RTCP Receiver Report was associated with an effective SDP media contract; receiver-reported loss/jitter is unavailable for the analyzed media."]
                if confirmed_rtcp_receiver_reports == 0 else []
            ) + ([
                "RTCP Receiver Report packets were present but could not be uniquely linked to an effective SDP media contract."
            ] if rtcp_receiver_reports > confirmed_rtcp_receiver_reports else []) + [
                "RTP sequence gaps are capture-point observations, not proof of network loss.",
                "No MOS is calculated from RTP headers alone.",
                "Audio payload is not decoded, retained or played.",
                "RTP candidates without a unique effective SDP contract are shown separately; they are not confirmed as call media or assigned a codec.",
                "Unique endpoint/PT mismatch findings remain low-confidence candidates and do not create a confirmed RTP MediaLeg.",
            ],
        },
        "diagnostics": enrich_communication_diagnostics(communication_diagnostics[:1000]),
        "capture_caveats": [
            "SIP over TCP is parsed only from bounded, contiguous reassembled runs with valid Content-Length. Incomplete, gapped or conflicting runs are not silently completed; TLS/SIP-TLS on port 5061 remains encrypted.",
            "Classic SCTP DATA B/E fragments are reassembled with TSN ordering, duplicate/conflict/gap checks and bounded resources; I-DATA interleaving remains explicitly unsupported.",
            "SIP Dialogs with different Call-IDs remain separate until an evidence-backed business association is available.",
            "Only media endpoints explicitly present in SDP are used to confirm RTP/RTCP candidates.",
            "Encrypted SIP/SRTP/IPsec content is not decrypted.",
        ],
    }
    if frame_order_fallback:
        _suppress_untrusted_wallclock_outputs(report)
    return report
