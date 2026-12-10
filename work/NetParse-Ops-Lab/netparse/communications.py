from __future__ import annotations

from collections import Counter, defaultdict
from statistics import median
from typing import Any


def _packet_application(packet) -> dict[str, Any] | None:
    value = getattr(packet, "application", None)
    return value if isinstance(value, dict) else None


def _message_label(message: dict[str, Any]) -> str:
    if message.get("message_type") == "response":
        return f"SIP/{message.get('status_code')} {message.get('reason') or ''}".strip()
    return str(message.get("method") or "SIP request")


def _dialog_state(messages: list[dict[str, Any]]) -> str:
    methods = {m.get("method") for m in messages if m.get("message_type") == "request"}
    statuses = [m.get("status_code") for m in messages if m.get("message_type") == "response"]
    bye_requests = {
        (m.get("cseq") or {}).get("number")
        for m in messages if m.get("message_type") == "request" and m.get("method") == "BYE"
    }
    bye_success = any(
        m.get("message_type") == "response"
        and (m.get("cseq") or {}).get("method") == "BYE"
        and (m.get("cseq") or {}).get("number") in bye_requests
        and m.get("status_code") is not None and 200 <= m["status_code"] < 300
        for m in messages
    )
    if "BYE" in methods and bye_success:
        return "released_observed"
    invite_success = any(
        m.get("message_type") == "response"
        and (m.get("cseq") or {}).get("method") == "INVITE"
        and m.get("status_code") is not None and 200 <= m["status_code"] < 300
        for m in messages
    )
    if "INVITE" in methods and invite_success and "ACK" in methods:
        return "established_observed"
    if "INVITE" in methods and any(
        m.get("message_type") == "response"
        and (m.get("cseq") or {}).get("method") == "INVITE"
        and m.get("status_code") is not None and m["status_code"] >= 300
        for m in messages
    ):
        return "failed_or_rejected_observed"
    if "INVITE" in methods:
        return "setup_observed_incomplete"
    return "signaling_observed"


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
    timestamps = sorted(float(item["timestamp"]) for item in items)
    intervals_ms = [(b - a) * 1000 for a, b in zip(timestamps, timestamps[1:])]
    return {
        "packet_count": len(items),
        "unique_sequence_count": len(unique),
        "duplicate_sequence_candidates": len(sequences) - len(unique),
        "sequence_gap_candidates": missing,
        "out_of_order_candidates": reordered,
        "median_interarrival_ms": round(median(intervals_ms), 3) if intervals_ms else None,
        "first_timestamp": min(timestamps),
        "last_timestamp": max(timestamps),
        "first_sequence": sequences[0],
        "last_sequence": sequences[-1],
    }


def build_communication_report(packets: list[Any]) -> dict[str, Any] | None:
    """Correlate decoded SIP, SDP, RTP and RTCP facts without guessing across Call-IDs."""
    sip_messages: list[dict[str, Any]] = []
    rtp_candidates: list[dict[str, Any]] = []
    rtcp_candidates: list[dict[str, Any]] = []

    for packet in packets:
        app = _packet_application(packet)
        if not app:
            continue
        protocol = app.get("protocol")
        item = {
            "frame": packet.index,
            "timestamp": packet.timestamp,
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

    if not sip_messages and not rtp_candidates and not rtcp_candidates:
        return None

    sip_messages.sort(key=lambda item: (item["timestamp"], item["frame"]))
    registrations_by_key: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    transactions_by_key: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    calls_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    sdp_revisions: list[dict[str, Any]] = []

    for message in sip_messages:
        cseq = message.get("cseq") or {}
        cseq_number = cseq.get("number")
        cseq_method = cseq.get("method")
        call_id = message.get("call_id")
        transaction_key = (
            call_id, message.get("via_branch"), cseq_number,
            cseq_method or message.get("method"),
        )
        if call_id or cseq_number is not None:
            transactions_by_key[transaction_key].append(message)
        if (message.get("method") == "REGISTER" or cseq_method == "REGISTER"):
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
                "call_id": call_id,
                "cseq": message.get("cseq"),
                "method": message.get("method") or cseq_method,
                "origin_version": sdp.get("origin_version"),
                "status": sdp.get("status"),
                "media": sdp.get("media", []),
            })

    transactions = []
    for key, group in transactions_by_key.items():
        request = next((m for m in group if m.get("message_type") == "request"), None)
        responses = [m for m in group if m.get("message_type") == "response"]
        transactions.append({
            "call_id": key[0],
            "via_branch": key[1],
            "cseq_number": key[2],
            "method": key[3],
            "request_frame": request.get("frame") if request else None,
            "response_frames": [m["frame"] for m in responses],
            "response_codes": [m.get("status_code") for m in responses],
            "completed_2xx": any(m.get("status_code") is not None and 200 <= m["status_code"] < 300 for m in responses),
        })
    transactions.sort(key=lambda item: (
        item["request_frame"] if item["request_frame"] is not None else 10**18,
        item["cseq_number"] if item["cseq_number"] is not None else -1,
    ))

    registrations = []
    for key, group in registrations_by_key.items():
        requests = [m for m in group if m.get("message_type") == "request" and m.get("method") == "REGISTER"]
        responses = [m for m in group if m.get("message_type") == "response" and (m.get("cseq") or {}).get("method") == "REGISTER"]
        response_codes = [m.get("status_code") for m in responses if m.get("status_code") is not None]
        challenge = any(code in {401, 407} for code in response_codes)
        auth_retry = any(m.get("authorization_present") or m.get("proxy_authorization_present") for m in requests)
        success = any(200 <= code < 300 for code in response_codes)
        hard_failure = any(code >= 300 and code not in {401, 407} for code in response_codes)
        state = "success_observed" if success else (
            "challenge_pending" if challenge else ("failure_observed" if hard_failure else "pending_or_incomplete")
        )
        registrations.append({
            "call_id": key[0],
            "from_uri": key[1],
            "to_uri": key[2],
            "request_count": len(requests),
            "request_frames": [m["frame"] for m in requests],
            "response_codes": response_codes,
            "challenge_observed": challenge,
            "authenticated_retry_observed": auth_retry,
            "state": state,
            "expires_values": [m.get("expires") for m in requests if m.get("expires") is not None],
        })
    registrations.sort(key=lambda item: (item["request_frames"][0] if item["request_frames"] else 10**18))

    calls = []
    for call_id, group in calls_by_id.items():
        group.sort(key=lambda item: (item["timestamp"], item["frame"]))
        methods = [m.get("method") for m in group if m.get("message_type") == "request" and m.get("method")]
        codes = [m.get("status_code") for m in group if m.get("message_type") == "response"]
        canonical_pairs = sorted({
            tuple(sorted((m.get("from_tag") or "", m.get("to_tag") or "")))
            for m in group if m.get("from_tag") or m.get("to_tag")
        })
        dialogs = []
        for tag_a, tag_b in canonical_pairs:
            dialog_messages = [
                m for m in group
                if tuple(sorted((m.get("from_tag") or "", m.get("to_tag") or ""))) == (tag_a, tag_b)
                or (
                    (not m.get("to_tag") or not m.get("from_tag"))
                    and (m.get("from_tag") in {tag_a, tag_b} or m.get("to_tag") in {tag_a, tag_b})
                )
            ]
            dialogs.append({
                "local_or_remote_tags": [tag for tag in (tag_a, tag_b) if tag],
                "message_count": len(dialog_messages),
                "state": _dialog_state(dialog_messages),
                "first_frame": min((m["frame"] for m in dialog_messages), default=None),
                "last_frame": max((m["frame"] for m in dialog_messages), default=None),
            })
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
            "state": _dialog_state(group),
            "timeline": [
                {"frame": m["frame"], "timestamp": m["timestamp"], "message": _message_label(m),
                 "cseq": m.get("cseq"), "from_tag": m.get("from_tag"), "to_tag": m.get("to_tag")}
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
    confirmed_rtp = 0
    for item in rtp_candidates:
        rtp = item.get("rtp") or {}
        if rtp.get("status") != "candidate":
            continue
        endpoints = {
            (item.get("src_ip"), item.get("src_port")),
            (item.get("dst_ip"), item.get("dst_port")),
        }
        payload_type = rtp.get("payload_type")
        matched = [
            section for section in media_sections
            if section["rtp_endpoint"] in endpoints
            and (not section["payload_types"] or payload_type in section["payload_types"])
        ]
        logical_matches = {
            (section["call_id"], section["media_index"], section["mid"], section["media"]): section
            for section in matched
        }
        if len(logical_matches) == 1:
            matched_section = max(logical_matches.values(), key=lambda section: section["revision_index"])
            mapped_codec = matched_section["rtpmap"].get(payload_type)
            static_codec = {0: "PCMU", 3: "GSM", 4: "G723", 5: "DVI4-8000", 8: "PCMA", 9: "G722", 18: "G729"}.get(payload_type)
            item["application"]["confirmed_by_sdp"] = True
            item["application"]["media_match"] = {
                "sdp_frame": matched_section["sdp_frame"],
                "media_index": matched_section["media_index"],
                "mid": matched_section["mid"],
                "call_id": matched_section["call_id"],
                "codec": (mapped_codec or {}).get("encoding") or static_codec,
                "clock_rate": (mapped_codec or {}).get("clock_rate") or (8000 if static_codec else None),
            }
            confirmed_rtp += 1
            item["application"]["classification"] = "RTP"
            packet = next((p for p in packets if p.index == item["frame"]), None)
            if packet is not None and "RTP candidate" in packet.protocol_stack:
                packet.protocol_stack[packet.protocol_stack.index("RTP candidate")] = "RTP"
            key = (
                item.get("src_ip"), item.get("src_port"), item.get("dst_ip"), item.get("dst_port"),
                rtp.get("ssrc"), payload_type,
            )
            rtp_groups[key].append(item)
        else:
            item["application"]["confirmed_by_sdp"] = False
            item["application"]["classification"] = "RTP candidate"

    rtcp_type_counts: Counter[str] = Counter()
    rtcp_receiver_reports = 0
    rtcp_report_blocks = []
    confirmed_rtcp = 0
    for item in rtcp_candidates:
        rtcp = item.get("rtcp") or {}
        if rtcp.get("status") != "candidate":
            continue
        endpoints = {
            (item.get("src_ip"), item.get("src_port")),
            (item.get("dst_ip"), item.get("dst_port")),
        }
        matched = [
            section for section in media_sections
            if section["rtcp_endpoint"] in endpoints
            or (section["rtcp_mux"] and section["rtp_endpoint"] in endpoints)
        ]
        logical_matches = {
            (section["call_id"], section["media_index"], section["mid"], section["media"]): section
            for section in matched
        }
        if len(logical_matches) == 1:
            item["application"]["confirmed_by_sdp"] = True
            item["application"]["classification"] = "RTCP"
            confirmed_rtcp += 1
            packet = next((p for p in packets if p.index == item["frame"]), None)
            if packet is not None and "RTCP candidate" in packet.protocol_stack:
                packet.protocol_stack[packet.protocol_stack.index("RTCP candidate")] = "RTCP"
        else:
            item["application"]["confirmed_by_sdp"] = False
            item["application"]["classification"] = "RTCP candidate"
        for rtcp_packet in rtcp.get("packets", []):
            name = rtcp_packet.get("name", "unknown")
            rtcp_type_counts[name] += 1
            if name == "RR":
                rtcp_receiver_reports += 1
                rtcp_report_blocks.extend(rtcp_packet.get("report_blocks", []))

    rtp_flows = []
    for key, group in rtp_groups.items():
        flow = {
            "src_ip": key[0], "src_port": key[1], "dst_ip": key[2], "dst_port": key[3],
            "ssrc": key[4], "payload_type": key[5],
            **_sequence_stats(group),
            "evidence_frames": [item["frame"] for item in group[:32]],
        }
        rtp_flows.append(flow)
    rtp_flows.sort(key=lambda item: (-item["packet_count"], item["src_ip"] or ""))

    sip_responses = [m for m in sip_messages if m.get("message_type") == "response"]
    sip_requests = [m for m in sip_messages if m.get("message_type") == "request"]
    return {
        "status": "analyzed",
        "scope": "SIP/SDP/RTP/RTCP over observed UDP datagrams",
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
                    "frame": m["frame"], "timestamp": m["timestamp"],
                    "message": _message_label(m), "call_id": m.get("call_id"),
                    "cseq": m.get("cseq"), "from_uri": m.get("from_uri"), "to_uri": m.get("to_uri"),
                    "from_tag": m.get("from_tag"), "to_tag": m.get("to_tag"),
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
            "revisions": sdp_revisions[:1000],
            "media_sections": [
                {k: v for k, v in section.items() if k not in {"rtp_endpoint", "rtcp_endpoint"}}
                for section in media_sections[:2000]
            ],
        },
        "media": {
            "rtp_candidate_packets": len(rtp_candidates),
            "rtp_confirmed_by_sdp_packets": confirmed_rtp,
            "rtp_flow_count": len(rtp_flows),
            "rtp_flows": rtp_flows[:1000],
            "rtcp_candidate_datagrams": len(rtcp_candidates),
            "rtcp_confirmed_by_sdp_datagrams": confirmed_rtcp,
            "rtcp_packet_type_counts": dict(rtcp_type_counts),
            "receiver_report_packet_count": rtcp_receiver_reports,
            "receiver_report_blocks": rtcp_report_blocks[:2000],
            "quality_limitations": (
                ["No RTCP Receiver Report was observed; receiver-reported loss/jitter is unavailable."]
                if rtcp_receiver_reports == 0 else []
            ) + [
                "RTP sequence gaps are capture-point observations, not proof of network loss.",
                "No MOS is calculated from RTP headers alone.",
                "Audio payload is not decoded, retained or played.",
            ],
        },
        "capture_caveats": [
            "SIP/UDP messages are parsed per datagram. SIP over TCP is not yet integrated; the stream-framing helper is a separate primitive.",
            "SIP Dialogs with different Call-IDs remain separate until an evidence-backed business association is available.",
            "Only media endpoints explicitly present in SDP are used to confirm RTP/RTCP candidates.",
            "Encrypted SIP/SRTP/IPsec content is not decrypted.",
        ],
    }
