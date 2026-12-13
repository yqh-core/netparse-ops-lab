from __future__ import annotations

import ipaddress
import re
from typing import Any

MAX_SDP_BYTES = 256 * 1024
MAX_SDP_LINES = 2048
MAX_SDP_LINE_BYTES = 4096
MAX_SDP_MID_LENGTH = 128  # Local identity bound; over-limit values are rejected, never truncated.

_SDP_TOKEN = re.compile(r"^[\x21\x23-\x27\x2A-\x2B\x2D-\x2E\x30-\x39\x41-\x5A\x5E-\x7E]+$")

_DIRECTIONS = {"sendrecv", "sendonly", "recvonly", "inactive"}
_SENSITIVE_ATTRIBUTES = {"crypto", "ice-pwd", "ice-ufrag", "key-mgmt"}


def _connection(value: str) -> dict[str, Any] | None:
    parts = value.split()
    if len(parts) < 3:
        return None
    net_type, address_type, address_value = parts[:3]
    address_parts = address_value.split("/")
    address = address_parts[0]
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        parsed = None
    return {
        "network_type": net_type,
        "address_type": address_type,
        "address": address,
        "ip_version": parsed.version if parsed else None,
        "multicast": bool(parsed and parsed.is_multicast),
        # Multi-address/TTL suffix semantics must not be collapsed into one
        # endpoint when a multi-port RTP m-line is being associated.
        "has_address_suffix": len(address_parts) > 1,
    }


def parse_sdp(payload: bytes | str) -> dict[str, Any]:
    """Parse bounded SDP session/media facts without retaining raw SDP or key attributes."""
    if isinstance(payload, bytes):
        if len(payload) > MAX_SDP_BYTES:
            return {"status": "rejected", "error": "SDP exceeds the 256 KiB parser limit", "media": []}
        text = payload.decode("utf-8", errors="replace")
    else:
        text = payload
        if len(text.encode("utf-8", errors="replace")) > MAX_SDP_BYTES:
            return {"status": "rejected", "error": "SDP exceeds the 256 KiB parser limit", "media": []}

    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(raw_lines) > MAX_SDP_LINES:
        return {"status": "rejected", "error": "SDP exceeds the 2048 line parser limit", "media": []}

    session: dict[str, Any] = {
        "connection": None,
        "connection_line_count": 0,
        "direction": "sendrecv",
        "origin_username": None,
        "origin_session_id": None,
        "origin_version": None,
        "origin_network_type": None,
        "origin_address_type": None,
        "origin_address": None,
        "name_present": False,
        "groups": [],
        "group_lines": [],
        "attributes": [],
    }
    media_sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    diagnostics: list[str] = []
    offsets: list[dict[str, Any]] = []
    newline_width = 2 if "\r\n" in text else 1
    byte_offset = 0

    for line_number, line in enumerate(raw_lines, start=1):
        encoded = line.encode("utf-8", errors="replace")
        if len(encoded) > MAX_SDP_LINE_BYTES:
            diagnostics.append(f"line {line_number} exceeds the 4096-byte line limit")
            byte_offset += len(encoded) + newline_width
            continue
        if not line:
            byte_offset += len(encoded) + newline_width
            continue
        if len(line) < 2 or line[1] != "=":
            diagnostics.append(f"line {line_number} does not use the SDP type=value form")
            byte_offset += len(encoded) + newline_width
            continue

        kind, value = line[0], line[2:]
        if kind == "o":
            parts = value.split()
            if len(parts) >= 6:
                session["origin_username"] = parts[0]
                session["origin_session_id"] = parts[1]
                session["origin_version"] = parts[2]
                session["origin_network_type"] = parts[3]
                session["origin_address_type"] = parts[4]
                session["origin_address"] = parts[5]
                offsets.append({
                    "name": "SDP Origin",
                    "line": line_number,
                    "byte_offset": byte_offset,
                    "raw_line": line,
                    # Wireshark's sdp.owner field covers the o= line content,
                    # excluding its CRLF/LF delimiter.
                    "raw_length": len(encoded),
                })
        elif kind == "s":
            session["name_present"] = True
        elif kind == "c":
            conn = _connection(value)
            if current is None:
                session["connection_line_count"] += 1
                session["connection"] = conn
            else:
                current["connection_line_count"] += 1
                current["connection"] = conn
            offsets.append({"name": "SDP Connection", "value": conn["address"] if conn else value,
                            "line": line_number, "byte_offset": byte_offset, "raw_line": line, "raw_length": len(encoded)})
        elif kind == "m":
            parts = value.split()
            if len(parts) < 4:
                diagnostics.append(f"line {line_number} has an incomplete media description")
            else:
                port_part = parts[1].split("/", 1)
                try:
                    port = int(port_part[0])
                    port_count = int(port_part[1]) if len(port_part) > 1 else 1
                    if not (0 <= port <= 65535) or port_count < 1:
                        raise ValueError
                except ValueError:
                    port, port_count = None, None
                    diagnostics.append(f"line {line_number} has an invalid media port")
                payload_types: list[int | str] = []
                for item in parts[3:]:
                    try:
                        payload_types.append(int(item))
                    except ValueError:
                        payload_types.append(item)
                current = {
                    "media": parts[0],
                    "port": port,
                    "port_count": port_count,
                    "protocol": parts[2],
                    "payload_types": payload_types,
                    "connection": None,
                    "connection_line_count": 0,
                    "direction": None,
                    "rtpmap": {},
                    "fmtp": {},
                    "ptime_ms": None,
                    "maxptime_ms": None,
                    "rtcp_port": None,
                    "rtcp_connection": None,
                    "rtcp_mux": False,
                    "mid": None,
                    "bundle_only": False,
                    "mid_status": "missing",
                    "mid_attribute_count": 0,
                    "_mid_values": [],
                    "ssrcs": [],
                    "attributes": [],
                    "line": line_number,
                }
                media_sections.append(current)
                offsets.append({"name": "SDP Media", "value": parts[0], "line": line_number,
                                "byte_offset": byte_offset, "raw_line": line, "raw_length": len(encoded)})
        elif kind == "a":
            attr_name, sep, attr_value = value.partition(":")
            name = attr_name.strip().lower()
            attr_value = attr_value.strip() if sep else ""
            if name in _SENSITIVE_ATTRIBUTES:
                # These attributes may contain encryption keys or credentials. Never echo them.
                byte_offset += len(encoded) + newline_width
                continue
            target = current if current is not None else session
            if name in _DIRECTIONS:
                target["direction"] = name
            elif name == "rtpmap" and current is not None:
                match = re.match(r"^(\d+)\s+([^/\s]+)/(\d+)(?:/(\d+))?$", attr_value)
                if match:
                    current["rtpmap"][int(match.group(1))] = {
                        "encoding": match.group(2),
                        "clock_rate": int(match.group(3)),
                        "channels": int(match.group(4) or 1),
                    }
                else:
                    diagnostics.append(f"line {line_number} has an invalid rtpmap attribute")
            elif name == "fmtp" and current is not None:
                parts = attr_value.split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    current["fmtp"][int(parts[0])] = parts[1]
            elif name == "ptime" and current is not None:
                try:
                    current["ptime_ms"] = float(attr_value)
                except ValueError:
                    diagnostics.append(f"line {line_number} has an invalid ptime")
            elif name == "maxptime" and current is not None:
                try:
                    current["maxptime_ms"] = float(attr_value)
                except ValueError:
                    diagnostics.append(f"line {line_number} has an invalid maxptime")
            elif name == "rtcp" and current is not None:
                parts = attr_value.split()
                if parts and parts[0].isdigit() and 0 <= int(parts[0]) <= 65535:
                    current["rtcp_port"] = int(parts[0])
                    if len(parts) >= 4:
                        current["rtcp_connection"] = _connection(" ".join(parts[1:4]))
                else:
                    diagnostics.append(f"line {line_number} has an invalid rtcp attribute")
            elif name == "rtcp-mux" and current is not None:
                current["rtcp_mux"] = True
            elif name == "mid" and current is not None:
                current["_mid_values"].append(value.partition(":")[2])
            elif name == "bundle-only" and current is not None:
                if sep:
                    current["bundle_only"] = False
                    diagnostics.append(f"line {line_number} bundle-only attribute must not have a value")
                else:
                    current["bundle_only"] = True
            elif name == "ssrc" and current is not None:
                ssrc = attr_value.split(None, 1)[0] if attr_value else ""
                if ssrc.isdigit():
                    current["ssrcs"].append(int(ssrc))
            elif name == "group" and current is None:
                session["groups"].append(attr_value[:256])
                session["group_lines"].append({"value": attr_value, "line": line_number})
            elif name in {"recvonly", "sendonly", "sendrecv", "inactive"}:
                target["direction"] = name
            elif name in {"rtcp-fb", "extmap", "setup", "fingerprint", "ice-options"}:
                # Keep names/short values helpful for diagnostics, but not key material.
                target.setdefault("attributes", []).append({"name": name, "value": attr_value[:256]})
            else:
                target.setdefault("attributes", []).append({"name": name, "value_present": bool(attr_value)})
        byte_offset += len(encoded) + newline_width

    # Resolve MID attributes only after every media section is known. A MID is
    # an SDP-session-wide identity; silently keeping the last duplicate would
    # make downstream RTP/RTCP association unsafe.
    for section in media_sections:
        values = section.pop("_mid_values", [])
        section["mid_attribute_count"] = len(values)
        if not values:
            section["mid"] = None
            section["mid_status"] = "missing"
            continue
        if len(values) > 1:
            section["mid"] = None
            section["mid_status"] = "duplicate_attribute"
            diagnostics.append(
                f"media section at line {section['line']} has multiple MID attributes"
            )
            continue
        mid_value = values[0]
        if not mid_value:
            section["mid"] = None
            section["mid_status"] = "empty"
            diagnostics.append(
                f"media section at line {section['line']} has an empty MID attribute"
            )
        elif len(mid_value) > MAX_SDP_MID_LENGTH:
            section["mid"] = None
            section["mid_status"] = "too_long"
            diagnostics.append(
                f"media section at line {section['line']} MID exceeds the {MAX_SDP_MID_LENGTH}-character identity limit"
            )
        elif not _SDP_TOKEN.fullmatch(mid_value):
            section["mid"] = None
            section["mid_status"] = "invalid_token"
            diagnostics.append(
                f"media section at line {section['line']} has an invalid MID token"
            )
        else:
            section["mid"] = mid_value
            section["mid_status"] = "valid"

    mid_owners: dict[str, list[dict[str, Any]]] = {}
    for section in media_sections:
        if section["mid_status"] == "valid":
            mid_owners.setdefault(section["mid"], []).append(section)
    for mid_value, owners in mid_owners.items():
        if len(owners) > 1:
            for section in owners:
                section["mid"] = None
                section["mid_status"] = "duplicate_session"
            diagnostics.append(
                f"MID value is not unique across media sections ({len(owners)} sections)"
            )

    group_analysis_groups: list[dict[str, Any]] = []
    group_analysis_diagnostics: list[str] = []
    if not session["group_lines"]:
        group_analysis_status = "not_requested"
    else:
        invalid_mid_statuses = {
            "duplicate_attribute", "empty", "too_long", "invalid_token", "duplicate_session"
        }
        if any(section["mid_status"] == "missing" for section in media_sections):
            group_analysis_status = "disabled_missing_mid"
            for group_line in session["group_lines"]:
                parts = group_line["value"].split()
                group_analysis_groups.append({
                    "semantics": parts[0] if parts else None,
                    "mids": parts[1:] if parts else [],
                    "line": group_line["line"],
                    "status": "disabled_missing_mid",
                    "reason_code": "GROUPING_DISABLED_MISSING_MID",
                })
            group_analysis_diagnostics.append(
                "media grouping is disabled because at least one media section has no MID"
            )
        elif any(section["mid_status"] in invalid_mid_statuses for section in media_sections):
            group_analysis_status = "disabled_invalid_mid"
            for group_line in session["group_lines"]:
                parts = group_line["value"].split()
                group_analysis_groups.append({
                    "semantics": parts[0] if parts else None,
                    "mids": parts[1:] if parts else [],
                    "line": group_line["line"],
                    "status": "disabled_invalid_mid",
                    "reason_code": "GROUPING_DISABLED_INVALID_MID",
                })
            group_analysis_diagnostics.append(
                "media grouping is disabled because one or more MID values are invalid or ambiguous"
            )
        else:
            mid_by_value = {
                section["mid"]: section
                for section in media_sections
                if section["mid_status"] == "valid"
            }
            for group_line in session["group_lines"]:
                parts = group_line["value"].split()
                semantics = parts[0] if parts else None
                mids = parts[1:] if parts else []
                group = {
                    "semantics": semantics,
                    "mids": mids,
                    "line": group_line["line"],
                    "status": "valid",
                    "reason_code": None,
                }
                if not semantics or not _SDP_TOKEN.fullmatch(semantics):
                    group["status"] = "invalid_semantics"
                    group["reason_code"] = "GROUP_INVALID_SEMANTICS"
                    group_analysis_diagnostics.append(
                        f"group attribute at line {group_line['line']} has invalid semantics"
                    )
                else:
                    unknown_mids = [mid for mid in mids if mid not in mid_by_value]
                    if unknown_mids:
                        # RFC 5888 §6: ignore the group attribute line as a whole.
                        group["status"] = "ignored_unknown_mid"
                        group["reason_code"] = "GROUP_UNKNOWN_MID"
                        group_analysis_diagnostics.append(
                            f"group attribute at line {group_line['line']} references an unknown MID"
                        )
                    elif semantics == "BUNDLE" and any(
                        mid_by_value[mid]["port"] == 0
                        and not mid_by_value[mid]["bundle_only"]
                        for mid in mids
                    ):
                        # RFC 5888 §9.2 disallows rejected port-zero media in
                        # group membership. RFC 8843 defines bundle-only as the
                        # explicit exception for a zero-port BUNDLE section.
                        group["status"] = "invalid_rejected_media"
                        group["reason_code"] = "BUNDLE_GROUP_INCLUDES_REJECTED_MEDIA"
                        group_analysis_diagnostics.append(
                            f"BUNDLE group at line {group_line['line']} includes a port-zero media section"
                        )
                group_analysis_groups.append(group)

            # RFC 8843 §5: a media section can belong to at most one BUNDLE
            # group at a time. This does not prohibit the same MID from also
            # appearing in a group with different semantics (e.g. LS).
            bundle_group_owners: dict[str, list[dict[str, Any]]] = {}
            for group in group_analysis_groups:
                if group["semantics"] == "BUNDLE" and group["status"] == "valid":
                    for mid in set(group["mids"]):
                        bundle_group_owners.setdefault(mid, []).append(group)
            for mid, owners in bundle_group_owners.items():
                if len(owners) > 1:
                    for group in owners:
                        group["status"] = "invalid_multiple_bundle_groups"
                        group["reason_code"] = "MID_IN_MULTIPLE_BUNDLE_GROUPS"
                    group_analysis_diagnostics.append(
                        f"MID {mid!r} is listed in more than one BUNDLE group"
                    )

            if any(group["status"] != "valid" for group in group_analysis_groups):
                group_analysis_status = "partial"
            else:
                group_analysis_status = "valid"

    diagnostics.extend(group_analysis_diagnostics)
    group_analysis = {
        "status": group_analysis_status,
        "negotiation_state": "not_evaluated",
        "groups": group_analysis_groups,
        "diagnostics": group_analysis_diagnostics[:64],
    }

    for section in media_sections:
        if section["connection"] is None:
            section["connection"] = session["connection"]
            section["connection_line_count"] = session["connection_line_count"]
        if section["direction"] is None:
            section["direction"] = session["direction"]
        if section["rtcp_mux"]:
            section["rtcp_port"] = section["port"]
            section["rtcp_port_source"] = "rtcp-mux"
        elif section["rtcp_port"] is not None:
            section["rtcp_port_source"] = "sdp-attribute"
        elif section["port"] not in (None, 0):
            section["rtcp_port"] = section["port"] + 1 if section["port"] < 65535 else None
            section["rtcp_port_source"] = "sdp-default-port-plus-one"
        else:
            section["rtcp_port_source"] = "unavailable"
        section["active"] = section["port"] not in (None, 0)
        section["rtp_media"] = "RTP" in str(section["protocol"]).upper()

    return {
        "status": "ok" if not diagnostics else "partial",
        "origin_username": session["origin_username"],
        "origin_session_id": session["origin_session_id"],
        "origin_version": session["origin_version"],
        "origin_network_type": session["origin_network_type"],
        "origin_address_type": session["origin_address_type"],
        "origin_address": session["origin_address"],
        "connection": session["connection"],
        "direction": session["direction"],
        "groups": session["groups"],
        "group_analysis": group_analysis,
        "media": media_sections,
        "media_count": len(media_sections),
        "diagnostics": diagnostics[:64],
        "field_spans": offsets[:512],
    }
