from __future__ import annotations

import re
from typing import Any

from .sdp import parse_sdp

MAX_SIP_HEADERS = 256
MAX_SIP_LINE_BYTES = 8192
MAX_SIP_BODY_BYTES = 1024 * 1024

_COMPACT_HEADERS = {
    "v": "via", "f": "from", "t": "to", "i": "call-id",
    "m": "contact", "l": "content-length", "c": "content-type",
    "e": "content-encoding", "s": "subject", "k": "supported",
}
_SAFE_HEADERS = {
    "via", "from", "to", "call-id", "cseq", "contact", "route", "record-route",
    "path", "service-route", "expires", "event", "content-type", "content-length",
    "supported", "require", "allow", "p-asserted-identity", "p-served-user",
    "reason", "session-expires", "min-se", "rseq", "rack", "user-agent",
    "server", "subscription-state", "accept", "accept-contact", "refer-to",
    "referred-by", "replaces", "history-info",
}
_SECRET_HEADERS = {
    "authorization", "proxy-authorization", "www-authenticate",
    "proxy-authenticate", "authentication-info", "proxy-authentication-info",
    "security-client", "security-server", "security-verify",
}


def _header_value(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name.lower())
    return values[0] if values else None


def _uri(value: str | None) -> str | None:
    if not value:
        return None
    match = re.search(r"<([^>]+)>", value)
    if match:
        return match.group(1).strip()
    return value.split(";", 1)[0].strip() or None


def _tag(value: str | None) -> str | None:
    if not value:
        return None
    match = re.search(r"(?:^|;)\s*tag\s*=\s*([^;\s]+)", value, re.IGNORECASE)
    return match.group(1) if match else None


def _branch(via: str | None) -> str | None:
    if not via:
        return None
    match = re.search(r"(?:^|;)\s*branch\s*=\s*([^;\s]+)", via, re.IGNORECASE)
    return match.group(1) if match else None


def _via_details(via: str | None) -> tuple[str | None, str | None]:
    """Return the top Via transport and sent-by host[:port] without parameters."""
    if not via:
        return None, None
    match = re.match(
        r"^\s*SIP/2\.0/([A-Z0-9-]+)\s+(\[[^\]]+\](?::\d+)?|[^;,\s]+)",
        via,
        re.IGNORECASE,
    )
    if not match:
        return None, None
    return match.group(1).upper(), match.group(2).lower()


def _parse_rseq(value: str | None) -> int | None:
    if not value or not value.strip().isdigit():
        return None
    number = int(value.strip())
    return number if 1 <= number <= 0x7FFFFFFF else None


def _parse_delta_seconds(value: str | None) -> int | None:
    if not value:
        return None
    token = value.split(";", 1)[0].strip()
    if not token.isdigit():
        return None
    number = int(token)
    return number if 0 <= number <= 0x7FFFFFFF else None


def _session_expires_refresher(value: str | None) -> str | None:
    if not value:
        return None
    match = re.search(r"(?:^|;)\\s*refresher\\s*=\\s*(uac|uas)(?:\\s*;|\\s*$)", value, re.IGNORECASE)
    return match.group(1).lower() if match else None


def _parse_rack(value: str | None) -> dict[str, Any] | None:
    if not value:
        return None
    parts = value.split()
    if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    rseq, cseq = int(parts[0]), int(parts[1])
    method = parts[2].upper()
    if not (1 <= rseq <= 0x7FFFFFFF and 0 <= cseq <= 0x7FFFFFFF and method.isalpha()):
        return None
    return {"rseq": rseq, "cseq": cseq, "method": method}


def _is_sip_start(line: str) -> bool:
    if line.upper().startswith("SIP/2.0 "):
        return True
    parts = line.split()
    return len(parts) == 3 and parts[2].upper() == "SIP/2.0" and parts[0].isalpha()


def parse_sip_datagram(payload: bytes) -> dict[str, Any] | None:
    """Parse one SIP message carried in a UDP datagram.

    Authentication header values are deliberately not returned or retained.
    The caller must preserve the original frame as the forensic source.
    """
    if not payload:
        return None
    first_line_end = payload.find(b"\n")
    if first_line_end < 0:
        first_line = payload.decode("ascii", errors="replace").strip()
    else:
        first_line = payload[:first_line_end].decode("ascii", errors="replace").rstrip("\r")
    if not _is_sip_start(first_line):
        return None

    separator = payload.find(b"\r\n\r\n")
    separator_size = 4
    if separator < 0:
        separator = payload.find(b"\n\n")
        separator_size = 2
    if separator < 0:
        return {
            "protocol": "SIP", "status": "malformed",
            "error": "SIP header/body separator is missing",
            "start_line": first_line, "headers": {}, "field_spans": [],
        }

    header_block = payload[:separator]
    lines = header_block.replace(b"\r\n", b"\n").split(b"\n")
    if not lines or len(lines) - 1 > MAX_SIP_HEADERS:
        return {
            "protocol": "SIP", "status": "rejected",
            "error": "SIP header count exceeds the 256-header limit",
            "start_line": first_line, "headers": {}, "field_spans": [],
        }
    if any(len(line) > MAX_SIP_LINE_BYTES for line in lines):
        return {
            "protocol": "SIP", "status": "rejected",
            "error": "SIP header line exceeds the 8192-byte limit",
            "start_line": first_line, "headers": {}, "field_spans": [],
        }

    start_line = lines[0].decode("ascii", errors="replace").strip()
    request_method = None
    request_uri = None
    status_code = None
    reason = None
    parts = start_line.split(None, 2)
    if start_line.upper().startswith("SIP/2.0 "):
        if len(parts) < 2 or not parts[1].isdigit():
            status = "malformed"
            error = "SIP response line has an invalid status code"
        else:
            status_code = int(parts[1])
            reason = parts[2] if len(parts) > 2 else ""
            status, error = "ok", None
    elif len(parts) == 3 and parts[2].upper() == "SIP/2.0":
        request_method, request_uri = parts[0].upper(), parts[1]
        status, error = "ok", None
    else:
        status, error = "malformed", "SIP start line is invalid"

    unfolded: list[dict[str, Any]] = []
    raw_header_lines = header_block.splitlines()[1:]
    newline_width = 2 if b"\r\n" in header_block else 1
    header_cursor = len(lines[0]) + newline_width
    for raw_line in raw_header_lines:
        value = raw_line.decode("latin-1", errors="replace")
        if value[:1] in (" ", "\t") and unfolded:
            unfolded[-1]["value"] += " " + value.strip()
            unfolded[-1]["raw_length"] += len(raw_line) + newline_width
        else:
            unfolded.append({
                "value": value,
                "byte_offset": header_cursor,
                "raw_length": len(raw_line) + newline_width,
            })
        header_cursor += len(raw_line) + newline_width

    headers: dict[str, list[str]] = {}
    field_spans: list[dict[str, Any]] = []
    auth_present = False
    proxy_auth_present = False
    for record in unfolded:
        line = record["value"]
        raw_name, sep, raw_value = line.partition(":")
        if not sep:
            status, error = "malformed", "SIP header line is missing a colon"
            continue
        name = raw_name.strip().lower()
        name = _COMPACT_HEADERS.get(name, name)
        value = raw_value.strip()
        if name in _SECRET_HEADERS:
            auth_present = auth_present or name in {"authorization", "www-authenticate", "authentication-info"}
            proxy_auth_present = proxy_auth_present or name in {"proxy-authorization", "proxy-authenticate", "proxy-authentication-info"}
        else:
            headers.setdefault(name, []).append(value)
            if name in _SAFE_HEADERS and len(field_spans) < 256:
                field_spans.append({
                    "name": name, "value": value[:1024],
                    "byte_offset": record["byte_offset"],
                    "raw_length": record["raw_length"],
                })

    content_length_values = headers.get("content-length", [])
    content_length_text = content_length_values[0] if content_length_values else None
    if len(content_length_values) > 1:
        if len(set(content_length_values)) > 1:
            status, error = "malformed", "Conflicting SIP Content-Length headers"
        else:
            status, error = "malformed", "Duplicate SIP Content-Length headers"
    content_type = (_header_value(headers, "content-type") or "").split(";", 1)[0].strip().lower()
    body_start = separator + separator_size
    available_body = payload[body_start:]
    content_length = None
    content_length_missing = content_length_text is None
    trailing_length = 0
    if content_length_text is not None:
        try:
            content_length = int(content_length_text)
            if content_length < 0 or content_length > MAX_SIP_BODY_BYTES:
                raise ValueError
        except ValueError:
            status, error = "malformed", "SIP Content-Length is invalid or exceeds the 1 MiB body limit"
            content_length = None
    if content_length is None:
        body = available_body
    else:
        body = available_body[:content_length]
        if len(available_body) < content_length:
            status, error = "truncated", "SIP body is shorter than Content-Length"
        elif len(available_body) > content_length:
            # Bytes after the declared message body are not silently parsed as part of SDP.
            trailing_length = len(available_body) - content_length
        else:
            trailing_length = 0
    if content_length is None:
        trailing_length = 0
    sdp = None
    if content_type == "application/sdp" and status in {"ok", "partial"} and len(body) <= MAX_SIP_BODY_BYTES:
        sdp = parse_sdp(body)

    via = _header_value(headers, "via")
    via_transport, via_sent_by = _via_details(via)
    rseq_value = _parse_rseq(_header_value(headers, "rseq"))
    rack_value = _parse_rack(_header_value(headers, "rack"))
    from_value = _header_value(headers, "from")
    to_value = _header_value(headers, "to")
    call_id = _header_value(headers, "call-id")
    cseq_value = _header_value(headers, "cseq")
    cseq_number = None
    cseq_method = None
    if cseq_value:
        cseq_parts = cseq_value.split()
        if len(cseq_parts) == 2 and cseq_parts[0].isdigit():
            cseq_number, cseq_method = int(cseq_parts[0]), cseq_parts[1].upper()

    expires = _header_value(headers, "expires")
    try:
        expires_value = int(expires) if expires is not None else None
    except ValueError:
        expires_value = None

    session_expires_raw = _header_value(headers, "session-expires")
    min_se_raw = _header_value(headers, "min-se")
    session_expires_seconds = _parse_delta_seconds(session_expires_raw)
    min_se_seconds = _parse_delta_seconds(min_se_raw)
    session_expires_refresher = _session_expires_refresher(session_expires_raw)

    safe_headers = {
        name: values[0] if len(values) == 1 else values
        for name, values in headers.items() if name in _SAFE_HEADERS
    }
    return {
        "protocol": "SIP",
        "status": status,
        "error": error,
        "message_type": "response" if start_line.upper().startswith("SIP/2.0 ") else "request",
        "start_line": start_line,
        "method": request_method,
        "request_uri": request_uri,
        "status_code": status_code,
        "reason": reason,
        "call_id": call_id,
        "cseq": {"number": cseq_number, "method": cseq_method} if cseq_value else None,
        "via_branch": _branch(via),
        "via_transport": via_transport,
        "via_sent_by": via_sent_by,
        "rseq": rseq_value,
        "rack": rack_value,
        "from_uri": _uri(from_value),
        "to_uri": _uri(to_value),
        "from_tag": _tag(from_value),
        "to_tag": _tag(to_value),
        "expires": expires_value,
        "session_expires_seconds": session_expires_seconds,
        "session_expires_refresher": session_expires_refresher,
        "min_se_seconds": min_se_seconds,
        "event": _header_value(headers, "event"),
        "content_type": content_type or None,
        "content_length": content_length,
        "content_length_missing": content_length_missing,
        "body_length": len(body),
        "trailing_data_length": trailing_length,
        "authorization_present": auth_present,
        "proxy_authorization_present": proxy_auth_present,
        "headers": safe_headers,
        "header_count": len(unfolded),
        "field_spans": field_spans,
        "sdp": sdp,
        "sdp_body_offset": body_start if sdp is not None else None,
    }


def extract_sip_stream_messages(data: bytes, *, max_message_bytes: int = 1024 * 1024) -> dict[str, Any]:
    """Extract complete SIP messages from a TCP byte stream using Content-Length framing.

    The returned remainder must be retained by the caller for the next TCP segment.
    This helper does not maintain connection state or perform TCP reassembly.
    """
    messages: list[bytes] = []
    offset = 0
    error = None
    while offset < len(data):
        separator = data.find(b"\r\n\r\n", offset)
        separator_size = 4
        if separator < 0:
            separator = data.find(b"\n\n", offset)
            separator_size = 2
        if separator < 0:
            break
        header_block = data[offset:separator]
        if len(header_block) > max_message_bytes:
            error = "SIP stream header exceeds the message size limit"
            break
        length_values: list[int] = []
        for line in header_block.replace(b"\r\n", b"\n").split(b"\n")[1:]:
            name, sep, value = line.partition(b":")
            normalized_name = name.strip().decode("ascii", "ignore").lower()
            if sep and _COMPACT_HEADERS.get(normalized_name, normalized_name) == "content-length":
                try:
                    length_values.append(int(value.strip()))
                except ValueError:
                    error = "SIP stream Content-Length is invalid"
                    break
        if error:
            break
        if not length_values:
            error = "SIP over stream requires Content-Length framing"
            break
        if len(length_values) > 1:
            error = (
                "SIP stream has conflicting Content-Length headers"
                if len(set(length_values)) > 1
                else "SIP stream has duplicate Content-Length headers"
            )
            break
        length = length_values[0]
        if length < 0 or length > max_message_bytes:
            error = "SIP stream Content-Length exceeds the message size limit"
            break
        end = separator + separator_size + length
        if end > len(data):
            break
        messages.append(data[offset:end])
        offset = end
    return {"messages": messages, "remainder": data[offset:], "error": error}
