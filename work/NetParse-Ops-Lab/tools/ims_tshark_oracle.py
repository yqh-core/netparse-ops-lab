from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

# Direct execution sets sys.path[0] to the tools directory, not its parent.
# Add the application root so this CLI works from a clean Windows checkout.
APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from netparse.service import analyze_capture


PROTOCOL_FILTERS = ("sip", "sdp", "rtp", "rtcp", "sctp", "diameter")
FIELD_CANDIDATES = (
    "sip.Method",
    "sip.Status-Code",
    "sip.CSeq.seq",
    "sip.CSeq.method",
    "sdp.media.media",
    "sdp.media.port",
    "sdp.media.proto",
    "sdp.media.format",
    "sdp.connection_info.address_type",
    "rtp.ssrc",
    "rtp.seq",
    "rtp.p_type",
    "rtcp.pt",
    "sctp.srcport",
    "sctp.dstport",
    "diameter.cmd.code",
    "diameter.applicationId",
    "diameter.hopbyhopid",
    # Whole-line fields allow every repeated media section and core SIP header
    # to be compared, in addition to the individual scalar dissector fields.
    "sip.Request-Line",
    "sip.Status-Line",
    "sip.Via",
    "sip.From",
    "sip.To",
    "sip.Call-ID",
    "sip.CSeq",
    "sdp.owner",
    "sdp.connection_info",
    "sdp.media",
)
FIELD_MULTI_VALUE_FIELDS = {"sdp.media"}
FIELD_OFFSET_NAMES = {
    "rtp.ssrc": "RTP SSRC",
    "rtp.seq": "RTP Sequence Number",
    "rtp.p_type": "RTP Payload Type",
    "rtcp.pt": "RTCP Packet Type Candidate",
    "sctp.srcport": "SCTP Source Port",
    "sctp.dstport": "SCTP Destination Port",
    "diameter.cmd.code": "Diameter Command Code",
    "diameter.applicationId": "Diameter Application ID",
    "diameter.hopbyhopid": "Diameter Hop-by-Hop Identifier",
    "sip.Request-Line": "SIP Start Line",
    "sip.Status-Line": "SIP Start Line",
    "sip.Via": "SIP via",
    "sip.From": "SIP from",
    "sip.To": "SIP to",
    "sip.Call-ID": "SIP call-id",
    "sip.CSeq": "SIP cseq",
    "sdp.owner": "SDP Origin",
    "sdp.connection_info": "SDP Connection",
    "sdp.media": "SDP Media",
}


def _run(args: list[str], *, timeout: int, max_output: int = 256 * 1024 * 1024) -> str:
    try:
        result = subprocess.run(
            args,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Command timed out after {timeout}s: {args[0]}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[-4000:]
        raise RuntimeError(f"Command failed ({result.returncode}): {' '.join(args)}\n{detail}")
    if len(result.stdout.encode("utf-8", errors="replace")) > max_output:
        raise RuntimeError("TShark output exceeded the 256 MiB safety limit")
    return result.stdout


def tshark_version(executable: str, timeout: int) -> str:
    output = _run([executable, "--version"], timeout=timeout, max_output=1024 * 1024)
    first = output.splitlines()[0] if output.splitlines() else output.strip()
    match = re.search(r"\b(\d+\.\d+\.\d+)\b", first)
    if not match:
        raise RuntimeError(f"Unable to parse TShark version from: {first}")
    return match.group(1)


def parse_field_catalog(output: str) -> set[str]:
    """Extract field abbreviations from TShark -G fields TSV output."""
    fields: set[str] = set()
    for line in output.splitlines():
        if not line.startswith("F\t"):
            continue
        columns = line.split("\t")
        if len(columns) > 2 and columns[2].strip():
            fields.add(columns[2].strip())
    return fields


def parse_field_rows(
    output: str, fields: list[str], *, multi_fields: set[str] | None = None
) -> dict[int, dict[str, Any]]:
    """Parse TShark tabular fields, retaining all occurrences for selected fields.

    TShark's occurrence=a emits repeated field instances joined by the configured
    aggregator. Other fields retain their first occurrence for compatibility.
    """
    multi_fields = multi_fields or set()
    result: dict[int, dict[str, Any]] = {}
    for line in output.splitlines():
        columns = line.split("\t")
        if not columns or not columns[0].strip().isdigit():
            continue
        frame = int(columns[0].strip())
        row: dict[str, Any] = {}
        for index, field_name in enumerate(fields, start=1):
            if index >= len(columns) or columns[index] == "":
                continue
            value = columns[index]
            if field_name in multi_fields:
                row[field_name] = [item for item in value.split("|") if item != ""]
            else:
                row[field_name] = value.split("|", 1)[0]
        result[frame] = row
    return result


def available_fields(executable: str, timeout: int) -> set[str]:
    output = _run([executable, "-G", "fields"], timeout=timeout, max_output=64 * 1024 * 1024)
    return parse_field_catalog(output)


def protocol_frame_numbers(
    executable: str, capture: Path, protocol: str, timeout: int
) -> list[int]:
    output = _run(
        [executable, "-n", "-r", str(capture), "-Y", protocol, "-T", "fields", "-e", "frame.number"],
        timeout=timeout,
    )
    values: list[int] = []
    for line in output.splitlines():
        value = line.strip()
        if value.isdigit():
            values.append(int(value))
    return values


def field_rows(
    executable: str,
    capture: Path,
    fields: list[str],
    timeout: int,
    *,
    multi_fields: set[str] | None = None,
) -> dict[int, dict[str, Any]]:
    if not fields:
        return {}
    multi_fields = multi_fields or set()
    command = [
        executable, "-n", "-r", str(capture), "-T", "fields",
        "-E", "quote=n",
        "-E", "occurrence=a" if multi_fields else "occurrence=f",
    ]
    if multi_fields:
        command.extend(["-E", "aggregator=|"])
    command.extend(["-e", "frame.number"])
    for field_name in fields:
        command.extend(["-e", field_name])
    output = _run(command, timeout=timeout)
    return parse_field_rows(output, fields, multi_fields=multi_fields)


_SDP_CODEC_DISPLAY = {
    # Values are the human-readable labels emitted by TShark's SDP format field.
    # Keep this mapping explicit: an RTP PT number is not the same field value.
    "PCMU": "itu-t g.711 pcmu",
    "PCMA": "itu-t g.711 pcma",
    "G729": "g.729",
    "G723": "itu-t g.723.1",
    "G722": "itu-t g.722",
    "GSM": "gsm",
}
_STATIC_RTP_CODEC_DISPLAY = {
    0: "itu-t g.711 pcmu",
    3: "gsm",
    4: "itu-t g.723.1",
    8: "itu-t g.711 pcma",
    9: "itu-t g.722",
    18: "g.729",
}


def _packet_value(packet: dict[str, Any], field_name: str) -> Any:
    app = packet.get("application") or {}
    message = app.get("message") or {}
    headers = message.get("headers") or {}
    rtp = app.get("rtp") or {}
    rtcp = app.get("rtcp") or {}
    sctp = app.get("sctp") or {}
    rtp_confirmed = app.get("rtp_confirmed_by_sdp") is True
    rtcp_confirmed = app.get("rtcp_confirmed_by_sdp") is True
    if not rtp_confirmed:
        rtp = {}
    if not rtcp_confirmed:
        rtcp = {}
    sdp = message.get("sdp") or {}
    media_sections = sdp.get("media") or []
    media = media_sections[0] if media_sections else {}
    media_lines = []
    for section in media_sections:
        section_port = section.get("port")
        port_text = "" if section_port is None else str(section_port)
        port_count = section.get("port_count")
        if port_text and isinstance(port_count, int) and port_count > 1:
            port_text = f"{port_text}/{port_count}"
        parts = [
            str(section.get("media") or ""),
            port_text,
            str(section.get("protocol") or ""),
            *(str(value) for value in (section.get("payload_types") or [])),
        ]
        media_lines.append(" ".join(part for part in parts if part != ""))
    connection = media.get("connection") or sdp.get("connection") or {}
    payload_types = media.get("payload_types") or []
    rtpmap = media.get("rtpmap") or {}
    first_pt = payload_types[0] if payload_types else None
    codec = rtpmap.get(first_pt, {}).get("encoding") if first_pt is not None else None
    codec_display = (
        _SDP_CODEC_DISPLAY.get(str(codec).upper())
        if codec else _STATIC_RTP_CODEC_DISPLAY.get(first_pt)
    )
    diameter_entries = app.get("diameter_messages") or []
    diameter = (diameter_entries[0].get("message") or {}) if diameter_entries else {}
    is_sctp = app.get("protocol") == "SCTP"

    def first_header(name: str) -> Any:
        value = headers.get(name)
        if isinstance(value, (list, tuple)):
            return value[0] if value else None
        return value

    def first_sdp_line(name: str, prefix: str) -> str | None:
        # The SDP parser retains original line text and occurrence order in offsets.
        # TShark's selected whole-line fields omit the leading "o=" / "c=" marker.
        for item in sdp.get("field_spans") or []:
            if item.get("name") != name:
                continue
            raw_line = item.get("raw_line")
            if isinstance(raw_line, str) and raw_line[:2].lower() == f"{prefix}=":
                return raw_line[2:]
        return None

    message_type = message.get("message_type")
    lookup = {
        "sip.Method": message.get("method"),
        "sip.Status-Code": message.get("status_code"),
        "sip.Request-Line": message.get("start_line") if message_type == "request" else None,
        "sip.Status-Line": message.get("start_line") if message_type == "response" else None,
        "sip.Via": first_header("via"),
        "sip.From": first_header("from"),
        "sip.To": first_header("to"),
        "sip.Call-ID": first_header("call-id"),
        "sip.CSeq": first_header("cseq"),
        "sip.CSeq.seq": (message.get("cseq") or {}).get("number"),
        "sip.CSeq.method": (message.get("cseq") or {}).get("method"),
        "sdp.owner": first_sdp_line("SDP Origin", "o"),
        "sdp.connection_info": first_sdp_line("SDP Connection", "c"),
        "sdp.media": media_lines if media_lines else None,
        "sdp.media.media": media.get("media"),
        "sdp.media.port": media.get("port"),
        "sdp.media.proto": media.get("protocol"),
        "sdp.media.format": codec_display,
        "sdp.connection_info.address_type": connection.get("address_type"),
        "rtp.ssrc": rtp.get("ssrc"),
        "rtp.seq": rtp.get("sequence_number"),
        "rtp.p_type": rtp.get("payload_type"),
        "rtcp.pt": ((rtcp.get("packets") or [{}])[0]).get("type"),
        "sctp.srcport": sctp.get("src_port") if is_sctp else None,
        "sctp.dstport": sctp.get("dst_port") if is_sctp else None,
        "diameter.cmd.code": diameter.get("command_code"),
        "diameter.applicationId": diameter.get("application_id"),
        "diameter.hopbyhopid": diameter.get("hop_by_hop"),
    }
    return lookup.get(field_name)


def _normalize(value: Any) -> Any:
    if value is None or value == "":
        return None
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value).strip()
    try:
        return str(int(text, 0))
    except ValueError:
        return text.casefold()


def parse_pdml_field_offsets(output: str, field_names: list[str]) -> dict[int, dict[str, list[dict[str, int]]]]:
    """Extract only frame number and selected field byte positions from TShark PDML."""
    try:
        root = ET.fromstring(output)
    except ET.ParseError as exc:
        raise RuntimeError(f"TShark returned invalid PDML XML: {exc}") from exc
    selected = set(field_names)
    rows: dict[int, dict[str, dict[str, int]]] = {}
    for packet in root.findall("./packet"):
        frame_number = None
        for field in packet.iter("field"):
            if field.get("name") == "frame.number":
                shown = field.get("show") or field.get("value")
                if shown and shown.isdigit():
                    frame_number = int(shown)
                    break
        if frame_number is None:
            continue
        row: dict[str, list[dict[str, int]]] = {}
        for field in packet.iter("field"):
            name = field.get("name")
            if name not in selected:
                continue
            position, size = field.get("pos"), field.get("size")
            if position is None or size is None:
                continue
            try:
                pos_value, size_value = int(position), int(size)
            except ValueError:
                continue
            if pos_value < 0 or size_value < 1:
                continue
            row.setdefault(name, []).append({"byte_offset": pos_value, "byte_length": size_value})
        if row:
            rows[frame_number] = row
    return rows


def local_field_offsets(
    local_packets: dict[int, dict[str, Any]],
) -> dict[int, dict[str, list[dict[str, int]]]]:
    """Project selected NetParse field nodes while requiring SDP-confirmed media."""
    inverse: dict[str, list[str]] = {}
    for field_name, node_name in FIELD_OFFSET_NAMES.items():
        inverse.setdefault(node_name, []).append(field_name)
    result: dict[int, dict[str, list[dict[str, int]]]] = {}
    for frame, packet in local_packets.items():
        app = packet.get("application") or {}
        protocol = app.get("protocol")
        message = app.get("message") or {}
        row: dict[str, list[dict[str, int]]] = {}
        for item in packet.get("fields") or []:
            for field_name in inverse.get(item.get("name"), []):
                if field_name.startswith("sip.") and protocol != "SIP":
                    continue
                if field_name.startswith("sdp.") and (
                    protocol != "SIP" or message.get("sdp") is None
                ):
                    continue
                if field_name == "sip.Request-Line" and message.get("message_type") != "request":
                    continue
                if field_name == "sip.Status-Line" and message.get("message_type") != "response":
                    continue
                if field_name.startswith("rtp.") and app.get("rtp_confirmed_by_sdp") is not True:
                    continue
                if field_name == "rtcp.pt" and app.get("rtcp_confirmed_by_sdp") is not True:
                    continue
                if field_name.startswith("sctp.") and protocol != "SCTP":
                    continue
                if field_name.startswith("diameter.") and not app.get("diameter_messages"):
                    continue
                bit_offset = int(item.get("bit_offset", 0))
                bit_length = int(item.get("bit_length", 0))
                byte_offset = int(item.get("byte_offset", 0))
                bit_in_first_byte = bit_offset % 8
                byte_length = max(1, (bit_in_first_byte + bit_length + 7) // 8)
                row.setdefault(field_name, []).append({
                    "byte_offset": byte_offset, "byte_length": byte_length
                })
        if row:
            result[int(frame)] = row
    return result


def compare_field_offsets(
    local_rows: dict[int, dict[str, list[dict[str, int]]]],
    tshark_rows: dict[int, dict[str, list[dict[str, int]]]],
    field_names: list[str],
) -> dict[str, dict[str, Any]]:
    """Compare selected absolute frame byte offsets and field widths."""
    result: dict[str, dict[str, Any]] = {}
    frames = sorted(set(local_rows) | set(tshark_rows))
    for name in field_names:
        differences = []
        local_present_frames, tshark_present_frames = set(), set()
        local_occurrences = tshark_occurrences = 0
        for frame in frames:
            local_value = (local_rows.get(frame) or {}).get(name)
            remote_value = (tshark_rows.get(frame) or {}).get(name)
            local_items = local_value if isinstance(local_value, list) else ([local_value] if local_value is not None else [])
            remote_items = remote_value if isinstance(remote_value, list) else ([remote_value] if remote_value is not None else [])
            if local_items:
                local_present_frames.add(frame)
            if remote_items:
                tshark_present_frames.add(frame)
            local_occurrences += len(local_items)
            tshark_occurrences += len(remote_items)
            for index in range(max(len(local_items), len(remote_items))):
                local = local_items[index] if index < len(local_items) else None
                remote = remote_items[index] if index < len(remote_items) else None
                if local == remote:
                    continue
                differences.append({
                    "frame": frame,
                    "occurrence": index + 1,
                    "netparse": local,
                    "tshark": remote,
                    "difference_kind": (
                        "netparse_only" if remote is None else
                        "tshark_only" if local is None else
                        "offset_or_width_mismatch"
                    ),
                })
        result[name] = {
            "netparse_field_frames": len(local_present_frames),
            "tshark_field_frames": len(tshark_present_frames),
            "netparse_field_occurrences": local_occurrences,
            "tshark_field_occurrences": tshark_occurrences,
            "difference_count": len(differences),
            "differences": differences[:200],
            "differences_truncated": len(differences) > 200,
        }
    return result


def local_protocol_frames(report: dict[str, Any]) -> dict[str, set[int]]:
    """Return frame sets for locally confirmed protocol facts, not raw heuristics."""
    frames = {name: set() for name in PROTOCOL_FILTERS}
    for index, packet in enumerate(report.get("packets", []), start=1):
        frame = int(packet.get("index", index))
        app = packet.get("application") or {}
        protocol = app.get("protocol")
        if protocol == "SIP":
            frames["sip"].add(frame)
            if (app.get("message") or {}).get("sdp") is not None:
                frames["sdp"].add(frame)
        if app.get("rtp") is not None and app.get("rtp_confirmed_by_sdp") is True:
            frames["rtp"].add(frame)
        if app.get("rtcp") is not None and app.get("rtcp_confirmed_by_sdp") is True:
            frames["rtcp"].add(frame)
        if protocol == "SCTP":
            frames["sctp"].add(frame)
            if app.get("diameter_messages"):
                frames["diameter"].add(frame)
    return frames


def local_media_candidate_counts(report: dict[str, Any]) -> dict[str, int]:
    counts = {"rtp": 0, "rtcp": 0}
    for packet in report.get("packets", []):
        app = packet.get("application") or {}
        counts["rtp"] += int(app.get("rtp") is not None)
        counts["rtcp"] += int(app.get("rtcp") is not None)
    return counts


def local_protocol_counts(report: dict[str, Any]) -> dict[str, int]:
    return {
        protocol: len(frame_numbers)
        for protocol, frame_numbers in local_protocol_frames(report).items()
    }


def compare_field_rows(
    local_packets: dict[int, dict[str, Any]],
    tshark_rows: dict[int, dict[str, str]],
    fields: list[str],
) -> dict[str, dict[str, Any]]:
    """Compare all frames on either side, including one-sided field presence."""
    result: dict[str, dict[str, Any]] = {}
    candidate_frames = sorted(set(local_packets) | set(tshark_rows))
    for field_name in fields:
        compared = 0
        differences = []
        local_present_frames = []
        tshark_present_frames = []
        for frame in candidate_frames:
            tshark_row = tshark_rows.get(frame) or {}
            remote = _normalize(tshark_row.get(field_name))
            packet = local_packets.get(frame)
            local = _normalize(_packet_value(packet, field_name)) if packet else None
            if local is not None:
                local_present_frames.append(frame)
            if remote is not None:
                tshark_present_frames.append(frame)
            if remote is None and local is None:
                continue
            compared += 1
            if remote != local:
                differences.append({
                    "frame": frame,
                    "netparse": local,
                    "tshark": remote,
                    "difference_kind": (
                        "netparse_only" if remote is None else
                        "tshark_only" if local is None else
                        "value_mismatch"
                    ),
                })
        result[field_name] = {
            "compared_frames": compared,
            "netparse_value_frames": len(local_present_frames),
            "tshark_value_frames": len(tshark_present_frames),
            "difference_count": len(differences),
            "differences": differences[:200],
            "differences_truncated": len(differences) > 200,
        }
    return result


def build_comparison(
    capture: Path, executable: str, expected_version: str | None, timeout: int
) -> dict[str, Any]:
    if not capture.is_file():
        raise FileNotFoundError(capture)
    size = capture.stat().st_size
    if size > 100 * 1024 * 1024:
        raise RuntimeError("This oracle POC is capped at 100 MiB per capture")
    version = tshark_version(executable, timeout)
    if expected_version and version != expected_version:
        raise RuntimeError(
            f"TShark version mismatch: expected {expected_version}, found {version}"
        )

    data = capture.read_bytes()
    netparse_report = analyze_capture(data, filename=capture.name)
    local_packets = {
        int(packet.get("index", index + 1)): packet
        for index, packet in enumerate(netparse_report.get("packets", []))
    }
    tshark_protocol_frames = {
        protocol: set(protocol_frame_numbers(executable, capture, protocol, timeout))
        for protocol in PROTOCOL_FILTERS
    }
    local_frames = local_protocol_frames(netparse_report)
    count_comparison = {}
    frame_comparison = {}
    for protocol in PROTOCOL_FILTERS:
        local_set = local_frames[protocol]
        tshark_set = tshark_protocol_frames[protocol]
        only_local = sorted(local_set - tshark_set)
        only_tshark = sorted(tshark_set - local_set)
        count_comparison[protocol] = {
            "netparse": len(local_set),
            "tshark": len(tshark_set),
            "delta_netparse_minus_tshark": len(local_set) - len(tshark_set),
            "match": local_set == tshark_set,
        }
        frame_comparison[protocol] = {
            "netparse_only_frames": only_local[:200],
            "tshark_only_frames": only_tshark[:200],
            "netparse_only_truncated": len(only_local) > 200,
            "tshark_only_truncated": len(only_tshark) > 200,
        }

    registered_fields = available_fields(executable, timeout)
    selected_fields = [name for name in FIELD_CANDIDATES if name in registered_fields]
    tshark_rows = field_rows(
        executable, capture, selected_fields, timeout,
        multi_fields=FIELD_MULTI_VALUE_FIELDS.intersection(selected_fields),
    )
    field_comparison = compare_field_rows(local_packets, tshark_rows, selected_fields)

    offset_field_names = [name for name in FIELD_OFFSET_NAMES if name in selected_fields]
    pdml = _run(
        [executable, "-n", "-r", str(capture), "-T", "pdml"],
        timeout=timeout,
        max_output=128 * 1024 * 1024,
    )
    tshark_offsets = parse_pdml_field_offsets(pdml, offset_field_names)
    local_offsets = local_field_offsets(local_packets)
    field_offset_comparison = compare_field_offsets(
        local_offsets, tshark_offsets, offset_field_names
    )

    return {
        "schema": "netparse-ims-tshark-oracle-v1",
        "capture": {
            "name": "capture.pcap",
            "size_bytes": size,
            "sha256_included": False,
            "raw_capture_persisted": False,
        },
        "tshark": {
            "version": version,
            "executable": Path(executable).name or "tshark",
            "protocol_filters": list(PROTOCOL_FILTERS),
            "field_names_checked": selected_fields,
            "candidate_field_names_unavailable": [
                field for field in FIELD_CANDIDATES if field not in registered_fields
            ],
        },
        "protocol_frame_counts": count_comparison,
        "protocol_frame_comparison": frame_comparison,
        "netparse_media_candidate_counts": local_media_candidate_counts(netparse_report),
        "field_value_comparison": field_comparison,
        "field_offset_comparison": field_offset_comparison,
        "scope_notes": [
            "PDML offset comparison includes selected SIP start/header fields, SDP origin/connection/media lines, RTP/RTCP/SCTP and Diameter fields; it does not claim every dissector subfield or SDP attribute is covered.",
            "Repeated selected fields (for example multiple Via headers and multiple SDP m= lines) are compared in occurrence order.",
            "Count differences can reflect heuristic dissection, capture truncation, dissector preferences or distinct protocol-candidate rules.",
            "Field-value comparison is limited to the listed selected fields; NetParse-only and TShark-only frame values are counted as differences.",
            "The capture filename, full executable path and capture SHA-256 are omitted from the output to reduce local environment and capture fingerprint disclosure.",
            "This script does not establish full semantic parity, SIP transaction/dialog parity, or media-quality correctness.",
            "Never upload the original PCAP or an unredacted TShark JSON/PDML export to a public repository.",
        ],
    }


def self_test() -> None:
    assert _normalize(None) is None
    assert _normalize(123) == "123"
    assert _normalize("0x7b") == "123"
    assert _normalize("REGISTER") == "register"
    catalog = parse_field_catalog("F\tMethod\tsip.Method\tFT_STRING\tsip\tSIP method")
    assert catalog == {"sip.Method"}
    rows = parse_field_rows("1\tINVITE\t7", ["sip.Method", "sip.CSeq.seq"])
    assert rows == {1: {"sip.Method": "INVITE", "sip.CSeq.seq": "7"}}
    multi_rows = parse_field_rows(
        "1\taudio 40000 RTP/AVP 0|video 41000 RTP/AVP 96",
        ["sdp.media"], multi_fields={"sdp.media"},
    )
    assert multi_rows == {
        1: {"sdp.media": ["audio 40000 RTP/AVP 0", "video 41000 RTP/AVP 96"]}
    }
    fake = {"application": {"message": {
        "method": "INVITE", "status_code": None, "cseq": {"number": 7, "method": "INVITE"}
    }}}
    assert _packet_value(fake, "sip.Method") == "INVITE"
    assert _packet_value(fake, "sip.CSeq.seq") == 7
    assert _packet_value(fake, "rtp.seq") is None
    pdml = '<pdml><packet><proto name="frame"><field name="frame.number" show="1"/></proto><proto name="rtp"><field name="rtp.ssrc" pos="42" size="4"/></proto></packet></pdml>'
    offsets = parse_pdml_field_offsets(pdml, ["rtp.ssrc"])
    assert offsets == {1: {"rtp.ssrc": [{"byte_offset": 42, "byte_length": 4}]}}
    print("IMS TShark oracle self-test: PASS")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare NetParse IMS evidence counts and selected fields with a fixed-version TShark oracle."
    )
    parser.add_argument("capture", nargs="?", type=Path, help="PCAP/PCAPNG path (kept local)")
    parser.add_argument("--tshark", default=shutil.which("tshark") or "tshark")
    parser.add_argument("--expected-version", default="5.0.0")
    parser.add_argument("--allow-version-mismatch", action="store_true")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--output", type=Path, help="Optional sanitized JSON summary output path")
    parser.add_argument("--strict", action="store_true", help="Return 1 when any selected protocol-frame/field-value/field-offset mismatch exists")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    if args.capture is None:
        parser.error("capture is required unless --self-test is used")
    if args.timeout < 1 or args.timeout > 3600:
        parser.error("--timeout must be between 1 and 3600 seconds")
    expected = None if args.allow_version_mismatch else args.expected_version

    try:
        report = build_comparison(args.capture, args.tshark, expected, args.timeout)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"IMS TShark oracle error: {exc}", file=sys.stderr)
        return 2

    count_mismatches = [
        name for name, item in report["protocol_frame_counts"].items() if not item["match"]
    ]
    frame_mismatches = [
        name for name, item in report["protocol_frame_comparison"].items()
        if item["netparse_only_frames"] or item["tshark_only_frames"]
    ]
    field_mismatches = [
        name for name, item in report["field_value_comparison"].items()
        if item["difference_count"]
    ]
    offset_mismatches = [
        name for name, item in report["field_offset_comparison"].items()
        if item["difference_count"]
    ]
    report["summary"] = {
        "protocol_count_mismatches": count_mismatches,
        "protocol_frame_mismatches": frame_mismatches,
        "field_value_mismatches": field_mismatches,
        "field_offset_mismatches": offset_mismatches,
        "field_coverage_complete": bool(report["tshark"]["field_names_checked"]),
        "strict_match": (
            bool(report["tshark"]["field_names_checked"])
            and not count_mismatches and not frame_mismatches and not field_mismatches and not offset_mismatches
        ),
        "note": "A zero-difference result on this selected field set is not proof of full decoder parity; empty field coverage never passes strict mode.",
    }
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    print(rendered)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    if args.strict and not report["summary"]["strict_match"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
