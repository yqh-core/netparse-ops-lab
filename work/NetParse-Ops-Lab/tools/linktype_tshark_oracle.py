from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from netparse.decoder import decode_packet
from netparse.pcap import read_capture


FIELD_CANDIDATES: dict[str, tuple[str, ...]] = {
    "Destination MAC": ("eth.dst",),
    "Source MAC": ("eth.src",),
    "Source Address": ("ip.src", "ipv6.src"),
    "Destination Address": ("ip.dst", "ipv6.dst"),
    "SLL Packet Type": ("sll.pkttype", "sll2.pkttype"),
    "SLL Hardware Type": ("sll.hatype", "sll2.hatype"),
    "SLL Address Length": ("sll.halen", "sll2.halen"),
    "SLL Protocol": ("sll.etype", "sll.ltype", "sll.gretype"),
    "SLL2 Protocol": ("sll.etype", "sll.ltype", "sll.gretype"),
    "SLL2 Interface Index": ("sll.ifindex", "sll2.if_index", "sll2.ifindex"),
    "SLL2 Hardware Type": ("sll2.hatype", "sll.hatype"),
    "SLL2 Packet Type": ("sll2.pkttype", "sll.pkttype"),
    "SLL2 Address Length": ("sll2.halen", "sll.halen"),
}
VLAN_FIELD_CANDIDATES = {
    "VID": ("vlan.id",),
    "PCP": ("vlan.priority",),
    "DEI": ("vlan.dei",),
}
IEEE8021AD_FIELD_CANDIDATES = {
    "VID": ("ieee8021ad.id", "ieee8021ad.svid", "ieee8021ad.cvid"),
    "PCP": ("ieee8021ad.priority",),
    "DEI": ("ieee8021ad.dei",),
}
ENUM_VALUES = {
    "host": 0,
    "broadcast": 1,
    "multicast": 2,
    "otherhost": 3,
    "outgoing": 4,
    "ethernet": 1,
    "arphrd_ether": 1,
}


def run(command: list[str], timeout: int = 120) -> str:
    try:
        result = subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Command timed out after {timeout}s: {command[0]}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[-3000:]
        raise RuntimeError(f"Command failed ({result.returncode}): {' '.join(command)}\n{detail}")
    return result.stdout


def tshark_version(executable: str) -> str:
    output = run([executable, "--version"], timeout=30)
    first = output.splitlines()[0] if output.splitlines() else output.strip()
    match = re.search(r"\b(\d+\.\d+\.\d+)\b", first)
    if not match:
        raise RuntimeError(f"Unable to parse TShark version: {first}")
    return match.group(1)


def available_fields(executable: str) -> set[str]:
    output = run([executable, "-G", "fields"], timeout=60)
    return {
        columns[2].strip()
        for line in output.splitlines()
        if line.startswith("F\t")
        for columns in [line.split("\t")]
        if len(columns) > 2 and columns[2].strip()
    }


def parse_pdml(output: str) -> dict[int, dict[str, Any]]:
    try:
        root = ET.fromstring(output)
    except ET.ParseError as exc:
        raise RuntimeError(f"TShark returned invalid PDML XML: {exc}") from exc
    result: dict[int, dict[str, Any]] = {}
    for packet in root.findall("./packet"):
        frame_number = None
        fields: dict[str, list[dict[str, Any]]] = {}
        proto_names = [
            proto.get("name", "")
            for proto in packet.findall("./proto")
            if proto.get("name")
        ]
        for item in packet.iter("field"):
            name = item.get("name")
            if not name:
                continue
            value = {
                "show": item.get("show"),
                "raw_value": item.get("value"),
                "byte_offset": _optional_int(item.get("pos")),
                "byte_length": _optional_int(item.get("size")),
                "bitmask": item.get("bitmask"),
            }
            fields.setdefault(name, []).append(value)
            if name == "frame.number":
                shown = item.get("show") or item.get("value")
                if shown and shown.isdigit():
                    frame_number = int(shown)
        if frame_number is not None:
            interface_values = fields.get("frame.interface_id") or []
            result[frame_number] = {
                "fields": fields,
                "protocols": proto_names,
                "interface_id": (
                    _as_int(interface_values[0].get("show"))
                    if interface_values else None
                ),
            }
    return result


def _optional_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 10)
    except ValueError:
        return None


def _as_int(value: Any) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    try:
        return int(text, 0)
    except ValueError:
        try:
            return int(text, 10)
        except ValueError:
            return None


def normalize_value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return None
    lowered = text.casefold()
    if lowered in ("true", "yes"):
        return 1
    if lowered in ("false", "no"):
        return 0
    if lowered in ENUM_VALUES:
        return ENUM_VALUES[lowered]
    # Dissector labels commonly append the numeric value in parentheses.
    parenthesized = re.search(r"\((0x[0-9a-f]+|\d+)\)\s*$", lowered)
    if parenthesized:
        return int(parenthesized.group(1), 0)
    if lowered.startswith("0x"):
        try:
            return int(lowered, 16)
        except ValueError:
            pass
    if re.fullmatch(r"\d+", lowered):
        return int(lowered, 10)
    try:
        return ipaddress.ip_address(text).compressed.casefold()
    except ValueError:
        pass
    return lowered.replace("-", ":")


def _resolve_field(
    local_name: str,
    available: set[str],
    layer: str | None = None,
    present_fields: set[str] | None = None,
    frame_bytes: bytes | None = None,
    byte_offset: int | None = None,
) -> str | None:
    if local_name in ("Source Address", "Destination Address") and layer == "IPv6":
        suffix = "src" if local_name == "Source Address" else "dst"
        candidates = (f"ipv6.{suffix}",)
    elif local_name in ("Source Address", "Destination Address") and layer == "IPv4":
        suffix = "src" if local_name == "Source Address" else "dst"
        candidates = (f"ip.{suffix}",)
    elif local_name == "Fragment Offset" and layer == "IPv4":
        candidates = ("ip.frag_offset",)
    elif local_name == "Fragment Offset" and layer == "IPv6 Fragment":
        candidates = ("ipv6.fraghdr.offset",)
    elif local_name == "More Fragments" and layer == "IPv6 Fragment":
        candidates = ("ipv6.fraghdr.more",)
    elif local_name == "More Fragments (MF)" and layer == "IPv4":
        candidates = ("ip.flags.mf",)
    elif local_name == "Don't Fragment (DF)" and layer == "IPv4":
        candidates = ("ip.flags.df",)
    elif local_name == "Identification" and layer == "IPv4":
        candidates = ("ip.id",)
    elif local_name == "Fragment Identification" and layer == "IPv6 Fragment":
        candidates = ("ipv6.fraghdr.ident",)
    elif local_name == "Fragment Next Header" and layer == "IPv6 Fragment":
        candidates = ("ipv6.fraghdr.nxt",)
    elif local_name == "Fragment Reserved Bits" and layer == "IPv6 Fragment":
        candidates = ("ipv6.fraghdr.reserved_bits",)
    elif local_name == "Fragment Reserved Octet" and layer == "IPv6 Fragment":
        candidates = ("ipv6.fraghdr.reserved_octet",)
    else:
        vlan = re.fullmatch(r"VLAN (\d+) (VID|PCP|DEI)", local_name)
        if vlan:
            field_part = vlan.group(2)
            vlan_number = int(vlan.group(1))
            outer_is_8021ad = (
                frame_bytes is not None
                and len(frame_bytes) >= 14
                and int.from_bytes(frame_bytes[12:14], "big") == 0x88A8
            )
            if outer_is_8021ad and vlan_number == 1:
                candidates = (
                    ("ieee8021ad.id",)
                    if field_part == "VID"
                    else (f"ieee8021ad.{ 'priority' if field_part == 'PCP' else 'dei' }",)
                )
            elif outer_is_8021ad and vlan_number > 1:
                # TShark 5.0.0 emits the inner C-tag as vlan.* in PDML.
                candidates = (
                    ("vlan.id",)
                    if field_part == "VID"
                    else (f"vlan.{ 'priority' if field_part == 'PCP' else 'dei' }",)
                )
            else:
                candidates = VLAN_FIELD_CANDIDATES[field_part]
        else:
            candidates = FIELD_CANDIDATES.get(local_name, ())
    eligible = [
        name for name in candidates
        if name in available and (present_fields is None or name in present_fields)
    ]
    return eligible[0] if eligible else None


def _field_occurrence(
    local_name: str,
    frame_bytes: bytes,
    tshark_field: str,
) -> int:
    vlan = re.fullmatch(r"VLAN (\d+) (VID|PCP|DEI)", local_name)
    if not vlan:
        return 1
    vlan_number = int(vlan.group(1))
    is_8021ad_stack = (
        len(frame_bytes) >= 14
        and int.from_bytes(frame_bytes[12:14], "big") == 0x88A8
    )
    if is_8021ad_stack:
        # Wireshark 5.0.0 exposes outer S-tag fields as ieee8021ad.*,
        # inner C-tag fields as vlan.*; each field name occurs once.
        return 1
    return vlan_number


def _local_field_value(field: Any, frame_bytes: bytes) -> Any:
    value = normalize_value(field.value)
    if value is not None:
        return value
    return bytes(frame_bytes[field.byte_offset:field.byte_offset + len(bytes.fromhex(field.raw_hex.replace(" ", ""))) ]).hex()


def compare_capture(
    capture_path: Path,
    tshark_path: str,
    available: set[str],
) -> dict[str, Any]:
    local_capture = read_capture(capture_path.read_bytes())
    pdml = parse_pdml(run([tshark_path, "-n", "-r", str(capture_path), "-T", "pdml"]))
    local_by_frame = {
        item.index: decode_packet(item)
        for item in local_capture
    }
    mismatches: list[dict[str, Any]] = []
    comparisons: list[dict[str, Any]] = []

    if set(local_by_frame) != set(pdml):
        mismatches.append({
            "kind": "frame_set_mismatch",
            "netparse_frames": sorted(local_by_frame),
            "tshark_frames": sorted(pdml),
        })

    for frame_number, decoded in local_by_frame.items():
        remote = pdml.get(frame_number)
        if remote is None:
            continue
        capture_packet = local_capture[frame_number - 1]
        if remote.get("interface_id") is not None and (
            remote["interface_id"] != capture_packet.interface_id
        ):
            mismatches.append({
                "kind": "pcapng_interface_id_mismatch",
                "frame": frame_number,
                "netparse": capture_packet.interface_id,
                "tshark": remote["interface_id"],
            })

        remote_fields = remote["fields"]
        for local_field in decoded.fields:
            resolved = _resolve_field(
                local_field.name,
                available,
                local_field.layer,
                set(remote_fields),
                capture_packet.data,
                local_field.byte_offset,
            )
            if resolved is None:
                if local_field.name in FIELD_CANDIDATES or re.fullmatch(r"VLAN \d+ (VID|PCP|DEI)", local_field.name):
                    mismatches.append({
                        "kind": "tshark_field_unavailable",
                        "frame": frame_number,
                        "local_field": local_field.name,
                        "candidate_fields": FIELD_CANDIDATES.get(local_field.name, ()),
                    })
                continue
            occurrence = _field_occurrence(local_field.name, capture_packet.data, resolved)
            tshark_items = remote_fields.get(resolved) or []
            remote_field = tshark_items[occurrence - 1] if len(tshark_items) >= occurrence else None
            if remote_field is None:
                mismatches.append({
                    "kind": "netparse_only_field",
                    "frame": frame_number,
                    "local_field": local_field.name,
                    "tshark_field": resolved,
                    "occurrence": occurrence,
                    "tshark_protocols": remote.get("protocols", []),
                    "tshark_pdml_vlan_fields": sorted(
                        name for name in remote_fields
                        if name.startswith(("vlan.", "ieee8021ad."))
                    ),
                })
                continue

            expected_size = len(bytes.fromhex(local_field.raw_hex.replace(" ", "")))
            local_raw = bytes.fromhex(local_field.raw_hex.replace(" ", ""))
            remote_position = remote_field.get("byte_offset")
            remote_size = remote_field.get("byte_length")
            remote_bitmask = remote_field.get("bitmask")
            remote_show = remote_field.get("show")
            remote_raw = remote_field.get("raw_value")
            position_ok = remote_position == local_field.byte_offset
            expected_mask = None
            mask_ok: bool | None = True
            mask_validation = "not_applicable"
            if local_field.bit_length < 8:
                relative_bit_offset = local_field.bit_offset - local_field.byte_offset * 8
                expected_mask = ((1 << local_field.bit_length) - 1) << (
                    expected_size * 8 - relative_bit_offset - local_field.bit_length
                )
                if remote_bitmask is not None:
                    try:
                        mask_ok = int(remote_bitmask, 0) == expected_mask
                        mask_validation = "pdml_bitmask_compared"
                    except ValueError:
                        mask_ok = False
                        mask_validation = "invalid_pdml_bitmask"
                else:
                    # Wireshark 5.0.0 PDML omits bitmask for these VLAN
                    # subfields; compare displayed value and absolute byte
                    # offset, and disclose that the mask itself is unavailable.
                    mask_ok = None
                    mask_validation = "pdml_bitmask_not_exposed_value_and_offset_compared"
                width_ok = True
            else:
                width_ok = remote_size == expected_size
            local_value = _local_field_value(local_field, capture_packet.data)
            remote_value = normalize_value(remote_show)
            if remote_raw and (
                remote_value is None
                or (isinstance(local_value, int) and not isinstance(remote_value, int))
            ):
                try:
                    raw_integer = int(remote_raw, 16)
                    bit_start = local_field.bit_offset % 8
                    mask = (1 << local_field.bit_length) - 1
                    if len(local_raw) * 8 >= bit_start + local_field.bit_length:
                        remote_value = (
                            raw_integer
                            >> (len(local_raw) * 8 - bit_start - local_field.bit_length)
                        ) & mask
                    else:
                        remote_value = raw_integer
                except ValueError:
                    pass
            value_ok = (
                remote_value == local_value
                if remote_value is not None and local_value is not None
                else True
            )
            comparisons.append({
                "frame": frame_number,
                "netparse_field": local_field.name,
                "tshark_field": resolved,
                "occurrence": occurrence,
                "netparse_value": local_field.value,
                "tshark_show": remote_show,
                "netparse_offset": local_field.byte_offset,
                "tshark_offset": remote_position,
                "netparse_width": expected_size,
                "tshark_width": remote_size,
                "netparse_bit_length": local_field.bit_length,
                "netparse_expected_mask": (hex(expected_mask) if expected_mask is not None else None),
                "tshark_bitmask": remote_bitmask,
                "mask_match": mask_ok,
                "mask_validation": mask_validation,
                "value_match": value_ok,
                "offset_match": position_ok,
                "width_match": width_ok,
            })
            if not position_ok or not width_ok or not value_ok:
                mismatches.append({
                    "kind": "field_value_or_offset_mismatch",
                    "frame": frame_number,
                    "local_field": local_field.name,
                    "tshark_field": resolved,
                    "netparse_value": local_field.value,
                    "tshark_show": remote_show,
                    "netparse_offset": local_field.byte_offset,
                    "tshark_offset": remote_position,
                    "netparse_width": expected_size,
                    "tshark_width": remote_size,
                    "netparse_bit_length": local_field.bit_length,
                    "netparse_expected_mask": (hex(expected_mask) if expected_mask is not None else None),
                    "tshark_bitmask": remote_bitmask,
                    "mask_match": mask_ok,
                    "mask_validation": mask_validation,
                    "value_match": value_ok,
                })

        sll2_metadata = (decoded.link_metadata or {}).get("sll2")
        if sll2_metadata is not None:
            if capture_packet.interface_id is not None:
                # The PCAPNG interface identifier and SLL2 kernel interface index
                # are separate namespaces and must never be substituted.
                if sll2_metadata.get("interface_index") == capture_packet.interface_id:
                    mismatches.append({
                        "kind": "interface_namespace_collision",
                        "frame": frame_number,
                        "pcapng_interface_id": capture_packet.interface_id,
                        "sll2_interface_index": sll2_metadata.get("interface_index"),
                    })

    return {
        "file": capture_path.name,
        "sha256": hashlib.sha256(capture_path.read_bytes()).hexdigest(),
        "bytes": capture_path.stat().st_size,
        "packet_count": len(local_capture),
        "link_types": sorted({item.link_type for item in local_capture}),
        "interface_ids": sorted({
            item.interface_id for item in local_capture
            if item.interface_id is not None
        }),
        "field_comparisons": len(comparisons),
        "field_comparisons_detail": comparisons,
        "mismatches": mismatches,
        "passed": not mismatches and bool(comparisons),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare NetParse LinkType/VLAN fields and byte offsets with fixed TShark PDML."
    )
    parser.add_argument("corpus_dir", type=Path)
    parser.add_argument("--tshark", required=True)
    parser.add_argument("--expected-version", default="5.0.0")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    actual_version = tshark_version(args.tshark)
    if args.strict and actual_version != args.expected_version:
        raise SystemExit(
            f"Expected TShark {args.expected_version}, found {actual_version}"
        )
    fields = available_fields(args.tshark)
    captures = sorted(
        [*args.corpus_dir.glob("*.pcap"), *args.corpus_dir.glob("*.pcapng")]
    )
    if not captures:
        raise SystemExit(f"No PCAP/PCAPNG captures found in {args.corpus_dir}")

    capture_results = [
        compare_capture(path, args.tshark, fields)
        for path in captures
    ]
    summary = {
        "schema_version": 1,
        "tshark_version": actual_version,
        "expected_version": args.expected_version,
        "strict": args.strict,
        "captures": capture_results,
        "capture_count": len(capture_results),
        "field_comparisons": sum(item["field_comparisons"] for item in capture_results),
        "mismatch_count": sum(len(item["mismatches"]) for item in capture_results),
        "passed": all(item["passed"] for item in capture_results),
    }
    rendered = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
