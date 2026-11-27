"""Differential checker: our field-level engine vs Wireshark/TShark.

Why this exists
---------------
A prototype parser is only trustworthy if its field values and byte offsets can be
reconciled with an independent implementation. Wireshark is the de-facto reference,
but it is not always installed next to the tool, so the tool can also replay a
committed baseline produced by a specific TShark build.

Usage
-----
    python tools/diff_tshark.py samples/tcp_ops_lab.pcap
    python tools/diff_tshark.py samples/tcp_ops_lab.pcap --write-golden golden/tcp_ops_lab.tshark-4.6.6.json
    python tools/diff_tshark.py samples/tcp_ops_lab.pcap --fail-on-mismatch

Differences are classified into three buckets so that a reviewer does not have to
sort out what is a real defect:

    value_mismatch     - the two engines decoded different values  -> engine defect
    position_mismatch  - the two engines disagree on byte position -> engine defect
    representation     - same value, different notation (hex vs decimal) -> not a defect
    coverage_only      - a field exists on one side only -> reported, not a failure
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from netparse.service import analyze_capture  # noqa: E402

# our field name -> (tshark field name, normaliser)
#
# Only fields that Wireshark's PDML output actually exposes are mapped here.
# The engine additionally reports three things that PDML does not emit as
# standalone fields, so they are compared differently or left as engine-only:
#   * "Reserved"            -> folded into Wireshark's tcp.flags (NS bit)
#   * "AE (Accurate ECN)"   -> folded into Wireshark's tcp.flags (AE bit)
#   * "Flag CWR" .. "Flag FIN" -> compared as one bit mask against tcp.flags
FIELD_MAP = {
    "Source Port": ("tcp.srcport", "int"),
    "Destination Port": ("tcp.dstport", "int"),
    "Sequence Number": ("tcp.seq_raw", "int"),
    "Acknowledgment Number": ("tcp.ack_raw", "int"),
    "Data Offset": ("tcp.hdr_len", "hdrlen"),
    "Window": ("tcp.window_size_value", "int"),
    "Checksum": ("tcp.checksum", "hex"),
    "Urgent Pointer": ("tcp.urgent_pointer", "int"),
    "MSS Value": ("tcp.mss_val", "int"),
    "Window Scale Shift": ("tcp.window_scale_shift", "int"),
    "SACK Permitted": ("tcp.sack_perm", "bool"),
    "Timestamp Value": ("tcp.timestamp.val", "int"),
    "Timestamp Echo Reply": ("tcp.timestamp.echo_reply", "int"),
}

# engine flag field -> TCP header bit (RFC 9293 §3.1)
FLAG_BITS = {
    "AE (Accurate ECN)": 0x0100,  # byte 12 bit 7 in the 16-bit flags word (RFC 9768)
    "Flag CWR": 0x80,
    "Flag ECE": 0x40,
    "Flag URG": 0x20,
    "Flag ACK": 0x10,
    "Flag PSH": 0x08,
    "Flag RST": 0x04,
    "Flag SYN": 0x02,
    "Flag FIN": 0x01,
}


def normalise(value, kind, side):
    """Normalise a value for comparison.

    `side` matters: the engine reports Data Offset in 32-bit words while Wireshark
    reports tcp.hdr_len in bytes, so the two sides need different conversions.
    """
    if value is None:
        return None
    if kind == "int":
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        text = str(value).strip()
        try:
            return int(text, 0)
        except ValueError:
            return text.lower()
    if kind == "hex":
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        return text
    if kind == "bool":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "set")
    if kind == "hdrlen":
        # engine: 32-bit words -> bytes; tshark tcp.hdr_len: already bytes
        try:
            raw = int(str(value).strip())
        except ValueError:
            return str(value).strip().lower()
        return raw * 4 if side == "engine" else raw
    return value


def tshark_executable():
    found = shutil.which("tshark") or shutil.which("tshark.exe")
    if found:
        return found
    for candidate in (r"C:\Program Files\Wireshark\tshark.exe",
                      r"C:\Program Files (x86)\Wireshark\tshark.exe"):
        if os.path.exists(candidate):
            return candidate
    return None


def run_pdml(exe, pcap_path):
    proc = subprocess.run([exe, "-n", "-r", pcap_path, "-T", "pdml"],
                          capture_output=True, timeout=180)
    if proc.returncode:
        raise RuntimeError(f"TShark failed ({proc.returncode}): {proc.stderr[-2000:]}")
    root = ET.fromstring(proc.stdout)
    packets = []
    for frame in root.findall("packet"):
        fields = {}
        frame_number = None
        for proto in frame.findall("proto"):
            pname = proto.get("name") or ""
            if pname == "frame":
                for f in proto.iter("field"):
                    if f.get("name") == "frame.number":
                        raw_number = f.get("show") or f.get("value")
                        if raw_number is not None:
                            frame_number = int(raw_number)
                continue
            if pname != "tcp":
                continue
            # PDML fields may be nested under containers (e.g. tcp.flags).
            # Iterating recursively prevents silently dropping child fields.
            for f in proto.iter("field"):
                name = f.get("name")
                if not name:
                    continue
                fields[name] = {
                    "show": f.get("show"), "pos": int(f.get("pos")) if f.get("pos") else None,
                    "size": int(f.get("size")) if f.get("size") else None,
                    "value": f.get("value"), "unmaskedvalue": f.get("unmaskedvalue"),
                }
        packets.append({"frame": frame_number, "fields": fields})
    version = subprocess.run([exe, "--version"], capture_output=True, timeout=30)
    banner_lines = version.stdout.decode("utf-8", "replace").splitlines()
    banner = banner_lines[0].strip() if banner_lines else f"TShark at {exe} (version unavailable)"
    return packets, banner


def engine_packets(pcap_path):
    with io.open(pcap_path, "rb") as fh:
        data = fh.read()
    report = analyze_capture(data, filename=os.path.basename(pcap_path))
    return report["packets"]


def build_golden(pcap_path):
    exe = tshark_executable()
    if not exe:
        raise SystemExit("tshark not found: install Wireshark or use a committed golden file")
    packets, banner = run_pdml(exe, pcap_path)
    return {
        "generator": banner,
        "pcap": os.path.basename(pcap_path),
        "packets": packets,
    }


def parse_option_blob(blob):
    """Parse TShark's colon-separated TCP option bytes into (kind, length).

    Return ``None`` for malformed/truncated encodings. Padding after EOL is
    intentionally excluded from the option list, matching the engine parser.
    """
    text = str(blob or "").strip()
    compact = re.sub(r"[:\s]", "", text)
    if not compact or re.search(r"[^0-9a-fA-F]", compact) or len(compact) % 2:
        return None
    try:
        raw = bytes.fromhex(compact)
    except ValueError:
        return None
    pairs = []
    offset = 0
    while offset < len(raw):
        kind = raw[offset]
        if kind == 0:      # EOL; the rest is padding, not option records
            pairs.append((0, 1))
            break
        if kind == 1:      # NOP
            pairs.append((1, 1))
            offset += 1
            continue
        if offset + 1 >= len(raw):
            return None
        length = raw[offset + 1]
        if length < 2 or offset + length > len(raw):
            return None
        pairs.append((kind, length))
        offset += length
    return pairs


def compare_options(ours, theirs):
    """Compare option segmentation and the start byte of the option block."""
    blob = theirs.get("tcp.options")
    our_options = (ours.get("tcp") or {}).get("options") or []
    if blob is None:
        if our_options:
            return {"kind": "coverage_only", "field": "TCP option layout",
                    "tshark_field": "tcp.options", "detail": "present in the engine only"}
        return None

    reference = parse_option_blob(blob.get("show") or "")
    if reference is None:
        return {"kind": "value_mismatch", "field": "TCP option layout",
                "tshark_field": "tcp.options", "detail": "TShark option bytes are malformed or truncated"}
    if not our_options and reference:
        return {"kind": "coverage_only", "field": "TCP option layout",
                "tshark_field": "tcp.options", "detail": "present in TShark only"}

    ours_pairs = [(int(o.get("kind", -1)), int(o.get("length", -1))) for o in our_options]
    if ours_pairs != reference:
        return {"kind": "value_mismatch", "field": "TCP option layout",
                "tshark_field": "tcp.options", "engine": ours_pairs, "tshark": reference}

    option_start = blob.get("pos")
    option_fields = [f for f in ours.get("fields", [])
                     if f.get("layer") == "TCP Option" and f.get("name") in
                     ("Option Kind", "Option: No-Operation", "Option Kind: End of Option List")]
    option_offsets = [int(f["byte_offset"]) for f in option_fields if f.get("byte_offset") is not None]
    if option_start is not None and option_offsets:
        engine_start = min(option_offsets)
        if engine_start != option_start:
            return {"kind": "position_mismatch", "field": "TCP option block start",
                    "tshark_field": "tcp.options", "engine": engine_start, "tshark": option_start}
    return None


def compare(ours, theirs):
    """Return a list of difference records for one packet."""
    diffs = []
    our_by_name = {}
    for f in ours.get("fields", []):
        # only TCP layer fields may be compared against tcp.* dissector output:
        # the UDP layer reuses names such as "Source Port" and "Checksum"
        if not str(f.get("layer", "")).startswith("TCP"):
            continue
        our_by_name.setdefault(f["name"], f)

    for our_name, (tshark_name, kind) in FIELD_MAP.items():
        our_field = our_by_name.get(our_name)
        their_field = theirs.get(tshark_name)
        if our_field is None and their_field is None:
            continue
        if our_field is None:
            diffs.append({"kind": "coverage_only", "field": our_name, "tshark_field": tshark_name,
                          "detail": "present in TShark only"})
            continue
        if their_field is None:
            diffs.append({"kind": "coverage_only", "field": our_name, "tshark_field": tshark_name,
                          "detail": "present in the engine only"})
            continue
        our_value = normalise(our_field.get("value"), kind, "engine")
        their_value = normalise(their_field.get("show"), kind, "tshark")
        if our_value != their_value:
            diffs.append({"kind": "value_mismatch", "field": our_name, "tshark_field": tshark_name,
                          "engine": our_value, "tshark": their_value})
        their_pos = their_field.get("pos")
        our_pos = our_field.get("byte_offset")
        if their_pos is not None and our_pos is not None and their_pos != our_pos:
            diffs.append({"kind": "position_mismatch", "field": our_name, "tshark_field": tshark_name,
                          "engine": our_pos, "tshark": their_pos})

    # flags are compared as one bit mask against Wireshark's tcp.flags
    our_mask = 0
    have_flags = False
    for flag_name, bit in FLAG_BITS.items():
        field = our_by_name.get(flag_name)
        if field is None:
            continue
        have_flags = True
        if normalise(field.get("value"), "bool", "engine"):
            our_mask |= bit
    their_flags = theirs.get("tcp.flags")
    if have_flags and their_flags is not None:
        their_mask = normalise(their_flags.get("show"), "hex", "tshark")
        try:
            their_mask = int(str(their_mask), 16)
        except (TypeError, ValueError):
            their_mask = None
        if their_mask is not None and our_mask != their_mask:
            diffs.append({"kind": "value_mismatch", "field": "TCP flags bit mask",
                          "tshark_field": "tcp.flags", "engine": hex(our_mask),
                          "tshark": hex(their_mask)})

    option_diff = compare_options(ours, theirs)
    if option_diff:
        diffs.append(option_diff)
    return diffs


def main(argv=None):
    parser = argparse.ArgumentParser(description="Differential check against Wireshark/TShark")
    parser.add_argument("pcap")
    parser.add_argument("--golden", default=None, help="committed baseline to replay instead of live TShark")
    parser.add_argument("--write-golden", default=None, help="write a baseline for the given pcap and exit")
    parser.add_argument("--fail-on-mismatch", action="store_true")
    parser.add_argument("--json", default=None, help="write the full report as JSON")
    args = parser.parse_args(argv)

    if args.write_golden:
        golden = build_golden(args.pcap)
        os.makedirs(os.path.dirname(os.path.abspath(args.write_golden)), exist_ok=True)
        with io.open(args.write_golden, "w", encoding="utf-8") as fh:
            json.dump(golden, fh, indent=2, ensure_ascii=False)
        print(f"golden written: {args.write_golden} ({golden['generator']})")
        return 0

    if args.golden:
        with io.open(args.golden, encoding="utf-8") as fh:
            golden = json.load(fh)
        theirs_packets = golden["packets"]
        source = f"golden:{args.golden} ({golden.get('generator','unknown')})"
    else:
        exe = tshark_executable()
        if not exe:
            raise SystemExit("tshark not found and no --golden given")
        theirs_packets, banner = run_pdml(exe, args.pcap)
        source = f"live:{banner}"

    ours_packets = engine_packets(args.pcap)
    theirs_by_frame = {p["frame"]: p.get("fields", {}) for p in theirs_packets if p.get("frame") is not None}
    ours_by_frame = {p.get("index"): p for p in ours_packets if p.get("index") is not None}
    report = {"pcap": args.pcap, "source": source, "packets": [], "summary": {}}
    counts = {"value_mismatch": 0, "position_mismatch": 0, "coverage_only": 0,
              "frame_mismatch": 0, "packets_compared": 0}
    coverage_by_field = {}
    for ours in ours_packets:
        frame = ours.get("index")
        if frame not in theirs_by_frame:
            diffs = [{"kind": "frame_mismatch", "field": "frame.number",
                      "detail": "packet exists in the engine output but is missing from the TShark baseline"}]
        else:
            diffs = compare(ours, theirs_by_frame[frame])
        counts["packets_compared"] += 1
        for d in diffs:
            counts[d["kind"]] = counts.get(d["kind"], 0) + 1
            if d["kind"] == "coverage_only":
                key = f"{d['field']} :: {d['detail']}"
                coverage_by_field[key] = coverage_by_field.get(key, 0) + 1
        if diffs:
            report["packets"].append({"frame": frame, "differences": diffs})
    for frame in sorted(set(theirs_by_frame) - set(ours_by_frame)):
        counts["frame_mismatch"] += 1
        report["packets"].append({"frame": frame, "differences": [{
            "kind": "frame_mismatch", "field": "frame.number",
            "detail": "packet exists in the TShark baseline but is missing from the engine output"}]})
    report["summary"] = counts
    report["coverage_by_field"] = coverage_by_field

    print(f"source     : {source}")
    print(f"packets    : {counts['packets_compared']}")
    print(f"value diff : {counts['value_mismatch']}")
    print(f"pos  diff  : {counts['position_mismatch']}")
    print(f"coverage   : {counts['coverage_only']} (informational)")
    print(f"frame diff : {counts['frame_mismatch']}")
    for packet in report["packets"]:
        for d in packet["differences"]:
            if d["kind"] in ("value_mismatch", "position_mismatch"):
                print(f"  frame {packet['frame']} [{d['kind']}] {d['field']} "
                      f"engine={d['engine']!r} tshark={d['tshark']!r}")
    if coverage_by_field:
        print("coverage detail:")
        for key, total in sorted(coverage_by_field.items(), key=lambda kv: -kv[1]):
            print(f"  {total:3d}x {key}")

    if args.json:
        with io.open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
        print(f"report written: {args.json}")

    if args.fail_on_mismatch and (counts["value_mismatch"] or counts["position_mismatch"] or counts["frame_mismatch"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
