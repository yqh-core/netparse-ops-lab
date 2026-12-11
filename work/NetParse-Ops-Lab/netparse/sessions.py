from __future__ import annotations
from collections import defaultdict
import hashlib
from .models import ParsedPacket, PacketSessionFact, FieldNode
from .field_schema import TCP_FIELD_SCHEMA_VERSION
from .triage import decorate_finding
from .stream import analyze_streams
from .resource_budget import ReassemblyBudgetSet

MAX_SACK_SCOREBOARD_RANGES = 4096


def _append_derived_field(packet, field: FieldNode) -> None:
    """Attach UI field-tree context only when the full packet object is retained."""
    fields = getattr(packet, "fields", None)
    if fields is not None:
        fields.append(field)


def _endpoint(ip, port): return (ip, int(port))
def _flow_key(a, b): return tuple(sorted((a, b)))
def _seq_delta(a: int, b: int) -> int:
    """Signed 32-bit sequence-space distance a-b, safe across wrap for distances < 2^31."""
    return ((int(a) - int(b) + (1 << 31)) % (1 << 32)) - (1 << 31)


def _merge_linear_sack_ranges(ranges):
    """Merge non-wrapping half-open SACK ranges in the [0, 2^32] space."""
    merged = []
    for start, end in sorted((int(a), int(b)) for a, b in ranges if int(b) > int(a)):
        if not merged or start > merged[-1][1]:
            merged.append([start, end])
        else:
            merged[-1][1] = max(merged[-1][1], end)
    return [(start, end) for start, end in merged]


def _advance_sack_scoreboard(previous_ranges, ack_advance: int):
    """Rebase SACK ranges from the previous cumulative ACK to the new ACK.

    Stored ranges are non-negative offsets from the current cumulative ACK.
    Regions cumulatively acknowledged by the advancing ACK are discarded;
    still-unacknowledged ranges retain their coverage so they are not counted
    as new SACK information again.
    """
    if previous_ranges is None:
        # A prior overflow disables inference until an ACK advance creates a
        # fresh scoreboard epoch.
        return []
    advance = max(0, int(ack_advance))
    shifted = []
    for start, end in previous_ranges:
        new_start = int(start) - advance
        new_end = int(end) - advance
        if new_end <= 0:
            continue
        shifted.append((max(0, new_start), new_end))
    return _merge_linear_sack_ranges(shifted)


def _sack_information_delta(previous_ranges, sack_blocks, cumulative_ack: int = 0):
    """Return (has_new_information, merged_seen_ranges) in ACK-relative space.

    SACK blocks before the cumulative ACK (including DSACK-style ranges) are
    not used as new out-of-order information. Remaining block edges are mapped
    with TCP serial-number arithmetic, so a block crossing 32-bit wrap stays a
    contiguous half-open interval in the current ACK-relative sequence space.
    Invalid, empty or >= 2^31 ranges are ignored.
    """
    if previous_ranges is None:
        # A prior overflow disables SACK-based duplicate-ACK inference until
        # the cumulative ACK advances and the scoreboard is reset.
        return False, None
    known = _merge_linear_sack_ranges(previous_ranges or [])
    incoming = []
    ack = int(cumulative_ack) & 0xffffffff
    for block in sack_blocks or []:
        try:
            left = int(block["left"]) & 0xffffffff
            right = int(block["right"]) & 0xffffffff
        except (KeyError, TypeError, ValueError):
            continue
        length = (right - left) & 0xffffffff
        if length == 0 or length >= (1 << 31):
            continue
        start = _seq_delta(left, ack)
        # A SACK block wholly below the cumulative ACK is DSACK/history, not
        # newly received out-of-order sequence space for this duplicate ACK.
        if start < 0:
            continue
        incoming.append((start, start + length))

    incoming = _merge_linear_sack_ranges(incoming)
    has_new = False
    for start, end in incoming:
        cursor = start
        for known_start, known_end in known:
            if known_end <= cursor:
                continue
            if known_start >= end:
                break
            if known_start > cursor:
                has_new = True
                break
            cursor = max(cursor, known_end)
            if cursor >= end:
                break
        if cursor < end:
            has_new = True
    merged = _merge_linear_sack_ranges(known + incoming)
    if len(merged) > MAX_SACK_SCOREBOARD_RANGES:
        return False, None
    return has_new, merged


def _is_duplicate_ack_base_candidate(previous_ack_window, ack: int, window_raw: int,
                                     has_outstanding: bool, greatest_ack: int | None,
                                     new_sack_information: bool = False) -> bool:
    """RFC 5681 §2 duplicate-ACK test, including its optional SACK alternative.

    The current ACK must equal the greatest cumulative ACK observed. The base
    rule compares only the advertised-window value with the last incoming ACK;
    the previous ACK number itself need not equal the current ACK. A sender
    that uses SACK may alternatively signal previously unknown SACK information.
    SEG.SEQ equality is not part of either condition.
    """
    ack_is_greatest = (
        greatest_ack is not None
        and _seq_delta(ack, greatest_ack) == 0
    )
    if isinstance(previous_ack_window, (tuple, list)) and len(previous_ack_window) >= 2:
        previous_window_raw = previous_ack_window[1]
    else:
        previous_window_raw = previous_ack_window
    unchanged_window = (
        previous_window_raw is not None
        and int(previous_window_raw) == int(window_raw)
    )
    return (
        ack_is_greatest
        and bool(has_outstanding)
        and (unchanged_window or bool(new_sack_information))
    )


def _finding(severity, code, title, detail, recommendation, packet_indices):
    return decorate_finding({"severity":severity,"code":code,"title":title,"detail":detail,
                             "recommendation":recommendation,"packet_indices":packet_indices})


def _option_value(meta, kind):
    for option in meta.get("options", []):
        if option.get("kind") == kind:
            return option.get("value")
    return None


def _packet_timestamp_available(packet) -> bool:
    return bool(getattr(packet, "timestamp_available", True))


def _sort_session_items(items):
    # When any frame in a flow has no timestamp, only packet-file order is
    # available. Never mix a synthetic 0.0 placeholder with real timestamps.
    if any(not _packet_timestamp_available(item[0]) for item in items):
        return sorted(items, key=lambda item: int(item[0].index))
    return sorted(items, key=lambda item: (float(item[0].timestamp), int(item[0].index)))


def _split_flow_generations(items):
    """Split a canonical 4-tuple when a different initial SYN starts a new connection."""
    ordered=_sort_session_items(items)
    generations=[]; current=[]; initial_syns=defaultdict(set)
    for item in ordered:
        _packet,src,dst,meta=item
        flags=set(meta.get("flags",[]))
        is_initial_syn="SYN" in flags and "ACK" not in flags
        if is_initial_syn and current:
            same_syn=int(meta["seq"]) in initial_syns.get(src,set())
            prior_synack_or_data=any(
                ("SYN" in x[3].get("flags",[]) and "ACK" in x[3].get("flags",[]))
                or int(x[3].get("payload_length",0))>0 for x in current)
            simultaneous_open=bool(initial_syns.get(dst)) and not prior_synack_or_data
            if not same_syn and not simultaneous_open:
                generations.append(current); current=[]; initial_syns=defaultdict(set)
        current.append(item)
        if is_initial_syn: initial_syns[src].add(int(meta["seq"]))
    if current: generations.append(current)
    return generations


def _connection_fingerprint(items,generation):
    # A normal active open has one initial SYN. A simultaneous open can contain
    # initial SYNs in both directions; sort them so timestamp skew between
    # observation points cannot change the connection fingerprint.
    initial_syns = sorted({
        f"{src[0]}:{src[1]}>{dst[0]}:{dst[1]}:isn={int(meta['seq'])}"
        for _packet, src, dst, meta in items
        if "SYN" in set(meta.get("flags", [])) and "ACK" not in set(meta.get("flags", []))
    })
    if len(initial_syns) == 1:
        return initial_syns[0]
    if initial_syns:
        return "simultaneous-open=" + "|".join(initial_syns)
    return f"midstream-generation={generation}"


def analyze_sessions(
    packets: list[ParsedPacket | PacketSessionFact], *,
    include_ack_decisions: bool | set[int] = False, stream_mode: str = "full",
    batch_resource_ledger=None, capture_index: int = 0,
    capture_point: str = "Unspecified observation point",
    capture_id: str | None = None,
) -> list[dict]:
    if stream_mode not in {"full", "diagnostics_only"}:
        raise ValueError("stream_mode must be 'full' or 'diagnostics_only'")

    resource_budget = ReassemblyBudgetSet(
        capture_index=capture_index, capture_point=capture_point,
        batch_ledger=batch_resource_ledger,
    )
    flows=defaultdict(list)
    for p in packets:
        if not p.tcp or not p.ip: continue
        fragment=(p.ip or {}).get("fragment") or {}
        if fragment.get("fragmented") or (p.ip or {}).get("fragmented"):
            # The visible TCP header is a packet fact, not a complete TCP segment.
            # Keep it out of sequence-space and stream reconstruction.
            continue
        m=p.tcp
        a=_endpoint(p.ip["src"],m["src_port"]); b=_endpoint(p.ip["dst"],m["dst_port"])
        scope=(capture_id, getattr(p, "section_index", None), getattr(p, "interface_id", None))
        flows[(scope, _flow_key(a,b))].append((p,a,b,m))

    result=[]
    for (scope, key),items in flows.items():
        for connection_generation,items in enumerate(_split_flow_generations(items),start=1):
            items=_sort_session_items(items)
            a,b=key
            scope_info={"capture_id":scope[0],"section_index":scope[1],"interface_id":scope[2]}
            scope_label=f"capture={scope[0] or 'current'};section={scope[1]};interface={scope[2]}"
            connection_fingerprint=_connection_fingerprint(items,connection_generation)
            syn_by_direction=defaultdict(list); ws={}; mss={}; sack_permitted={}
            seen={}; retrans=[]; zero_windows=[]; resets=[]; fins=[]; dupacks=[]
            duplicate_run=defaultdict(int); last_ack={}; greatest_ack_by_sender={}; sack_coverage_by_sender={}
            sack_ack_by_sender={}
            sack_tracking_overflow=set()
            duplicate_ack_events=[]; duplicate_ack_decisions=[]
            fast_retransmit_triggers=[]; fast_retransmit_candidates=[]
            directional={a:{"packets":0,"payload_bytes":0},b:{"packets":0,"payload_bytes":0}}
            last_window={}; window_updates=[]; zero_window_probe_candidates=[]
            sequence_highwater={}; sequence_gap_events=[]; overlap_events=[]
            first_syn_time=None; first_synack_time=None; matched_handshake=None
            rst_events=[]; fin_events=[]; packet_mss_excess=[]; max_payload_by_sender=defaultdict(int)
            ip_fragment_packets=[]; max_ip_packet_size_by_sender=defaultdict(int)
            ecn_packets=[]; sack_packets=[]; timestamp_packets=[]; next_seq_by_sender={}; keepalive_candidates=[]
            timestamp_warnings=[]

            # First pass: extract handshake negotiation, directional counters and packet-level events.
            for p,src,dst,m in items:
                flags=set(m["flags"]); direction=(src,dst)
                directional[src]["packets"]+=1; directional[src]["payload_bytes"]+=m["payload_length"]
                max_payload_by_sender[src]=max(max_payload_by_sender[src], int(m["payload_length"]))
                max_ip_packet_size_by_sender[src]=max(max_ip_packet_size_by_sender[src], int((p.ip or {}).get("total_length",0)))
                if (p.ip or {}).get("fragmented") or (p.ip or {}).get("mf") or (p.ip or {}).get("fragment_offset",0):
                    ip_fragment_packets.append(p.index)

                if "SYN" in flags:
                    syn_by_direction[direction].append({"packet":p.index,"timestamp":p.timestamp if _packet_timestamp_available(p) else None,"timestamp_available":_packet_timestamp_available(p),"seq":m["seq"],"ack":m["ack"],"syn_ack":"ACK" in flags})
                    if first_syn_time is None and "ACK" not in flags: first_syn_time=p.timestamp
                    if "ACK" in flags and first_synack_time is None: first_synack_time=p.timestamp
                    # Only SYN-bearing segments can negotiate these options (RFC 7323).
                    for o in m["options"]:
                        if o["kind"]==3 and isinstance(o["value"],int): ws[src]=min(o["value"],14)
                        if o["kind"]==2 and isinstance(o["value"],int): mss[src]=o["value"]
                        if o["kind"]==4: sack_permitted[src]=True

                if "ECE" in flags or "CWR" in flags or m.get("ae"):
                    ecn_packets.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","flags":[x for x in ("ECE","CWR") if x in flags],"ae":bool(m.get("ae"))})
                if any(o.get("kind")==5 for o in m.get("options", [])):
                    sack_packets.append(p.index)
                if any(o.get("kind")==8 for o in m.get("options", [])):
                    timestamp_packets.append(p.index)

                # Keep-alive is only exposed as a low-confidence candidate when a zero-payload
                # ACK uses SND.NXT-1. A matching ACK response is checked after the first pass.
                prior_next=next_seq_by_sender.get(src)
                if (m["payload_length"]==0 and "ACK" in flags and not (flags & {"SYN","FIN","RST"})
                        and prior_next is not None and m["seq"]==((prior_next-1)&0xffffffff)):
                    keepalive_candidates.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","seq":m["seq"],"timestamp":p.timestamp if _packet_timestamp_available(p) else None,"timestamp_available":_packet_timestamp_available(p),"response":False})
                consumed=int(m["payload_length"])+int("SYN" in flags)+int("FIN" in flags)
                if consumed:
                    current_next=(m["seq"]+consumed)&0xffffffff
                    existing_next=next_seq_by_sender.get(src)
                    if existing_next is None or _seq_delta(current_next, existing_next)>0:
                        next_seq_by_sender[src]=current_next

                # Receive window is advertised by the sender to its peer. RST and SYN windows
                # have special semantics; do not classify them as ordinary flow-control updates.
                if "SYN" not in flags and "RST" not in flags:
                    prev=last_window.get(src)
                    current=int(m["window_raw"])
                    if current==0:
                        zero_windows.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","time":p.timestamp if _packet_timestamp_available(p) else None,"timestamp_available":_packet_timestamp_available(p)})
                    if prev == 0 and current > 0:
                        window_updates.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","time":p.timestamp if _packet_timestamp_available(p) else None,"timestamp_available":_packet_timestamp_available(p),"window_raw":current})
                    last_window[src]=current

                if "RST" in flags:
                    resets.append(p.index)
                    rst_events.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","timestamp":p.timestamp if _packet_timestamp_available(p) else None,"timestamp_available":_packet_timestamp_available(p),"seq":m["seq"],"ack":m["ack"]})
                if "FIN" in flags:
                    fins.append(p.index)
                    fin_events.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","timestamp":p.timestamp if _packet_timestamp_available(p) else None,"timestamp_available":_packet_timestamp_available(p),"seq":m["seq"],"fin_seq":(int(m["seq"])+int(m["payload_length"])+int("SYN" in flags))&0xffffffff})

                # Exact duplicate segment signature; payload hash is computed over the full captured payload,
                # not just the 256-byte UI preview.
                payload_digest=m.get("payload_sha256",hashlib.sha256(bytes.fromhex(m["payload_hex"].replace(" ",""))).hexdigest())
                signature=(direction,m["seq"],m["payload_length"],payload_digest,int("SYN" in flags),int("FIN" in flags))
                if m["payload_length"]>0 or "SYN" in flags or "FIN" in flags:
                    if signature in seen:
                        retrans.append(p.index)
                        for trigger in reversed(fast_retransmit_triggers):
                            if trigger["sender"]==src and trigger["ack"]==m["seq"] and trigger["packet"]<p.index:
                                fast_retransmit_candidates.append({"packet":p.index,"trigger_ack_packet":trigger["packet"],"seq":m["seq"]})
                                break
                    else:
                        seen[signature]=p.index
                # Low-confidence sequence gap/overlap heuristic. It is intentionally not labelled
                # definitive packet loss: packet order, asymmetric capture, reordering and offload matter.
                seq_consumed=int(m["payload_length"])+int("SYN" in flags)+int("FIN" in flags)
                if m["payload_length"]>0:
                    previous_end=sequence_highwater.get(src)
                    if previous_end is not None:
                        delta=_seq_delta(m["seq"],previous_end)
                        if delta>0:
                            sequence_gap_events.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","gap_bytes":delta,"seq":m["seq"],"expected_seq":previous_end})
                            sequence_highwater[src]=(m["seq"]+seq_consumed)&0xffffffff
                        elif delta<0:
                            # Overlap could be retransmission OR out-of-order arrival.
                            overlap_events.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","overlap_bytes":min(-delta,seq_consumed),"seq":m["seq"]})
                        else:
                            sequence_highwater[src]=(m["seq"]+seq_consumed)&0xffffffff
                    else:
                        sequence_highwater[src]=(m["seq"]+seq_consumed)&0xffffffff

                # Candidate persist probe: one-byte sender payload after the opposite endpoint advertised 0.
                if m["payload_length"]==1:
                    peer_zero=next((z for z in reversed(zero_windows) if z["sender"]==f"{dst[0]}:{dst[1]}" and z["packet"] < p.index),None)
                    if peer_zero:
                        zero_window_probe_candidates.append({"packet":p.index,"sender":f"{src[0]}:{src[1]}","after_zero_window_packet":peer_zero["packet"],"time":p.timestamp if _packet_timestamp_available(p) else None,"timestamp_available":_packet_timestamp_available(p)})

                # RFC 5681 §2 duplicate-ACK evidence: pure ACK, no SYN/FIN/RST,
                # ACK equals the greatest observed ACK and peer data remains
                # outstanding. The base path requires an unchanged window; a SACK
                # sender may alternatively signal previously unknown SACK ranges.
                if "ACK" in flags and not (flags & {"SYN","FIN","RST"}):
                    # An advancing cumulative ACK from the receiver closes the earlier
                    # fast-retransmit trigger window; do not attribute later repeats to it.
                    fast_retransmit_triggers[:] = [
                        trigger for trigger in fast_retransmit_triggers
                        if not (trigger["receiver"] == src and _seq_delta(m["ack"], trigger["ack"]) > 0)
                    ]

                if "ACK" in flags:
                    # Record the state-machine decision for every ACK-bearing
                    # segment, not only packets accepted as duplicate ACKs. This
                    # makes TShark-only frame deltas attributable from the same
                    # capture rather than inferred from aggregate counts.
                    sig_ack=(m["ack"],m["window_raw"])
                    prev=last_ack.get(src)
                    peer_next=next_seq_by_sender.get(dst)
                    has_outstanding=peer_next is not None and _seq_delta(peer_next,m["ack"])>0
                    greatest_ack_before=greatest_ack_by_sender.get(src)
                    ack_matches_greatest_before=(
                        greatest_ack_before is not None
                        and _seq_delta(m["ack"],greatest_ack_before)==0
                    )
                    ack_is_current_or_forward=(
                        greatest_ack_before is None
                        or _seq_delta(m["ack"],greatest_ack_before)>=0
                    )

                    sack_negotiated = bool(sack_permitted.get(src) and sack_permitted.get(dst))
                    observed_sack_blocks=[
                        block
                        for option in (m.get("options") or [])
                        if option.get("kind")==5 and isinstance(option.get("value"),list)
                        for block in option["value"]
                        if isinstance(block,dict)
                    ]
                    sack_option_present=any(option.get("kind")==5 for option in (m.get("options") or []))
                    sack_blocks=observed_sack_blocks if sack_negotiated else []

                    ack_advanced=False
                    new_sack_information=False
                    merged_sack_ranges=sack_coverage_by_sender.get(src,[])
                    if ack_is_current_or_forward:
                        ack_advanced = (
                            greatest_ack_before is None
                            or _seq_delta(m["ack"],greatest_ack_before)>0
                        )
                        if ack_advanced:
                            previous_sack_ack = sack_ack_by_sender.get(src, greatest_ack_before)
                            ack_advance = 0 if previous_sack_ack is None else _seq_delta(m["ack"], previous_sack_ack)
                            prior_sack_ranges = _advance_sack_scoreboard(
                                sack_coverage_by_sender.get(src, []), ack_advance
                            )
                        else:
                            prior_sack_ranges = sack_coverage_by_sender.get(src, [])
                        new_sack_information, merged_sack_ranges = _sack_information_delta(
                            prior_sack_ranges, sack_blocks, cumulative_ack=m["ack"]
                        )
                        sack_coverage_by_sender[src]=merged_sack_ranges
                        sack_ack_by_sender[src]=m["ack"]
                        if merged_sack_ranges is None:
                            sack_tracking_overflow.add(src)
                        else:
                            sack_tracking_overflow.discard(src)
                        if ack_advanced:
                            greatest_ack_by_sender[src]=m["ack"]
                            duplicate_run[src]=0
                    else:
                        # A delayed lower ACK is reordered evidence, not a duplicate ACK.
                        duplicate_run[src]=0

                    is_pure_ack=(
                        m["payload_length"]==0
                        and not (flags & {"SYN","FIN","RST"})
                    )
                    previous_window_raw=prev[1] if prev is not None else None
                    unchanged_window=(
                        previous_window_raw is not None
                        and int(previous_window_raw)==int(m["window_raw"])
                    )
                    duplicate_decision=False
                    duplicate_reason=None
                    duplicate_count=None

                    if not ack_is_current_or_forward:
                        duplicate_reason="ack_below_greatest"
                    elif ack_advanced:
                        duplicate_reason="first_ack_baseline" if greatest_ack_before is None else "ack_advanced"
                    elif not is_pure_ack:
                        duplicate_reason="not_pure_ack"
                    else:
                        duplicate_decision=_is_duplicate_ack_base_candidate(
                            prev, m["ack"], m["window_raw"], has_outstanding,
                            greatest_ack=greatest_ack_before,
                            new_sack_information=new_sack_information
                        )
                        if duplicate_decision:
                            duplicate_run[src]+=1
                            duplicate_count=duplicate_run[src]
                            # Report the first sufficient condition. If the
                            # advertised window already matches, SACK is extra
                            # evidence rather than the reason the base rule passed.
                            duplicate_reason=(
                                "unchanged_ack_window" if unchanged_window
                                else "new_sack_information"
                            )
                            duplicate_ack_events.append({
                                "packet":p.index,
                                "receiver":f"{src[0]}:{src[1]}",
                                "sender":f"{dst[0]}:{dst[1]}",
                                "ack":m["ack"],
                                "duplicate_count":duplicate_count,
                                "duplicate_reason":duplicate_reason,
                                "sack_blocks":sack_blocks,
                            })
                            if duplicate_run[src]>=3 and p.index not in dupacks:
                                dupacks.append(p.index)
                                fast_retransmit_triggers.append({
                                    "packet":p.index,"receiver":src,"sender":dst,"ack":m["ack"]
                                })
                        else:
                            duplicate_run[src]=0
                            if not has_outstanding:
                                duplicate_reason="no_outstanding_data"
                            elif prev is None:
                                duplicate_reason="no_previous_ack_window"
                            elif not unchanged_window and sack_option_present and not sack_negotiated:
                                duplicate_reason="sack_not_negotiated"
                            elif not unchanged_window and sack_negotiated and sack_option_present and src in sack_tracking_overflow:
                                duplicate_reason="sack_scoreboard_overflow"
                            elif not unchanged_window and sack_negotiated and sack_option_present:
                                duplicate_reason="no_new_sack_information"
                            elif not unchanged_window:
                                duplicate_reason="window_changed_without_new_sack"
                            else:
                                duplicate_reason="duplicate_ack_conditions_not_met"

                    if include_ack_decisions is True or (include_ack_decisions and p.index in include_ack_decisions):
                        duplicate_ack_decisions.append({
                            "packet":p.index,
                            "timestamp":p.timestamp if _packet_timestamp_available(p) else None,
                            "timestamp_available":_packet_timestamp_available(p),
                            "receiver":f"{src[0]}:{src[1]}",
                            "sender":f"{dst[0]}:{dst[1]}",
                            "seq":m["seq"],
                            "ack":m["ack"],
                            "window_raw":m["window_raw"],
                            "previous_ack":prev[0] if prev is not None else None,
                            "previous_window_raw":previous_window_raw,
                            "greatest_ack_before":greatest_ack_before,
                            "ack_matches_greatest_before":ack_matches_greatest_before,
                            "ack_advanced":ack_advanced,
                            "peer_next_seq":peer_next,
                            "has_outstanding_data":bool(has_outstanding),
                            "payload_length":m["payload_length"],
                            "flags":sorted(flags),
                            "is_pure_ack":is_pure_ack,
                            "sack_negotiated":sack_negotiated,
                            "sack_option_present":sack_option_present,
                            "observed_sack_blocks":observed_sack_blocks,
                            "usable_sack_blocks":sack_blocks,
                            "new_sack_information":bool(new_sack_information),
                            "duplicate_ack":duplicate_decision,
                            "duplicate_count":duplicate_count,
                            "reason":duplicate_reason,
                        })
                    last_ack[src]=sig_ack
            if any(not _packet_timestamp_available(item[0]) for item in items):
                for candidate in keepalive_candidates:
                    candidate["response"] = None
                    candidate["response_status"] = "unavailable_timestamp_missing"
            else:
                for candidate in keepalive_candidates:
                    for p,src,dst,m in items:
                        if src==_endpoint(candidate["sender"].rsplit(":",1)[0], int(candidate["sender"].rsplit(":",1)[1])):
                            continue
                        if p.timestamp < candidate["timestamp"]:
                            continue
                        if p.timestamp-candidate["timestamp"] > 5.0:
                            break
                        if m["ack"] == ((candidate["seq"]+1)&0xffffffff) and "ACK" in m["flags"]:
                            candidate["response"] = True
                            candidate["response_packet"] = p.index
                            candidate["response_status"] = "matched"
                            break

            # Match the three-way handshake by sequence/acknowledgment numbers, not just timing.
            initiator=responder=None; first_syn=None; first_synack=None; final_ack_packet=None
            for (src,dst), syns in syn_by_direction.items():
                for syn in syns:
                    if syn["syn_ack"]: continue
                    reverse_synacks=syn_by_direction.get((dst,src),[])
                    matching=next((x for x in reverse_synacks if x["syn_ack"] and x["ack"]==((syn["seq"]+1)&0xffffffff)),None)
                    if matching:
                        initiator,responder=src,dst; first_syn=syn; first_synack=matching; break
                if initiator: break

            handshake="not_observed (mid-stream capture)"
            if initiator:
                for p,src,dst,m in items:
                    if src==initiator and dst==responder and "ACK" in m["flags"] and "SYN" not in m["flags"] and "RST" not in m["flags"] and m["ack"]==((first_synack["seq"]+1)&0xffffffff):
                        # ACK must also acknowledge the client SYN sequence space.
                        if m["seq"] == ((first_syn["seq"]+1)&0xffffffff):
                            final_ack_packet=p; break
                handshake="complete" if final_ack_packet else "SYN and matching SYN/ACK observed; final ACK not captured"
            elif any(not x["syn_ack"] for seqs in syn_by_direction.values() for x in seqs):
                handshake="SYN observed; no matching SYN/ACK captured"
            elif any(x["syn_ack"] for seqs in syn_by_direction.values() for x in seqs):
                handshake="SYN/ACK observed without initiating SYN in this capture"
            elif syn_by_direction:
                handshake="partial handshake / incomplete capture"

            timing_available=all(_packet_timestamp_available(item[0]) for item in items)
            duration=max(0,items[-1][0].timestamp-items[0][0].timestamp) if timing_available else None
            window_scaling_negotiated = initiator is not None and initiator in ws and responder in ws
            # A complete Window Scale negotiation requires both sides' SYN-bearing option advertisements.
            if not initiator:
                directions_with_syn={src for (src,dst), vals in syn_by_direction.items() if any(not x["syn_ack"] for x in vals)}
                directions_with_synack={dst for (src,dst), vals in syn_by_direction.items() if any(x["syn_ack"] for x in vals)}
                window_scaling_negotiated=bool(len(directions_with_syn)==1 and len(directions_with_synack)==1 and directions_with_syn|directions_with_synack=={a,b} and a in ws and b in ws)

            findings=[]
            if connection_generation > 1:
                syn_packets=[x[0].index for x in items if "SYN" in x[3]["flags"] and "ACK" not in x[3]["flags"]]
                findings.append(_finding("info","TCP_FOUR_TUPLE_REUSE","TCP 4-tuple reused for a new connection",
                    f"A new initial SYN with a different Initial Sequence Number starts connection generation {connection_generation} on the same endpoint 4-tuple.",
                    "Treat this as a separate TCP connection. Compare each generation independently; do not combine handshake, sequence or reset evidence across reused ports.",
                    syn_packets[:1] or [items[0][0].index]))
            syn_retransmission_packets=[]
            for direction, syns in syn_by_direction.items():
                initial=[x for x in syns if not x["syn_ack"]]
                by_seq=defaultdict(list)
                for item in initial: by_seq[item["seq"]].append(item)
                for seq, group in by_seq.items():
                    if len(group)>1:
                        syn_retransmission_packets.extend(x["packet"] for x in group[1:])
            if syn_retransmission_packets:
                findings.append(_finding("warning","TCP_SYN_RETRANSMISSION","Repeated SYN with same initial sequence number",f"SYN retransmission candidates: {syn_retransmission_packets}.","Compare client-side and server-side capture points to locate where SYN or SYN/ACK visibility changes; check listener and policy-device state.",syn_retransmission_packets))

            initial_syn=next(((p,src,dst,m) for p,src,dst,m in items if "SYN" in m["flags"] and "ACK" not in m["flags"]),None)
            if initial_syn:
                syn_packet,syn_src,syn_dst,syn_meta=initial_syn
                refused_packets=[]
                for p,src,dst,m in items:
                    flags=set(m["flags"])
                    if src==syn_dst and dst==syn_src and "RST" in flags and "ACK" in flags and m["ack"]==((syn_meta["seq"]+1)&0xffffffff):
                        refused_packets.append(p.index)
                if refused_packets:
                    findings.append(_finding("warning","TCP_CONNECTION_REFUSED_CANDIDATE","Connection refusal / active reset candidate",
                        f"The responder sent RST+ACK acknowledging the initiating SYN sequence space in packets {refused_packets}.",
                        "Confirm the RST source at endpoint and middlebox observation points. Check listener state, local firewall/ACL policy, service health and stateful-device reset behavior.",
                        [syn_packet.index]+refused_packets))

            if handshake!="complete" and syn_by_direction:
                syn_indices=[x["packet"] for seqs in syn_by_direction.values() for x in seqs]
                findings.append(_finding("warning","TCP_HANDSHAKE_INCOMPLETE","TCP handshake is not fully observed",handshake+". This may be a real connection-establishment failure or an incomplete/asymmetric capture.","Capture both directions at client and server; verify SYN arrival, SYN/ACK return, final ACK and host/firewall session state.",syn_indices))

            if handshake=="complete" and first_syn and first_synack:
                handshake_frames=[first_syn["packet"],first_synack["packet"],final_ack_packet.index]
                if first_syn.get("timestamp_available") and first_synack.get("timestamp_available"):
                    delta_ms=round((first_synack["timestamp"]-first_syn["timestamp"])*1000,3)
                    findings.append(_finding("info","TCP_HANDSHAKE_COMPLETE","Three-way handshake observed",f"A matching SYN / SYN-ACK / final ACK sequence was observed; SYN to SYN/ACK delta is {delta_ms} ms.","Compare the observed handshake delay with the normal baseline and inspect whether application data follows the final ACK.",handshake_frames))
                    findings.append(_finding("info","TCP_HANDSHAKE_RTT_OBSERVED","Handshake response time observed",f"Observed SYN-to-matching-SYN/ACK interval: {delta_ms} ms.","Compare this observation with a healthy baseline and confirm capture clocks and observation points before attributing the delay to the network.",[first_syn["packet"],first_synack["packet"]]))
                else:
                    findings.append(_finding("info","TCP_HANDSHAKE_COMPLETE","Three-way handshake observed","A matching SYN / SYN-ACK / final ACK sequence was observed. Handshake timing is unavailable because at least one relevant frame has no valid capture timestamp.","Use an observation with valid timestamps to measure handshake response time; the sequence/ACK evidence remains available.",handshake_frames))

            if window_scaling_negotiated:
                shift_text = ", ".join(f"{ip}:{port} → shift {value}" for (ip,port),value in sorted(ws.items()))
                findings.append(_finding("info","TCP_WINDOW_SCALE_CONTEXT","Window Scale negotiated in both directions",f"Sender shift values: {shift_text}. Non-SYN Window fields can be interpreted using the shift advertised by that sender in its SYN.","Compare raw Window and effective Window when evaluating receive-buffer pressure; do not scale SYN/SYN-ACK Window fields.",[x["packet"] for seqs in syn_by_direction.values() for x in seqs]))
            if mss:
                mss_text = ", ".join(f"{ip}:{port} → {value} bytes" for (ip,port),value in sorted(mss.items()))
                findings.append(_finding("info","TCP_MSS_CONTEXT","Peer MSS advertisements observed",f"MSS values advertised by each sender in SYN: {mss_text}. MSS is a TCP receive capability and is not the path MTU.","Compare each sender's data payload against the peer-advertised MSS, and check IP/PMTU and tunnel overhead separately.",[x["packet"] for seqs in syn_by_direction.values() for x in seqs]))
            if sack_tracking_overflow:
                overflow_senders = sorted(f"{ip}:{port}" for ip,port in sack_tracking_overflow)
                findings.append(_finding(
                    "warning","TCP_SACK_SCOREBOARD_LIMIT","SACK evidence tracking reached its safety limit",
                    f"The SACK range scoreboard exceeded {MAX_SACK_SCOREBOARD_RANGES} disjoint ranges for: {', '.join(overflow_senders)}. SACK-based duplicate-ACK inference is suspended for those directions until the cumulative ACK advances.",
                    "Treat SACK-derived duplicate-ACK counts for these directions as incomplete; rely on the unchanged-window base rule and inspect a narrower capture window if SACK-specific attribution is required.",
                    [p.index for p,src,dst,m in items if src in sack_tracking_overflow and any(o.get("kind")==5 for o in (m.get("options") or []))]))
            if sack_packets or any(sack_permitted.values()):
                sack_syn_packets = [x["packet"] for (src0,dst0), seqs in syn_by_direction.items() for x in seqs if sack_permitted.get(src0)]
                sack_evidence = sorted(set(sack_packets + sack_syn_packets))
                sack_senders = ", ".join(f"{ip}:{port}" for (ip,port),permitted in sorted(sack_permitted.items()) if permitted) or "none observed"
                findings.append(_finding("info","TCP_SACK_CONTEXT","SACK capability or blocks observed",f"SACK Permitted advertised by: {sack_senders}; packets containing SACK blocks: {sack_packets}.","Use SACK blocks to identify non-contiguous received sequence ranges and correlate them with retransmissions.",sack_evidence))
            if ecn_packets:
                findings.append(_finding("info","TCP_ECN_SIGNALING_OBSERVED","ECN-related TCP signaling observed",f"ECE/CWR/AE signals were present in packets {[x['packet'] for x in ecn_packets]}.","Correlate the TCP flags with IP ECN codepoints, congestion marks and throughput; these flags alone do not prove congestion or loss.",[x["packet"] for x in ecn_packets]))
            if timestamp_packets:
                findings.append(_finding("info","TCP_TIMESTAMP_OPTION_OBSERVED","TCP Timestamp option observed",f"Timestamp option was present in packets {sorted(set(timestamp_packets))}.","Use TSval/TSecr pairs to inspect timestamp echo and potential RTT samples; account for PAWS and implementation behavior.",sorted(set(timestamp_packets))))
            if keepalive_candidates:
                findings.append(_finding("info","TCP_KEEPALIVE_CANDIDATE","TCP keep-alive probe candidate observed",f"SND.NXT-1 style probes were observed in packets {[x['packet'] for x in keepalive_candidates]}; matching ACK response: {any(x['response'] for x in keepalive_candidates)}.","Confirm the idle interval, sequence number and response ACK; inspect endpoint keep-alive configuration and application idle policy.",[x["packet"] for x in keepalive_candidates]+[x["response_packet"] for x in keepalive_candidates if x.get("response_packet")]))

            if resets:
                first=rst_events[0]
                findings.append(_finding("warning","TCP_RST_SEEN","Connection reset observed",f"RST was sent by {first['sender']} in packet {resets[0]}.","Identify the RST sender and inspect the preceding handshake/data, endpoint application logs and stateful-device session logs.",resets))

            if zero_windows:
                findings.append(_finding("warning","TCP_ZERO_WINDOW_SEEN","Receiver advertised a zero window",f"Zero Window was observed {len(zero_windows)} time(s). The peer may be unable to accept more data.","Inspect the receiver process, socket receive queue, application read loop and memory pressure; then check Window Update and sender probes.",[z["packet"] for z in zero_windows]))
            if window_updates:
                findings.append(_finding("info","TCP_WINDOW_UPDATE","Receive window reopened",f"A zero-to-nonzero Window Update was observed in packets {[x['packet'] for x in window_updates]}.","Check whether the sender resumes data transfer and whether the window repeatedly collapses.",[x["packet"] for x in window_updates]))
            if zero_window_probe_candidates:
                findings.append(_finding("info","TCP_ZERO_WINDOW_PROBE_CANDIDATE","Possible Zero-Window Probe observed",f"One-byte payload packets following a peer Zero Window: {[x['packet'] for x in zero_window_probe_candidates]}.","Inspect the receiver ACK/window and probe timing; confirm sequence semantics before treating these as persist probes.",[x["packet"] for x in zero_window_probe_candidates]))

            if retrans:
                findings.append(_finding("warning","TCP_RETRANSMISSION_CANDIDATE","Repeated TCP segment observed",f"Exact segment-signature repeats were seen in packets {retrans}. This is a retransmission candidate, not proof of network loss.","Check sequence ranges, ACK/SACK progress and other observation points; exclude duplicate capture and offload effects.",retrans))
            if sequence_gap_events:
                findings.append(_finding("warning","TCP_SEQUENCE_GAP_CANDIDATE","Sequence-space gap candidate",f"Higher sequence ranges were observed before missing lower ranges in packets {[x['packet'] for x in sequence_gap_events]}.","Inspect reverse ACK/SACK, later gap-filling segments, packet reordering and capture drop counters.",[x["packet"] for x in sequence_gap_events]))
            if dupacks:
                findings.append(_finding("info","TCP_DUPACK_CANDIDATE","Repeated ACK number observed",f"At least three qualified duplicate ACKs were observed while peer sequence space remained outstanding; threshold packets: {dupacks}.","Inspect SACK blocks, sequence gaps, retransmissions and reverse-direction packet visibility before diagnosing loss.",dupacks))
            if fast_retransmit_candidates:
                fast_packets=sorted({x["packet"] for x in fast_retransmit_candidates})
                trigger_packets=sorted({x["trigger_ack_packet"] for x in fast_retransmit_candidates})
                findings.append(_finding("warning","TCP_FAST_RETRANSMIT_CANDIDATE","Fast retransmit pattern candidate",
                    f"A previously observed sequence-space payload was seen again after at least three qualifying duplicate ACKs. Retransmission candidates: {fast_packets}; triggering ACK packets: {trigger_packets}.",
                    "Correlate the duplicate ACK run with SACK blocks and the retransmitted sequence range. Verify sender-side and receiver-side captures; reordering, duplicate capture and offload can still imitate this pattern.",
                    sorted(set(fast_packets+trigger_packets))))

            if fins and not resets:
                both_fin=any(src==a for p,src,dst,m in items if "FIN" in m["flags"]) and any(src==b for p,src,dst,m in items if "FIN" in m["flags"])
                close_detail="Both endpoints sent FIN (orderly close observed)." if both_fin else "FIN observed from one endpoint only; this can be a half-close or an incomplete capture."
                findings.append(_finding("info","TCP_FIN_CLOSE","TCP FIN close observed",close_detail,"Check FIN acknowledgments in both directions and whether application data completed before close.",fins))

            # Compare FIN sequence position with payload sequence ranges, separately
            # from packet-file order. A FIN may be captured before earlier data that
            # was reordered on the path or by a multi-interface capture merge.
            fin_capture_order_reversed = set()
            data_after_fin_candidates = set()
            for fin in fin_events:
                fin_sender = fin["sender"]
                fin_seq = int(fin["fin_seq"])
                for p, src, dst, m in items:
                    if f"{src[0]}:{src[1]}" != fin_sender or int(m["payload_length"]) <= 0:
                        continue
                    payload_start_delta = _seq_delta(int(m["seq"]), fin_seq)
                    payload_end = (int(m["seq"]) + int(m["payload_length"])) & 0xffffffff
                    payload_end_delta = _seq_delta(payload_end, fin_seq)
                    if p.index != fin["packet"] and (payload_start_delta >= 0 or payload_end_delta > 0):
                        data_after_fin_candidates.add(p.index)
                    elif p.index > fin["packet"] and payload_start_delta < 0 and payload_end_delta <= 0:
                        fin_capture_order_reversed.add((fin["packet"], p.index))

            fin_capture_order_reversed = [list(pair) for pair in sorted(fin_capture_order_reversed)]
            data_after_fin_candidates = sorted(data_after_fin_candidates)

            # Offline input EOF is an evidence boundary, not a TCP close event.
            # Keep the observed FIN/RST control packets separate from any claim
            # about the live socket's state after the capture file ended.
            endpoint_names = {f"{a[0]}:{a[1]}", f"{b[0]}:{b[1]}"}
            fin_senders = sorted({event["sender"] for event in fin_events})
            rst_senders = sorted({event["sender"] for event in rst_events})
            if rst_events:
                lifecycle_status = "reset_observed"
                lifecycle_meaning = "RST was observed in this connection generation; this records the capture evidence, not the identity of the device that originated it."
            elif endpoint_names.issubset(set(fin_senders)):
                lifecycle_status = "both_fin_observed"
                lifecycle_meaning = "FIN was observed from both endpoints. This does not by itself prove that every FIN was acknowledged or that application work completed."
            elif fin_events:
                lifecycle_status = "half_close_observed"
                lifecycle_meaning = "FIN was observed from one endpoint only; this may be a half-close or an incomplete/asymmetric capture."
            else:
                lifecycle_status = "no_close_control_observed"
                lifecycle_meaning = "No FIN or RST was observed for this connection generation before the offline capture input ended. This does not prove the live socket remained open."
            last_flow_packet = max(items, key=lambda item: item[0].index)
            capture_lifecycle = {
                "capture_mode": "offline_file",
                "boundary": "input_eof",
                "status": lifecycle_status,
                "network_socket_state": "not_inferable_from_capture_alone",
                "fin_senders": fin_senders,
                "rst_senders": rst_senders,
                "last_observed_packet_index": int(last_flow_packet[0].index),
                "last_observed_packet_timestamp": float(last_flow_packet[0].timestamp) if _packet_timestamp_available(last_flow_packet[0]) else None,
                "interpretation": lifecycle_meaning,
            }

            if fin_capture_order_reversed:
                related = sorted({x for pair in fin_capture_order_reversed for x in pair})
                findings.append(_finding(
                    "info", "TCP_FIN_CAPTURE_ORDER_REVERSED", "FIN appeared before earlier sequence-space data in capture order",
                    f"Capture-file order shows FIN packet(s) before later-recorded payload packet(s) whose sequence ranges end at or before the FIN sequence: {fin_capture_order_reversed}. The sequence ranges are consistent with the payload preceding FIN; this is an observation-order anomaly, not evidence that the peer received FIN first.",
                    "Inspect the packet list and both observation directions. For merged TAP/interface captures, verify timestamp synchronization and packet ordering before attributing the behavior to the endpoint or TCP stack.",
                    related))
            if data_after_fin_candidates:
                findings.append(_finding(
                    "warning", "TCP_DATA_AFTER_FIN_CANDIDATE", "Payload sequence range extends beyond an observed FIN",
                    f"Payload packet(s) {data_after_fin_candidates} have sequence ranges at or beyond an observed FIN sequence in the same direction. This is a candidate only; connection-generation ambiguity, capture merging, retransmissions and sequence-space wrap must be excluded.",
                    "Compare the exact sequence ranges and FIN acknowledgment at both endpoints. Check whether the capture combines multiple interfaces or reused 4-tuples, then correlate endpoint TCP/application logs. Do not label this an endpoint protocol violation from one capture alone.",
                    sorted(set(data_after_fin_candidates + [x["packet"] for x in fin_events]))))

            # Path / MTU context is descriptive unless direct ICMP PMTU evidence is implemented.
            mss_excess=[]
            for p,src,dst,m in items:
                peer_mss=mss.get(dst)
                if peer_mss and m["payload_length"]>peer_mss:
                    mss_excess.append(p.index)
            if mss_excess:
                findings.append(_finding("info","TCP_PACKET_LARGER_THAN_PEER_MSS","Observed TCP payload exceeds peer-advertised MSS",f"Packets {mss_excess} carry captured TCP payload longer than the peer's SYN-advertised MSS.","Check host capture location and TSO/GSO/LRO offload first; then compare receiver-side capture and PMTUD / tunnel overhead.",mss_excess))
            if ip_fragment_packets:
                findings.append(_finding("info","TCP_FRAGMENTED_TRANSPORT","IP fragmentation observed for this flow",f"IP fragmentation was observed in packets {sorted(set(ip_fragment_packets))}; transport reconstruction may be incomplete.","Collect all fragments and check path MTU, tunnel overhead and ICMP Packet Too Big / Fragmentation Needed signaling.",sorted(set(ip_fragment_packets))))

            # Unidirectional visibility is a capture-quality hint, not a loss verdict.
            if any(directional[x]["packets"]==0 for x in (a,b)):
                directional_text = f"{a[0]}:{a[1]}: {directional[a]['packets']} packets; {b[0]}:{b[1]}: {directional[b]['packets']} packets"
                findings.append(_finding("warning","TCP_SINGLE_DIRECTION_CAPTURE","Only one direction is visible in this capture",f"Directional packet counts: {directional_text}.","Capture both ingress and egress directions; validate SPAN/TAP direction, capture filters and drop counters. Across NAT, document tuple translation before correlating capture points.",[items[0][0].index]))

            # Bubble up packet-level protocol/format anomalies into scenario triage so the
            # operator can select the "Malformed packets" scenario without opening every frame.
            packet_diagnostics = defaultdict(list)
            for p, src, dst, m in items:
                for d in p.diagnostics:
                    if d.severity in ("warning", "error"):
                        packet_diagnostics[d.code].append((p.index, d))
            for code, occurrences in packet_diagnostics.items():
                # Session-level rules already summarize these conditions with richer context.
                if code in {"TCP_ZERO_WINDOW", "TCP_RST", "NON_INITIAL_FRAGMENT_NOT_DECODED"}:
                    continue
                first_diag = occurrences[0][1]
                indices = sorted({idx for idx, _ in occurrences})
                detail = first_diag.detail
                if len(indices) > 1:
                    detail = f"{detail} Observed in {len(indices)} packets: {indices}."
                findings.append(_finding(first_diag.severity, code, first_diag.title, detail,
                                         first_diag.recommendation or "Review the raw bytes and the referenced protocol requirement.", indices))

            if not findings:
                findings.append(_finding("info","TCP_NO_OBVIOUS_SYMPTOM","No obvious TCP symptom detected in captured packets","The enabled session heuristics did not find an incomplete handshake, RST, zero window or repeated segment.","This is not a health guarantee; inspect application response, latency, path MTU, both directions and capture coverage.",[]))

            handshake_rtt_ms=None
            if (first_syn and first_synack and first_syn.get("timestamp_available")
                    and first_synack.get("timestamp_available")
                    and first_synack["timestamp"]>=first_syn["timestamp"]):
                handshake_rtt_ms=round((first_synack["timestamp"]-first_syn["timestamp"])*1000,3)

            for p,src,dst,m in items:
                if "SYN" not in m["flags"] and "RST" not in m["flags"] and window_scaling_negotiated and src in ws:
                    m["window_effective"] = m["window_raw"] << ws[src]
                    m["window_scale_shift"] = ws[src]
                    _append_derived_field(p, FieldNode(id="tcp.session.effective_window", name="Effective Window (derived)", layer="TCP Session Context",
                        byte_offset=0, bit_offset=0, bit_length=0, raw_hex="", raw_value=m["window_raw"],
                        value=m["window_effective"], unit="bytes", description=f"Derived from raw Window {m['window_raw']} × 2^{ws[src]}; both endpoints advertised Window Scale in their SYN-bearing handshake segments.",
                        spec="RFC 7323", status="derived", schema_version=TCP_FIELD_SCHEMA_VERSION))
                elif "RST" in m["flags"]:
                    m["window_effective"] = None; m["window_scale_shift"] = None
                    _append_derived_field(p, FieldNode(id="tcp.session.effective_window", name="Effective Window (derived)", layer="TCP Session Context",
                        byte_offset=0, bit_offset=0, bit_length=0, raw_hex="", raw_value=m["window_raw"], value=None, unit="bytes",
                        description="Not applicable: an RST segment is not interpreted as an ordinary receive-window advertisement.",spec="RFC 9293",status="unavailable", schema_version=TCP_FIELD_SCHEMA_VERSION))
                elif "SYN" not in m["flags"]:
                    m["window_effective"] = None; m["window_scale_shift"] = None
                    _append_derived_field(p, FieldNode(id="tcp.session.effective_window", name="Effective Window (derived)", layer="TCP Session Context",
                        byte_offset=0, bit_offset=0, bit_length=0, raw_hex="", raw_value=m["window_raw"], value=None, unit="bytes",
                        description="Not calculated: Window Scale negotiation was not fully observed in both SYN directions.",spec="RFC 7323",status="unavailable", schema_version=TCP_FIELD_SCHEMA_VERSION))

            mss_by_sender={f"{ip}:{port}":val for (ip,port),val in mss.items()}
            ws_by_sender={f"{ip}:{port}":shift for (ip,port),shift in ws.items()}
            mss_limits={f"{sender[0]}:{sender[1]}":mss.get(peer) for sender,peer in ((a,b),(b,a))}
            flow_budget_key = f"{scope_label}|{a[0]}|{a[1]}|{b[0]}|{b[1]}#{connection_generation}"
            stream_result=analyze_streams(
                items, mode=stream_mode, resource_budget=resource_budget,
                flow_key=flow_budget_key, flow_generation=connection_generation,
            )
            findings=list(findings)+list(stream_result.get('findings',[]))
            resource_events = stream_result.get("resource_limit_events", [])
            for event in resource_events:
                finding = _finding(
                    "warning", "TCP_STREAM_RESOURCE_LIMIT",
                    "TCP stream analysis reached a resource safety limit",
                    f"TCP reassembly stopped retaining evidence for this connection generation because the "
                    f"{event['scope']} {event['dimension']} limit ({event['limit']}) would be exceeded "
                    f"(observed attempt: {event['observed']}). Earlier packet/header/session findings remain available; "
                    "the affected stream result is incomplete.",
                    "Narrow the capture time range or traffic filter and analyze again. Do not treat the partial "
                    "stream hash, coverage ratio or missing later evidence as a network loss diagnosis.",
                    [event["first_affected_packet"]],
                )
                finding.update({
                    "category": "all",
                    "confidence": "high",
                    "standard": "NetParse TCP reassembly resource-safety policy",
                    "evidence": [
                        f"Limit scope={event['scope']}; dimension={event['dimension']}; "
                        f"limit={event['limit']}; attempted={event['observed']}",
                        f"Capture point={event['capture_point']}; direction={event['direction']}; "
                        f"first affected packet={event['first_affected_packet']}",
                    ],
                    "caveats": [
                        "This is a tool-side analysis completeness warning, not evidence that the network dropped packets.",
                        "Packet/header/session findings remain based on the captured packets.",
                    ],
                    "resource_limit": event,
                })
                findings.append(finding)
            stream_public={
                "summary":stream_result["summary"],
                "directions":{k:{kk:vv for kk,vv in v.items() if kk!="findings"} for k,v in stream_result["directions"].items()},
            }
            if stream_mode == "diagnostics_only":
                stream_public.update({
                    "status":"sequence_diagnostics_only",
                    "mode":"diagnostics_only",
                    "reason":"TCP sequence geometry is analyzed without retaining or comparing payload bytes; overlap content and byte-stream reconstruction are not requested.",
                })
            if resource_events:
                stream_public.update({
                    "status": "incomplete_resource_limit",
                    "resource_limit_events": resource_events,
                    "reason": "TCP stream evidence is partial because a per-flow, per-analysis or multi-capture resource limit was reached. Header/session findings remain available.",
                })
            session_id=f"{a[0]}:{a[1]}-{b[0]}:{b[1]}#{connection_generation}"
            if scope[1] is not None or scope[2] is not None:
                session_id += f"@section={scope[1]}:interface={scope[2]}"
            flow_public_key=f"{a[0]}|{a[1]}|{b[0]}|{b[1]}|{connection_fingerprint}"
            if scope[1] is not None or scope[2] is not None:
                flow_public_key=f"{scope_label}|{flow_public_key}"
            result.append({
                "id":session_id,
                "observation_scope":scope_info,
                "timing_metrics_status":"available" if timing_available else "unavailable_timestamp_missing",
                "endpoint_a":{"ip":a[0],"port":a[1]},"endpoint_b":{"ip":b[0],"port":b[1]},
                "flow_key":flow_public_key,
                "connection_generation":connection_generation,"connection_fingerprint":connection_fingerprint,
                "packets":len(items),"duration_seconds":round(duration,6) if duration is not None else None,"first_packet":items[0][0].index,"last_packet":items[-1][0].index,
                "handshake":handshake,"handshake_rtt_ms":handshake_rtt_ms,"window_scaling_negotiated":window_scaling_negotiated,
                "window_scale_by_sender":ws_by_sender,"mss_by_sender":mss_by_sender,"mss_limit_by_sender":mss_limits,
                "directional_counters":{f"{ip}:{port}":v for (ip,port),v in directional.items()},
                "max_tcp_payload_by_sender":{f"{ip}:{port}":v for (ip,port),v in max_payload_by_sender.items()},
                "max_ip_packet_size_by_sender":{f"{ip}:{port}":v for (ip,port),v in max_ip_packet_size_by_sender.items()},
                "zero_window_events":zero_windows,"window_update_events":window_updates,"zero_window_probe_candidates":zero_window_probe_candidates,
                "reset_packets":resets,"reset_events":rst_events,"fin_packets":fins,"fin_events":fin_events,
                "capture_lifecycle":capture_lifecycle,
                "fin_capture_order_reversed":fin_capture_order_reversed,"data_after_fin_candidates":data_after_fin_candidates,
                "retransmission_candidates":retrans,"sequence_gap_events":sequence_gap_events,"sequence_overlap_events":overlap_events,
                "duplicate_ack_candidates":dupacks,"duplicate_ack_events":duplicate_ack_events,
                "duplicate_ack_decisions":duplicate_ack_decisions if include_ack_decisions else [],
                "fast_retransmit_candidates":fast_retransmit_candidates,"syn_retransmission_candidates":syn_retransmission_packets,
                "ecn_packets":ecn_packets,"sack_packets":sorted(set(sack_packets)),
                "sack_tracking_overflow_senders":sorted(f"{ip}:{port}" for ip,port in sack_tracking_overflow),
                "timestamp_option_packets":sorted(set(timestamp_packets)),
                "keepalive_candidates":keepalive_candidates,
                "ip_fragment_packets":sorted(set(ip_fragment_packets)),
                "packet_signatures":[{
                    "signature":"|".join((str(src[0]),str(src[1]),str(dst[0]),str(dst[1]),str(m["seq"]),str(m["ack"]),str(m["flags_raw"]),str(m["payload_length"]),str(m.get("payload_sha256","")))),
                    "packet_index":p.index,"timestamp":p.timestamp if _packet_timestamp_available(p) else None,
                    "timestamp_available":_packet_timestamp_available(p),
                    "anchor_eligible":bool(m["payload_length"]>0 or any(flag in m["flags"] for flag in ("SYN","FIN","RST")))
                } for p,src,dst,m in items],
                "stream_analysis":stream_public,"issues":[f["code"] for f in findings if f["severity"] in ("warning","error")],"findings":findings,
            })
    result.sort(key=lambda x:(-len(x["issues"]),-x["packets"]))
    return result
