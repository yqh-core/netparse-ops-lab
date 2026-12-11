from __future__ import annotations
from collections import defaultdict
import hashlib
from typing import Any
from .protocols.common import diag

MAX_FRAGMENT_GROUPS=8192
MAX_FRAGMENTS_PER_GROUP=256
CORRELATION_WINDOW_SECONDS=60.0


def _role(fragment: dict[str, Any]) -> str:
    offset=int(fragment.get("offset_bytes") or 0)
    more=bool(fragment.get("more_fragments"))
    if offset==0 and more: return "FIRST"
    if offset>0 and more: return "MIDDLE"
    if offset>0: return "LAST"
    return "ATOMIC"


def analyze_ip_fragments(packets: list[Any], *, capture_index: int=0,
                         capture_point: str="Unspecified observation point") -> dict[str, Any]:
    """Summarize observed IP fragment facts only; never reconstruct datagrams."""
    atomic=0
    total_fragment_packets=0
    truncated_fragment_packets=0
    malformed_alignment_fragment_packets=0
    buckets: dict[tuple[Any,...],list[tuple[Any,dict[str,Any]]]]=defaultdict(list)
    for packet in packets:
        ip=getattr(packet,"ip",None) or {}
        fragment=ip.get("fragment") if isinstance(ip,dict) else None
        if not isinstance(fragment,dict): continue
        if fragment.get("atomic"):
            atomic+=1
            fragment["assessment"]={"role":"ATOMIC","grouped":False}
            continue
        if not fragment.get("fragmented"): continue
        total_fragment_packets+=1
        if fragment.get("truncated"): truncated_fragment_packets+=1
        if (fragment.get("more_fragments")
                and int(fragment.get("declared_payload_length") or 0)%8):
            malformed_alignment_fragment_packets+=1
        key=(capture_index,capture_point,getattr(packet,"section_index",None),getattr(packet,"interface_id",None),
             int(fragment.get("family") or ip.get("version") or 0),
             ip.get("src"),ip.get("dst"),int(fragment.get("identification") or 0),
             int(fragment.get("protocol") or 0))
        buckets[key].append((packet,fragment))

    groups=[]; limit_events=[]
    omitted_group_count=0
    omitted_group_fragment_count=0
    omitted_group_frame_sample=[]
    for key,items in buckets.items():
        timestamps_available=all(bool(getattr(packet, "timestamp_available", True)) for packet, _fragment in items)
        if timestamps_available:
            items.sort(key=lambda x:(float(x[0].timestamp),int(x[0].index)))
            windows=[]
            for item in items:
                if not windows or item[0].timestamp-windows[-1][-1][0].timestamp>CORRELATION_WINDOW_SECONDS:
                    windows.append([])
                windows[-1].append(item)
        else:
            # With any untimed frame, neither a 60-second window nor an IP-ID
            # reuse boundary can be established. Keep each fragment as an
            # independent observation rather than joining unrelated datagrams.
            items.sort(key=lambda x:int(x[0].index))
            windows=[[item] for item in items]
        for window in windows:
            if len(groups)>=MAX_FRAGMENT_GROUPS:
                omitted_group_count+=1
                omitted_group_fragment_count+=len(window)
                for packet,fragment in window:
                    fragment["assessment"]={
                        "role":_role(fragment),"grouped":False,
                        "analysis_status":"not_analyzed_resource_limit",
                        "reason":"max_fragment_groups",
                    }
                    if len(omitted_group_frame_sample)<20:
                        omitted_group_frame_sample.append(int(packet.index))
                continue
            selected=window[:MAX_FRAGMENTS_PER_GROUP]
            omitted=window[MAX_FRAGMENTS_PER_GROUP:]
            frames=[int(p.index) for p,_ in selected]
            for packet,fragment in omitted:
                fragment["assessment"]={
                    "role":_role(fragment),"grouped":True,
                    "analysis_status":"omitted_resource_limit",
                    "reason":"max_fragments_per_group",
                }
            seed=repr(key)+"|"+str(frames[0])+"|"+str(len(groups))
            group_id="ipfrag-"+hashlib.sha256(seed.encode()).hexdigest()[:16]
            ranges=[]; truncated=[]; malformed=[]; duplicates=[]; overlaps=[]; first_hashes=set()
            for packet,fragment in selected:
                start=max(0,int(fragment.get("offset_bytes") or 0))
                declared=max(0,int(fragment.get("declared_payload_length") or 0))
                captured=max(0,int(fragment.get("captured_payload_length") or 0))
                more=bool(fragment.get("more_fragments"))
                digest=str(fragment.get("payload_sha256") or "")
                role=_role(fragment)
                fragment["assessment"]={"role":role,"group_id":group_id,"grouped":True,
                                        "payload_complete":not bool(fragment.get("truncated")),
                                        "analysis_status":"analyzed"}
                if start==0: first_hashes.add(digest)
                is_truncated=bool(fragment.get("truncated") or captured<declared)
                if is_truncated: truncated.append(int(packet.index))
                if more and declared%8: malformed.append(int(packet.index))
                ranges.append({"frame":int(packet.index),"start":start,"end":start+captured,
                               "digest":digest,"role":role,"more":more,"truncated":is_truncated})
            seen=set(); unique=[]
            for record in sorted(ranges,key=lambda x:(x["start"],x["end"],x["frame"])):
                signature=(record["start"],record["end"],record["digest"])
                if signature in seen:
                    duplicates.append(record["frame"]); continue
                seen.add(signature)
                for previous in unique:
                    left=max(record["start"],previous["start"])
                    right=min(record["end"],previous["end"])
                    if left<right:
                        overlaps.append({"frames":[previous["frame"],record["frame"]],
                                         "overlap_range":[left,right],
                                         "data_conflict_candidate":record["start"]==previous["start"] and record["end"]==previous["end"] and record["digest"]!=previous["digest"]})
                unique.append(record)
            has_first=any(x["start"]==0 for x in unique)
            tails=[x for x in unique if not x["more"] and not x["truncated"]]
            gaps=[]
            if has_first and tails:
                cursor=0; final_end=max(x["end"] for x in tails)
                for item in unique:
                    if item["start"]>cursor: gaps.append([cursor,item["start"]])
                    cursor=max(cursor,item["end"])
                if cursor<final_end: gaps.append([cursor,final_end])
            overflow=len(window)>MAX_FRAGMENTS_PER_GROUP
            reasons=[]
            if not has_first: reasons.append("first_fragment_not_observed")
            if not tails: reasons.append("last_fragment_not_observed")
            if gaps: reasons.append("observed_byte_range_gap")
            if truncated: reasons.append("capture_truncated")
            if malformed: reasons.append("non_final_fragment_length_not_multiple_of_8")
            if overlaps: reasons.append("overlap_candidate")
            if overflow: reasons.append("fragment_budget_exceeded")
            complete=not reasons
            group={"group_id":group_id,"family":key[4],"source":selected[0][0].ip.get("src"),
                   "destination":selected[0][0].ip.get("dst"),
                   "identification":int(selected[0][1].get("identification") or 0),
                   "protocol":int(selected[0][1].get("protocol") or 0),
                   "capture_index":capture_index,"capture_point":capture_point,
                   "interface_id":getattr(selected[0][0],"interface_id",None),
                   "section_index":getattr(selected[0][0],"section_index",None),
                   "first_timestamp":float(selected[0][0].timestamp) if bool(getattr(selected[0][0],"timestamp_available",True)) else None,
                   "last_timestamp":float(selected[-1][0].timestamp) if bool(getattr(selected[-1][0],"timestamp_available",True)) else None,
                   "timing_metrics_status":"available" if timestamps_available else "unavailable_timestamp_missing",
                   "packet_indices":frames,"fragment_count":len(selected),
                   "observed_fragment_count":len(window),
                   "omitted_fragment_count":len(omitted),
                   "omitted_frame_indices_sample":[int(p.index) for p,_ in omitted[:20]],
                   "fragment_roles":[x["role"] for x in ranges],
                   "duplicate_candidate_frames":sorted(set(duplicates)),
                   "overlap_candidates":overlaps,"gap_ranges":gaps,
                   "truncated_frames":sorted(set(truncated)),
                   "malformed_frames":sorted(set(malformed)),
                   "identification_reuse_candidate":len(first_hashes)>1,
                   "budget_limited":overflow,"complete_candidate":complete,
                   "evidence_completeness":"complete" if complete else "partial",
                   "incomplete_reasons":reasons,"reassembly_performed":False,
                   "notes":["Not observed in this capture/interface/window does not prove network loss.",
                            "The 60-second grouping window and count limits are analysis safeguards, not protocol timers.",
                            "No IP datagram is reconstructed and no incomplete payload is passed upward."]}
            groups.append(group)
            for packet,fragment in selected:
                present={x.code for x in packet.diagnostics}
                evidence=[f"frame {x}" for x in frames]
                if fragment.get("truncated") and "IP_FRAGMENT_TRUNCATED" not in present:
                    diag(packet.diagnostics,"warning","IP_FRAGMENT_TRUNCATED",
                         "IP fragment is truncated in the capture",
                         "The IP-declared fragment payload is longer than the bytes captured for this frame.",
                         "Check snap length, capture drops and the original frame at the same observation point.",
                         category="capture_quality",confidence="high",standard="RFC 791 / RFC 8200",
                         evidence=evidence,caveats=["Capture truncation is not evidence of network loss."])
                if overlaps and "IP_FRAGMENT_OVERLAP_CANDIDATE" not in present:
                    diag(packet.diagnostics,"warning","IP_FRAGMENT_OVERLAP_CANDIDATE",
                         "Overlapping IP fragment ranges observed",
                         "Observed fragments cover intersecting byte ranges. This may be duplicate capture, retransmission, conflicting data or malformed traffic.",
                         "Compare original bytes, interface paths, fragment IDs and timestamps at adjacent observation points.",
                         category="capture_quality",confidence="medium",standard="RFC 791 / RFC 8200",
                         evidence=evidence,caveats=["An overlap candidate alone does not prove malicious traffic or endpoint impact."])
                if duplicates and "IP_FRAGMENT_DUPLICATE_CANDIDATE" not in present:
                    diag(packet.diagnostics,"info","IP_FRAGMENT_DUPLICATE_CANDIDATE",
                         "Duplicate IP fragment candidate observed",
                         f"An identical fragment range and payload digest repeats in frames {sorted(set(duplicates))}.",
                         "Check mirror paths and interface duplication; compare timestamps and original bytes.",
                         category="capture_quality",confidence="medium",standard="RFC 791 / RFC 8200",evidence=evidence)
                if malformed and "IP_FRAGMENT_LENGTH_ALIGNMENT_INVALID" not in present:
                    diag(packet.diagnostics,"warning","IP_FRAGMENT_LENGTH_ALIGNMENT_INVALID",
                         "Non-final IP fragment payload length is not 8-byte aligned",
                         f"Frames {sorted(set(malformed))} set More Fragments but have a declared payload length not divisible by eight.",
                         "Verify original bytes and the IP length/offset fields.",
                         category="format",confidence="high",standard="RFC 791 / RFC 8200",evidence=evidence)
                if not complete and "IP_FRAGMENT_SET_INCOMPLETE" not in present:
                    diag(packet.diagnostics,"info","IP_FRAGMENT_SET_INCOMPLETE",
                         "Complete IP fragment set not established",
                         "The selected capture does not prove a complete, non-overlapping fragment range: "+", ".join(reasons)+".",
                         "Verify capture window, interface, snap length, drop counters and a peer-side trace before concluding packet loss.",
                         category="capture_quality",confidence="low",standard="RFC 791 / RFC 8200",
                         evidence=evidence,caveats=["Absence from a capture is not proof of network loss."])
                if len(first_hashes)>1 and "IP_FRAGMENT_ID_REUSE_CANDIDATE" not in present:
                    diag(packet.diagnostics,"info","IP_FRAGMENT_ID_REUSE_CANDIDATE",
                         "Fragment identification reuse candidate",
                         "Different first-fragment payload digests share the same tuple and identification within the bounded observation window.",
                         "Check ID reuse, multiple datagrams and duplicate capture paths.",
                         category="capture_quality",confidence="low",standard="RFC 791 / RFC 8200",evidence=evidence)
    incomplete=sum(not g["complete_candidate"] for g in groups)
    if omitted_group_count:
        limit_events.append({
            "kind":"group_limit","limit":MAX_FRAGMENT_GROUPS,
            "omitted_group_count":omitted_group_count,
            "omitted_fragment_count":omitted_group_fragment_count,
            "sample_frame_indices":omitted_group_frame_sample,
        })
    analyzed_fragment_packets=sum(g["fragment_count"] for g in groups)
    omitted_per_group=sum(g["omitted_fragment_count"] for g in groups)
    return {"status":"observed_fragment_facts_only","scope":"single_capture_and_interface_namespace",
            "reassembly_performed":False,"correlation_window_seconds":CORRELATION_WINDOW_SECONDS,
            "resource_limits":{"max_fragment_groups":MAX_FRAGMENT_GROUPS,"max_fragments_per_group":MAX_FRAGMENTS_PER_GROUP},
            "summary":{"fragmented_packets":total_fragment_packets,
                       "analyzed_fragment_packets":analyzed_fragment_packets,
                       "omitted_fragment_packets":omitted_per_group+omitted_group_fragment_count,
                       "fragment_groups":len(groups),
                       "observed_candidate_fragment_groups":len(groups)+omitted_group_count,
                       "omitted_fragment_groups":omitted_group_count,
                       "complete_candidate_groups":len(groups)-incomplete,
                       "incomplete_groups":incomplete,"atomic_ipv6_fragments":atomic,
                       "duplicate_candidate_fragments":sum(len(g["duplicate_candidate_frames"]) for g in groups),
                       "overlap_candidate_pairs":sum(len(g["overlap_candidates"]) for g in groups),
                       "truncated_fragments":truncated_fragment_packets,
                       "malformed_alignment_fragments":malformed_alignment_fragment_packets,
                       "budget_limited_groups":sum(bool(g["budget_limited"]) for g in groups)+omitted_group_count,
                       "unassessed_fragment_groups":omitted_group_count},
            "groups":groups,"resource_limit_events":limit_events,
            "limitations":["No IP fragment reassembly is performed.",
                           "Correlation never crosses capture files, capture points or PCAPNG interface IDs.",
                           "A gap is an observed byte-range gap; absence from a capture does not prove network loss.",
                           "IPv6 atomic fragments are reported separately and processed as complete packets per RFC 6946."]}
