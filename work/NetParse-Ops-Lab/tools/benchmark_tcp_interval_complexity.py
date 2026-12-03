#!/usr/bin/env python3
"""Adversarial complexity baseline for TCP sequence interval insertion.

Run from work/NetParse-Ops-Lab:
  python tools/benchmark_tcp_interval_complexity.py --sizes 1000 2000 4000 8000 16000 --repeats 3
This measures current production functions. It changes no production structure
and intentionally defines no timing gate until same-runner evidence exists.
"""
from __future__ import annotations
import argparse, hashlib, json, math, platform, random, statistics, struct, time
from pathlib import Path
try:
    import resource
except ImportError:  # pragma: no cover
    resource = None
from netparse.stream import analyze_direction, analyze_direction_diagnostics

SEQ_MOD = 1 << 32
PATTERNS = ("ordered", "reverse_disjoint", "random_shuffle", "sparse_ranges", "overlap_heavy")


def peak_rss_bytes():
    """Process high-water RSS, cumulative across cases, not a per-case delta."""
    if resource is None:
        return None
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if platform.system() == "Darwin" else value * 1024


def build_segments(count, pattern, payload_bytes=64, seed=20261202):
    if count < 1 or payload_bytes < 1:
        raise ValueError("count and payload_bytes must be positive")
    stride = payload_bytes * (2 if pattern == "sparse_ranges" else 1)
    if pattern == "overlap_heavy":
        stride = max(1, payload_bytes // 2)
    ranks = list(range(count))
    if pattern == "reverse_disjoint":
        ranks.reverse()
    elif pattern == "random_shuffle":
        random.Random(seed).shuffle(ranks)
    elif pattern not in ("ordered", "sparse_ranges", "overlap_heavy"):
        raise ValueError(f"unsupported pattern: {pattern}")
    base_rank, base_seq = ranks[0], 1_000_001
    segments, digest = [], hashlib.sha256()
    for pos, rank in enumerate(ranks):
        seq = (base_seq + (rank - base_rank) * stride) % SEQ_MOD
        payload = bytes([rank % 251 + 1]) * payload_bytes
        segments.append({"index":pos+1,"seq":seq,"timestamp":float(pos+1),
                         "flags":[],"data":payload,"length":payload_bytes})
        digest.update(struct.pack("!II",pos+1,seq))
        digest.update(struct.pack("!I",payload_bytes))
        digest.update(payload)
    return segments, digest.hexdigest()


def summarize(result, mode):
    return {"mode":mode,"segments_observed":result["segments_observed"],
            "unique_bytes":result["unique_bytes"],
            "payload_bytes_received":result["payload_bytes_received"],
            "gap_regions_total":result["gap_regions_total"],
            "overlap_regions_total":result["overlap_regions_total"],
            "overlapping_bytes":result["overlapping_bytes"],
            "out_of_order_packet_count":len(result["out_of_order_packets"]),
            "coverage_ratio":result["coverage_ratio"]}


def run_case(count, pattern, mode, payload_bytes, seed, repeats, index_backend):
    segments, corpus_sha = build_segments(count,pattern,payload_bytes,seed)
    analyzer = analyze_direction if mode == "full" else analyze_direction_diagnostics
    samples, semantic = [], None
    for _ in range(repeats):
        inputs = segments if mode == "full" else [
            {k:v for k,v in row.items() if k!="data"} for row in segments
        ]
        started=time.perf_counter()
        result=analyzer(f"benchmark:{pattern}",inputs,None,interval_index=index_backend)
        samples.append(time.perf_counter()-started)
        current=summarize(result,mode)
        if semantic is not None and current!=semantic:
            raise RuntimeError(f"non-deterministic output: {pattern}/{mode}/{count}")
        semantic=current
        del result
    return {"pattern":pattern,"mode":mode,"index_backend":index_backend,"segments":count,
            "payload_bytes_per_segment":payload_bytes,"corpus_sha256":corpus_sha,
            "repeats":repeats,"elapsed_seconds":[round(x,6) for x in samples],
            "elapsed_median_seconds":round(statistics.median(samples),6),
            "process_high_water_rss_bytes_after_case":peak_rss_bytes(),
            "semantic_summary":semantic}


def scaling_rows(results):
    groups={}
    for row in results:
        groups.setdefault((row["pattern"],row["mode"],row["index_backend"]),[]).append(row)
    out=[]
    for (pattern,mode,index_backend),rows in sorted(groups.items()):
        rows.sort(key=lambda x:x["segments"])
        for a,b in zip(rows,rows[1:]):
            nr=b["segments"]/a["segments"]
            tr=b["elapsed_median_seconds"]/max(a["elapsed_median_seconds"],1e-9)
            out.append({"pattern":pattern,"mode":mode,"index_backend":index_backend,"from_segments":a["segments"],
                        "to_segments":b["segments"],"size_ratio":round(nr,4),
                        "time_ratio":round(tr,4),
                        "observed_time_exponent":round(math.log(max(tr,1e-9))/math.log(nr),4)})
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sizes",type=int,nargs="+",default=[1000,2000,4000,8000])
    p.add_argument("--patterns",nargs="+",choices=PATTERNS,default=list(PATTERNS))
    p.add_argument("--modes",nargs="+",choices=("full","diagnostics_only"),default=["full","diagnostics_only"])
    p.add_argument("--index-backends",nargs="+",choices=("list","sortedcontainers"),default=["list"])
    p.add_argument("--payload-bytes",type=int,default=64)
    p.add_argument("--seed",type=int,default=20261202)
    p.add_argument("--repeats",type=int,default=2)
    p.add_argument("--output",type=Path,default=Path("artifacts/tcp-interval-complexity/benchmark.json"))
    a=p.parse_args()
    if any(n<1 for n in a.sizes) or a.repeats<1:
        p.error("sizes and repeats must be positive")
    results=[]
    for index_backend in a.index_backends:
        for pattern in a.patterns:
            for mode in a.modes:
                for count in sorted(set(a.sizes)):
                    row=run_case(count,pattern,mode,a.payload_bytes,a.seed,a.repeats,index_backend)
                    results.append(row)
                    print(f"{index_backend:15s} {pattern:18s} {mode:16s} n={count:6d} median={row['elapsed_median_seconds']:.6f}s")
    report={"benchmark":"tcp_interval_insertion_complexity","schema_version":1,
            "seed":a.seed,"payload_bytes_per_segment":a.payload_bytes,"repeats":a.repeats,
            "patterns":a.patterns,"modes":a.modes,"index_backends":a.index_backends,"sizes":sorted(set(a.sizes)),
            "implementation_under_test":"production list index vs optional SortedContainers SortedKeyList candidate",
            "rss_note":"process high-water RSS is cumulative across cases, not per-case",
            "timing_note":"observational baseline; no hard threshold before repeated same-runner data",
            "results":results,"scaling":scaling_rows(results)}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print("SCALING (observed only; no hard gate):")
    for row in report["scaling"]:
        print(
            f"{row['index_backend']:15s} {row['pattern']:18s} {row['mode']:16s} "
            f"n={row['from_segments']}->{row['to_segments']} "
            f"time_ratio={row['time_ratio']} "
            f"observed_exponent={row['observed_time_exponent']}"
        )
    print(f"Wrote {a.output}")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
