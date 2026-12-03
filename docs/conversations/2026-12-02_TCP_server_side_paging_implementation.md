# TCP P0-B: server-side packet paging implementation handoff (2026-12-02)

## GitHub baseline

- Repository: yqh-core/netparse-ops-lab
- Main base: 58b447905ef24fce0b32b57630c60262d7403093 (PR #14 merged)
- Current branch: feat/tcp-server-side-paging-2026-12-02
- Current work package: TCP-PAGE-01
- Scope remains TCP only. Use GitHub-native branch/PR workflow; do not use WSL.

## Accepted upstream

PR #14: https://github.com/yqh-core/netparse-ops-lab/pull/14

P0-A PacketSessionFact same-runner/same-SHA 100 MiB A/B reduced peak RSS by 10.0255%, improved elapsed by 1.4248%, kept report JSON at 97,978,387 B and preserved packet/session/findings/stream/correlation parity. See the prior P0-A research/handoff docs for full run IDs and measurements.

## P0-B code already committed to this branch

- work/NetParse-Ops-Lab/netparse/report_store.py: per-analysis temporary SQLite, random analysis ID, packet rows, protocol-stack tags, search text, 15-minute idle TTL, 256 MiB per-analysis cap, 1 GiB global cap, maximum 16 active reports, page size ≤200, search/protocol filtering, explicit delete and streaming JSON export.
- service.py: optional packet_summary_sink; on-demand API writes packet summaries to the store and omits the full packet array from the initial report. Inline/CLI default paths remain unchanged.
- api.py: on-demand /api/analyze and /api/analyze-batch create analysis IDs and save metadata; new page, export and close endpoints.
- tests/test_api.py: batch pages, search, TCP and IPv4 layer filters, complete export, multi-point parity, close, single-capture store, TTL and per-analysis quota rejection.
- web/index.html: asynchronous server page loading with request-generation guard; selected-frame detail still uses the original browser File.slice(); export calls the streaming report endpoint.

## Compatibility and security decisions

- Only on-demand web API uses the report store. Inline REST/CLI behavior is unchanged.
- Protocol filtering must match all protocol-stack layers. TCP over IPv4 must appear in both TCP and IPv4 filters; a single primary-protocol field is not sufficient.
- SQLite contains summary and searchable metadata only. It must never persist the original PCAP or payload bytes.
- Full export contains all packet summaries and session/correlation findings. Selected-frame full fields remain local and are not persisted; this is stated in export_notes.
- The current store registry is process-local; multi-worker/multi-host deployments require sticky routing or a shared store service. Temporary report handles may not survive process restart.
- Resource limits are hard constraints. A quota error must fail the analysis explicitly and clean up the partial DB; never return truncated successful data.

## Required validation

1. Inspect SQL escaping, protocol-stack filtering, SQLite transactions/locking and Python 3.10–3.13 behavior.
2. Full Parser CI, Node inline JS syntax, TShark Golden where installed, Project Integrity JSON/plaintext guard.
3. HTTP TestClient page order/offset, ≤200 limit, cross-layer protocol filter, search, multi-capture indexing, empty result, invalid/expired ID and close.
4. Stream export is valid JSON and reconstructs all packet summaries exactly from SQLite rows.
5. TTL, delete, per-analysis size, global size/LRU and active report cap tests; no orphan DBs on failures.
6. Same-SHA 10/100 MiB API benchmarks: first-response bytes, page-query latency, full export bytes, peak RSS, elapsed, disk use and packet/session/findings/correlation parity.
7. Browser request race, page/capture switch and selected-frame detail using original File offset.


## Latest-head CI finding and export correction (2026-12-02)

PR #15 last verified HEAD before this fix: `0f110d91d651b73c83da2ca8266a7f9c5f58cde9`.
- Parser CI run `46884976824`: Python 3.10–3.13, inline JS syntax, TShark Golden and 100 MiB paging benchmark job completed successfully.
- Project Integrity run `46884976855`: project-state JSON and plaintext guard passed.
- The workflow conclusion was green, but the benchmark only printed metrics and had no latency gate. Actual 100 MiB service benchmark: 104,857,572 B, SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`, 82,578 packets / 66 sessions; first response 17,582,894 B / 200 rows; SQLite 136,196,096 B; median page query 8.959 ms; full export 97,978,831 B; peak RSS after analysis 565,456,896 B; **full export 320.089316 s**. Earlier OFFSET implementation measured 138.667391 s. No RSS improvement claim is made without comparable same-run A/B.
- Source review found two defects in the cursor revision: one response chunk was yielded per packet row (82,578 tiny chunks), and the global report-store lock was held while yielding the packet stream. A single SQL cursor removed OFFSET rescans but did not solve response scheduling or lock scope.
- Corrective code committed as `ced9ae562dd47dac0ef428dc16ad79e3d14fa677`: keyset batches of 1,000 rows; registry lock held only during each DB read; JSON fragments coalesced into approximately 64 KiB response chunks. Added `tests/test_report_store.py` covering 5,000 + 17 packet multi-capture export, packet ordering, UTF-8 and bounded chunk count.
- Benchmark now records response chunk count and fails when export exceeds 60 s, emits excessive chunks, or returns incorrect page row counts. This change has not yet passed its new-head Actions; do not mark accepted.

## Current acceptance status

PR #15 remains open and must not be merged until corrected HEAD passes Python 3.10–3.13, browser JS syntax, TShark Golden where installed, Project Integrity/plaintext guard, page/filter/export parity, and actual 100 MiB service benchmark. The provisional export gate is 60 seconds on the same GitHub-hosted runner and deterministic 100 MiB SHA. This is a synthetic regression gate, not a universal field-capture guarantee.

## Next sequence

1. Read Actions for the latest PR #15 HEAD; inspect job/step logs and actual benchmark output, not only workflow conclusion.
2. Require 82,578 packet summaries in order, session/findings/correlation parity, valid JSON, 200-row first pages, cross-layer TCP/IPv4 filtering, TTL/quota/cleanup and browser request-race tests.
3. Require full export under 60 seconds and bounded response chunks; compare initial response bytes, page latency, SQLite bytes, peak RSS and elapsed time. Do not claim parser-internal RSS reduction from pagination.
4. Merge PR #15 only after every gate passes; then verify merge commit and main CI.
5. Next TCP-only package: TCP-RESOURCE-01 per-flow/global sequence intervals, OOO bytes/segments, active-flow ceilings and explicit incomplete/evicted evidence. Then TCP-LIFECYCLE-01 offline EOF vs live idle/closed-flow grace, FIN/RST late payload, tuple reuse, TShark cancel/reap and soak.

500 MiB remains unsupported. Continue with GitHub-native remote branch/tree/commit/ref operations; WSL is not required.


## Latest correction and verified 100 MiB results (2026-12-02)

### PR #15 performance fix

- Old cursor-based exporter at `0f110d91`: 97,978,831-byte JSON / 82,578 packet rows took 320.089316 s (the earlier OFFSET build took 138.667391 s).
- `ced9ae5`: 1,000-row keyset reads on the composite packet key, no global lock held across yields, ~64 KiB buffered response chunks, hard 60 s and chunk-count gate. First CI exposed a missing `]` in regular-list serialization; corrected in `be1038a`.
- `be1038a` same 100 MiB SHA benchmark: 2.094775 s, 1,480 response chunks vs 6,081 allowed, 6.67 ms median page query; all 82,578 packet summaries exported. First response remains 17,582,894 bytes / 200 packet rows; report store DB 136,196,096 bytes; analysis RSS 559,513,600 bytes. This is a service-side page/export result, not a parser-internal RSS reduction claim.
- Same-run base vs PR SessionFacts A/B at `be1038a`: report bytes/parity unchanged; median RSS 855,066,624 → 835,276,800 B (-2.3144%); elapsed 21.801958 → 21.547889 s (-1.1653%). This is a measured same-runner A/B, not a universal workload guarantee.
- `eb3f4d1`: added active-export pinning. TTL cleanup, explicit close and LRU cannot unlink/close a report DB while a generator is paused between chunks; new requests are rejected on delete request; final export release performs deferred cleanup. First test assertion incorrectly expected the paged 200 rows, but full export correctly returns all 4,000; corrected in `a014fe4`.
- Current HEAD at handoff start: `a014fe488b7741c0ba3874e4f83321dfb576f004`. Parser CI `46906298847` passed Python 3.10–3.13 tests (182 passed / 2 skipped per matrix after test correction), JS syntax and TShark Golden; Project Integrity `46906298631` passed. 10 MiB and 100 MiB tests passed; final 100 MiB same-run A/B was pending at time of this memo. Read the exact run/jobs/logs before merge; never assume pending means success.

### Current boundaries and remaining P0-B checks

- The temporary SQLite store is process-local and does not store original PCAP/payload. Multi-worker/multi-host is not claimed.
- Server-side paging reduces first-page packet summary transfer and browser rows. It does not make parser/session/reassembly memory bounded.
- The first response still measures 17.58 MB because sessions/correlation evidence also exists; inspect actual component-size breakdown before any evidence reduction.
- 500 MiB remains unsupported.
- PR #15 has not been merged. Do not merge before current-head A/B result and latest CI/Integrity results are all green.

### TCP-RESOURCE-01 successor

Research and full acceptance are now in `docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md`; the reusable protocol-neutral resource-budget workflow is G9 in `docs/21_数通协议工具市场驱动整合方法论.md`. P0-C measures per-flow/global Payload + metadata budgets, active-flow ceilings, sorted-list adversarial insertion, incomplete evidence and offline/live lifecycle. It starts only after P0-B merge.

### Exact handoff sequence

1. Poll Parser CI run `46906298847` final benchmark job `143549594789` and read the full log, especially same-run base-vs-PR A/B.
2. Verify Project Integrity run `46906298631` and exact latest PR SHA.
3. If all gates pass, merge PR #15 using expected exact head SHA; verify merge commit, main CI and PR state.
4. Then start TCP-RESOURCE-01 using the research/roadmap documents. GitHub Issues API is disabled (410), so these repository docs plus PROJECT_STATE are canonical. No WSL required.


## Final current-head verification: a014fe4 (2026-12-02)

Parser CI run `46906298847` completed success on SHA `a014fe488b7741c0ba3874e4f83321dfb576f004`; all four Python versions, JS syntax, TShark Golden and benchmark job passed. Project Integrity run `46906298631` completed success on the same SHA. Benchmark job `143549594789` completed success.

Deterministic 100 MiB PCAP:
- Input 104,857,572 B; SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`; 82,578 packets; 66 TCP sessions.
- Analysis 31.308550 s; 200 initial packet rows; initial response 17,582,894 B; temporary SQLite 136,196,096 B; peak RSS after analysis/export 599,044,096 B.
- Full JSON 97,978,831 B; export 2.694650 s; 1,480 response chunks / max allowed 6,081; 60 s hard gate passed.
- Page offsets 0/200/400/600/800 each returned 200 rows; query times 25.560/8.837/8.160/8.750/7.882 ms; median 8.750 ms.
- Original capture and payload are not persisted; server paging is not parser-internal reassembly memory boundedness; store remains process-local.

Final same-run base-vs-PR on-demand SessionFacts A/B:
- Same deterministic 100 MiB PCAP SHA, 2 repeats per side.
- Baseline median: peak RSS 855,400,448 B; elapsed 29.050024 s; 2,843.07 packets/s; report 97,978,387 B.
- PR median: peak RSS 835,428,352 B; elapsed 28.845249 s; 2,862.88 packets/s; report 97,978,387 B.
- Peak RSS reduction 19,972,096 B (2.3348%); elapsed improved 0.204774 s (0.7049%); report byte delta 0.
- Packet count, session count, TCP packet count, finding counts, non-stream/stream finding counts, report bytes, correlated-flow JSON, stream gap/overlap, packet detail mode, input SHA and report components all parity true. Acceptance flags: all_parity=true, rss_improved=true, elapsed_regression_within_15_percent=true.

This final verification includes the active-export pinning change (`active_exports`/deferred delete) and the corrected test that asserts full export contains all 4,000 rows, not the 200-row page. PR #15 is now ready to merge subject to verifying its exact latest documentation commit checks; it has not yet been merged.

## Final next step

The implementation and benchmark work for TCP-PAGE-01 is accepted on code head a014fe4. Current branch has a further docs/state commit; read exact current PR head and its Parser CI + Project Integrity before merge. If both are green and PR checks match that exact SHA, merge PR #15 with expected_head_sha. Verify main merge commit and main CI. Then begin TCP-RESOURCE-01 from the new competitor-review document.

## Final latest-HEAD verification: cb6fd7a (2026-12-02)

The latest PR documentation/state HEAD `cb6fd7a7c0977b2ecd0ba249618aebba0458e42e` was tested end-to-end:
- Parser CI run `46908537510`: success. Python 3.10/3.11/3.12/3.13 each **182 passed, 2 skipped**; inline browser JS syntax and committed TShark Golden replay passed. The full TCP benchmark job `143557611526` succeeded, including 10 MiB Full vs Diagnostics-only, selected-frame on-demand details, near-limit 100 MiB analysis, 100 MiB paging/export and same-run base-vs-PR A/B.
- Project Integrity run `46908537590`: success on the same HEAD.
- 100 MiB deterministic input SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`; 104,857,572 bytes, 82,578 packets, 66 TCP sessions.
- Analysis elapsed 17.285527 s; first page 200 packet rows; initial response 17,582,894 bytes; SQLite report DB 136,196,096 bytes; peak RSS 599,293,952 bytes.
- Page offsets 0, 200, 400, 600, 800 all returned 200 rows. Query latencies 20.515 / 5.529 / 4.808 / 4.413 / 4.316 ms; median **4.808 ms**.
- Full JSON 97,978,831 bytes exported in **1.529344 s** using **1,480 chunks** (bound 6,081; hard time gate 60 s). JSON closes correctly.
- Same-run base-vs-PR A/B, two repeats each: baseline median RSS 855,308,288 bytes / 16.904024 s / 4,885.12 packets/s; PR median RSS 835,383,296 bytes / 16.944871 s / 4,873.38 packets/s. RSS reduction 19,924,992 bytes (**2.3296%**). Elapsed delta +0.040848 s (**+0.2416%**, within 15% acceptance). Report bytes 97,978,387 on both sides (delta 0). All packet/session/TCP/findings/stream/correlation/detail-mode/input-SHA/report-component parity true; acceptance all_parity=true, rss_improved=true, elapsed_regression_within_15_percent=true.
- Active-export pinning code is included and tests passed: TTL, explicit close and LRU cannot physically remove a report DB while an export holds a reference; pending cleanup runs after the final export releases.

Boundary remains unchanged: 17.58 MB first response (needs future component-size attribution), process-local SQLite, no raw PCAP/payload persistence, no parser-internal memory boundedness claim, no 500 MiB support.

## State sync and merge gate

The research, methodology G9, roadmap, README, state and this handoff are in the PR branch. Current head recorded before this state correction is `cb6fd7a7c0977b2ecd0ba249618aebba0458e42e`. A final status-only sync commit is being written; verify live PR head and both latest workflows after it. If green, merge PR #15 with exact `expected_head_sha` and verify main merge commit/main CI. Then begin TCP-RESOURCE-01.


## PR #15 merged and TCP-RESOURCE-01 started (2026-12-02)

PR #15 merged using expected head `a900704edb7a28da75dce9560c2c2b74154a86da`; merge commit `083e33c1678fea0606ca647902dd8370c590e69d`. Pre-merge Parser CI `46909791604` success (four Python versions; full pipeline including same-run A/B) and Project Integrity `46909791607` success. Main push Parser CI `46911934679` was still running at note time; main push Project Integrity `46911934547` succeeded.

P0-C prep branch `feat/tcp-resource-01-2026-12-02` is created from the exact P0-B head and contains:
- `tools/benchmark_tcp_interval_complexity.py`: fixed-seed workload generator, Full/Diagnostics-only timing, corpus SHA, semantic summary, N-to-2N scaling exponents; no hard threshold.
- `tests/test_tcp_interval_adversarial.py`: reverse-disjoint, sparse-range and overlap-heavy semantic regression.
- competitor research, G10 methodology and PROJECT_STATE handoff.
- A new CI step runs the five patterns in both modes at 1k/2k/4k/8k segments, two repeats.

Next: open PR #16 to main; wait for Python 3.10–3.13, Golden, Project Integrity, current 10/100 MiB pipeline and interval benchmark. Inspect actual scaling logs. If sorted-list movement degrades materially, prototype block-sorted and balanced tree behind exact parity tests; do not add dependencies until A/B. Then implement per-flow/global limits and incomplete evidence. TCP only, no WSL, no 500 MiB.


## PR #16 TCP-RESOURCE-01 opened (2026-12-02)

- PR #15 merged at main commit `083e33c1678fea0606ca647902dd8370c590e69d`.
- PR #16: `https://github.com/yqh-core/netparse-ops-lab/pull/16`, branch `feat/tcp-resource-01-2026-12-02`, head `46f597ffabec95bf5d001872b78a20f8ab2e5e83`.
- Project Integrity run `46912505544` passed; Parser CI `46912505729` running.
- New CI step benchmarks current Full and Diagnostics-only sequence interval functions against ordered/reverse/random/sparse/overlap-heavy inputs at 1k/2k/4k/8k with two repeats.
- New semantic tests preserve reverse-order coverage and out-of-order packet references, sparse gaps, overlap geometry and mode content semantics.
- No production algorithm replacement, no numeric caps and no third-party dependency until the baseline is read.


## PR #16 first interval baseline and high-cardinality follow-up (2026-12-02)

- PR #16 tested head `852edb6eaa59055eb73bcf2e4e4b3b4ff1c02d5c`: Parser CI 46912702952 and Project Integrity 46912703062 success; benchmark job 143572491486 success.
- First 1k/2k/4k/8k baseline (two repeats; five patterns; both modes) max 8k wall times: Full ordered 35.376ms, reverse 43.639ms, random 48.901ms, sparse 44.899ms, overlap 53.745ms; Diagnostics-only 21.212/36.485/35.757/28.419/29.123ms. Adjacent scaling exponent range ~0.55–1.36. This does not yet justify swapping the sorted-list index.
- Latest PR branch extends CI to 16k/32k/64k for reverse-disjoint and random-shuffle, Full + Diagnostics-only, two repeats.
- Architecture correction: analyze_streams is called per connection-generation inside analyze_sessions. The single-capture global resource budget owner must be analyze_sessions and shared with all flows; batch-global budget must be created in analyze_capture_batch and shared across captures. A counter instantiated in analyze_streams is only per-stream. ParsedPacket/session working-set, reassembly, report storage and browser transport are separate memory layers.
- The SACK scoreboard's existing 4096-range overflow warning and suspended inference is a useful degrade-semantics pattern, not a generic budget implementation.

