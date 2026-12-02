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
