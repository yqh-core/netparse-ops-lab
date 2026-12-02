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

## Next sequence

- Create PR #15, inspect exact diff, run Actions and fix real failures.
- Measure performance with same-SHA 10/100 MiB; do not claim server-side paging reduces parser peak RSS unless measured.
- After merge, TCP-RESOURCE-01: per-flow/global sequence intervals, out-of-order bytes/segments and active-flow caps; every eviction must emit explicit incomplete evidence.
- Then TCP-LIFECYCLE-01: offline EOF vs live idle/closed-flow grace, FIN/RST late data, 4-tuple reuse, TShark cancel/reap and soak.

500 MiB remains unsupported. Server-side paging does not mean the parser's internal pipeline is fully bounded.
