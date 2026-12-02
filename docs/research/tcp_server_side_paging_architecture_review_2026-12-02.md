# TCP server-side paging and bounded temporary report storage: architecture review (2026-12-02)

## Problem

PR #11/#12 removed the per-frame FieldNode tree from the on-demand list and limited the DOM to 200 rows. PR #13 moved upload ingress to file-backed readers. PR #14 reduced the on-demand PacketSessionFact working set. However, the 100 MiB on-demand API still returned about 80.6 MB of packet summaries; the 200-row pager only sliced DOM after the browser had already received and retained every summary.

P0-B changes the API delivery contract: first response includes at most 200 summaries per capture; search/protocol filters and subsequent pages execute on the server; a complete JSON export is streamed only when requested. The browser keeps the original local File for selected-frame byte slicing.

## Competitor and component evidence

### Arkime

Arkime v3 Sessions API accepts start, length and fields in query requests. Result paging and detail/export are distinct API operations; it does not require the browser to download every session before applying a local page slice.

Sources:
- https://arkime.com/apiv3
- https://arkime.com/learn

NetParse adaptation: expose offset/limit, filtered_count/total_count, stable packet-index ordering and a separate export route. Do not import Arkime's OpenSearch stack.

### TShark / Wireshark

TShark supports selected-field output with -T fields; Wireshark's detailed per-frame tree remains an inspect-on-selection workflow.

Sources:
- https://www.wireshark.org/docs/man-pages/tshark
- https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection

NetParse adaptation: keep the list summary compact and continue using the existing local File.slice() plus stateless packet-detail endpoint for full selected-frame decoding.

### Termshark

Termshark combines filtering, packet lists, selected packet detail and stream workflows using TShark.

Sources:
- https://github.com/gcla/termshark
- https://github.com/gcla/termshark/blob/master/README.md

NetParse adaptation: list search and detailed dissection are separate tasks; do not make the browser reconstruct protocol judgments.

### SQLite versus JSONL

JSONL is append-friendly and easy to stream, but random page access, indexed filters, concurrent reads and TTL cleanup require additional indexes and sidecar bookkeeping. SQLite (Python standard library) provides transactional single-file storage, stable ordered queries, indexes, LIMIT/OFFSET, COUNT and bounded row retrieval without Elasticsearch/OpenSearch or a new pip dependency.

Decision: one temporary SQLite file per analysis, used only for report summaries and metadata, never for original PCAP or payload bytes.

## API contract

- POST /api/analyze and POST /api/analyze-batch create an analysis_id only for packet_detail_mode=on_demand. Each capture returns its first page (max 200) and packet_paging metadata. Inline defaults and CLI behavior remain unchanged.
- GET /api/analysis/{analysis_id}/captures/{capture_index}/packets?offset=&limit=&search=&protocol= returns ordered summaries, total_count, filtered_count, has_next and has_previous. limit is capped at 200.
- GET /api/analysis/{analysis_id}/export streams full JSON, reading packet summaries from SQLite in bounded batches rather than materializing a second full packet-list JSON string.
- DELETE /api/analysis/{analysis_id} allows explicit cleanup when the user replaces a report.
- GET /api/health advertises server-side paging and the configured TTL.

Protocol filtering matches any protocol-stack layer, not a single primary-protocol label. For example, TCP over IPv4 appears in both TCP and IPv4 filters. Search preserves the existing UI's summary, protocol-stack, IP, port and flags fields.

## Data and security boundaries

- SQLite stores only packet summaries, searchable text, protocol-stack tags and report metadata. It does not store the PCAP, payload_bytes or full FieldNode trees.
- Selected-frame detail still comes from the browser's original File slice; the server does not create a raw-capture copy.
- Each analysis DB uses 0600 file permissions and the report directory uses 0700. Analysis IDs are random tokens resolved through the server registry; user-provided filesystem paths are never accepted.
- Idle TTL: 15 minutes. Per-analysis DB cap: 256 MiB. Global temporary store cap: 1 GiB. Maximum active reports: 16. Per-report overflow returns an explicit error. Global pressure evicts least-recently-used reports; their IDs subsequently return 404 rather than silently truncated data.
- The current registry is process-local. Multi-worker/multi-host deployments require sticky routing or a shared report-store service. Report handles are ephemeral and may be lost on process restart. This is a Preview limitation, not a distributed-store claim.
- Full export includes every packet summary and all session/correlation findings. Full selected-frame fields are decoded locally and are not persisted in the server report; the export notes this.

## Implementation and acceptance

Branch: feat/tcp-server-side-paging-2026-12-02. PR #15 is to be created after the current implementation/test/doc batch.

- report_store.py: temporary SQLite store, analysis IDs, TTL, per-analysis/global size caps, page/search/protocol-stack filtering, streamed JSON export and explicit close.
- service.py: optional packet-summary sink; on-demand API can write summaries into the store instead of keeping them in the returned report. Inline path unchanged.
- api.py: initial page, page query, full export and report close routes.
- index.html: fetch current capture/page asynchronously with a request-generation token; selected-frame detail still uses local File.slice(); export uses the server stream endpoint.

Required gates:
1. Python 3.10–3.13 full suite, Node inline JS syntax, TShark Golden where installed, Project Integrity/plaintext guard.
2. Inline versus server-paged on-demand parity for packet summaries, all capture counts, sessions, findings, stream findings and multi-point correlation.
3. Page ordering/offset, 200-row cap, protocol-stack layer filter, search, multiple captures, empty results, over-limit page size, invalid and expired analysis IDs.
4. Stream export decodes as complete JSON and every capture's full packet summaries equal the rows returned by the page API; bounded-row iteration, no second full JSON packet array.
5. TTL, DELETE, per-report size cap, global LRU cap and active report cap; no orphan DB or partial-success response on failure.
6. Same-SHA 10/100 MiB API benchmarks: first-response bytes, page latency, export bytes, peak RSS, wall time, disk usage and complete parity.

## Boundaries and non-claims

Server-side paging limits browser transfer and DOM retention; it does not automatically bound the parser's internal ParsedPacket/session working set. Session/correlation metadata still ships in the initial response; if later measurements show it dominates, split session details into a follow-up endpoint without hiding the key findings operators need. The SQLite store is a single-host/process Preview component, not a replicated report database. Per-flow/global TCP reassembly caps, explicit incomplete evidence, offline/live lifecycle, TShark cancel/reap/soak remain future TCP P0. No 500 MiB support or production-ready claim.


## Latest-head performance correction: streaming chunk granularity and lock scope (2026-12-02)

### Measured failure

PR #15 head `0f110d91d651b73c83da2ca8266a7f9c5f58cde9` passed test matrix and Project Integrity, but the real 100 MiB API benchmark showed 82,578 packet summaries, a 97,978,831-byte full export, 17,582,894-byte initial response with 200 rows, a 136,196,096-byte SQLite DB and 8.959 ms median page query. Peak RSS after analysis was 565,456,896 B (not comparable to a prior same-run A/B). Full export took **320.089316 s**, worse than the earlier OFFSET implementation at 138.667391 s.

### Source-level root cause

The cursor implementation still yielded each packet JSON row as an individual response chunk. Starlette adapts a synchronous streaming iterator through its thread pool; one chunk per row can produce tens of thousands of scheduling hops. The registry-wide lock was also held while the generator yielded data, so slow-client back-pressure could block unrelated report-store operations. Removing OFFSET rescans did not address either problem. CI only printed metrics and did not enforce a latency budget.

### Corrective design (code commit ced9ae5; validation pending)

- Query packets in keyset batches of 1,000 rows using `(capture_index, packet_index)`; fetch each batch under the registry lock, then release the lock before yielding packet bytes.
- Coalesce serializer fragments into a bounded ~64 KiB output buffer, not a single in-memory JSON document.
- Record actual response chunk count.
- Make the 100 MiB benchmark fail if full export exceeds 60 s or chunk count exceeds `ceil(export_bytes / 16 KiB) + 100` (with minimum guard), and fail on incorrect initial/page row counts.
- Add deterministic multi-capture coverage for packet order, complete row counts, UTF-8 and bounded chunk count.

The 60-second threshold is a provisional regression guard for the same GitHub-hosted runner and deterministic corpus. Recalibrate only from repeated same-runner measurements; never silently loosen a failed result.

### Reusable protocol-tool lesson

Streaming has independent dimensions: source read granularity, parser state/object lifetime, DB fetch granularity and HTTP response chunk granularity. A linear DB cursor can still be slow if it yields one tiny HTTP chunk per record. Do not hold a global registry/store lock across a generator yield or client back-pressure. Product-relevant benchmark limits must be failing assertions; a green workflow that merely prints a 320-second export is not a valid product gate.

## Final latest-code performance/lifecycle confirmation (2026-12-02)

The corrected exporter has passed current code verification on `a014fe4`: exact 100 MiB input SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`, 82,578 packets, 97,978,831-byte complete JSON. Export 2.694650 s, 1,480 chunks (limit 6,081), median page query 8.750 ms, each of offsets 0/200/400/600/800 returns 200 rows. The initial response is 17,582,894 B (not just packet rows); SQLite is 136,196,096 B; peak RSS after analysis/export 599,044,096 B. Full same-input report parity is true.

The same-run base-vs-PR A/B (two repeats) measured baseline median RSS 855,400,448 B / 29.050024 s versus PR 835,428,352 B / 28.845249 s; RSS down 2.3348%, elapsed improved 0.7049%, report bytes identical (97,978,387 B); all packet/session/finding/stream/correlation/report components parity true.

The active-export lifecycle pin is included in the tested PR head: explicit close/TTL/LRU defers physical close/unlink while an export holds a reference. After the last export exits, a pending deletion is finalized. The test uses 4,000 rows and verifies full export; it must not be confused with the 200-row initial API page.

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
