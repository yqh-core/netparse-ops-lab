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
