# TCP-LIFECYCLE-01 — offline EOF and TShark timeout implementation

Date: 2026-12-03
Repository: yqh-core/netparse-ops-lab
Branch: feat/tcp-lifecycle-01-offline-capture-boundary
Base: main at e3b5a1fa06c2ee4e82a06976023c6e13a5a4dedf
Status: initial implementation committed; PR and exact-head CI pending.

## Motivation and product correction

The parser already had tests for FIN arriving before earlier sequence-space payload, RST arriving before late payload, FIN capture order vs sequence space, and four-tuple reuse. However, session output did not explicitly distinguish offline PCAP EOF from a FIN/RST close control. This can mislead operators into believing a connection remained open.

The new per-session capture_lifecycle reports:
- capture_mode=offline_file and boundary=input_eof;
- no_close_control_observed, half_close_observed, both_fin_observed, or reset_observed;
- FIN/RST senders and last observed flow packet index/time;
- network_socket_state=not_inferable_from_capture_alone;
- explicit interpretation text. RST takes precedence over FIN status.

No new warning/error finding is added. The UI displays a concise bilingual label in the session card; the report retains full caveat text.

## Competitor calibration

- PcapPlusPlus keeps closed-connection information for a delay so late packets after FIN can still be detected; next docs show a default 5-second delay, cleanup batch default 30, and 0 out-of-order fragment cap means unlimited. This is a live reassembly design, not an offline EOF timer.
- GoPacket provides per-connection and global buffered page caps, but zero means unlimited. It flushes/degrades under pressure. An offline analyzer must mark incomplete evidence rather than imply a complete stream.
- Wireshark separates TCP sequence analysis and TCP stream reassembly; out-of-order reassembly is a further preference. Keep header/sequence diagnostics distinct from byte-stream reconstruction.

Sources: PcapPlusPlus next API docs (https://pcapplusplus.github.io/api-docs/next/struct/pcpp_1_1_tcp_reassembly_configuration.html, https://pcapplusplus.github.io/api-docs/next/_tcp_reassembly_8h.html); GoPacket (https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go); Wireshark (https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html).

## TShark timeout path

- PDML subprocess timeout raises TSharkExecutionTimeout; CLI converts it to a readable usage error.
- A timeout in the secondary TShark version query is non-fatal because the PDML parse completed; version metadata records that lookup timed out.
- Current adapter only guarantees direct child handling from synchronous subprocess.run(timeout=...); no process-group/descendant cancellation is claimed. Implement async cancellation only when an actual owner/caller exists.

## A/B comparator contract

The session JSON gains an additive lifecycle field. The same-run 100MiB A/B tool therefore:
- keeps all prior packet/session/TCP/finding/stream/correlation parity keys;
- excludes aggregate session_json_bytes and the denominator-derived field_tree_share_of_report_ratio from old component equality;
- requires lifecycle status counts to be deterministic and total to equal session count;
- requires report byte delta to equal session JSON byte delta.
The extra bytes remain visible in the A/B result; they are not discarded.

## Tests added

- No FIN/RST observed at EOF remains no_close_control_observed; does not claim a live socket is open.
- One-sided FIN → half_close_observed.
- FIN from both endpoints → both_fin_observed; still does not infer application completion.
- RST takes precedence.
- PDML timeout becomes a domain error.
- Version-query timeout preserves already parsed PDML.
- CLI emits a concise timeout error.
- Existing late data after FIN/RST, capture ordering and tuple reuse tests remain mandatory.

## Acceptance gates

Python 3.10–3.13 full test suite; Node inline JS syntax; TShark Golden; Project Integrity/plaintext guard; 10/100MiB analysis; selected frame; server paging/full export; same-run 100MiB A/B; deterministic interval benchmark. If A/B fails, fix comparator or implementation based on the actual output; do not label an uncompleted run accepted.

## Remaining TCP-LIFECYCLE-01

- deterministic tests for late payload after FIN/RST, tuple reuse and out-of-capture-order FIN are retained;
- if a live-capture caller is introduced later, define idle expiry separately from offline EOF, with bounded cleanup;
- full process-group cancellation, async task cancellation, temp resource lifetime and long-soak are not yet implemented;
- no other protocol until lifecycle accepted.

Boundaries: no WSL, no 500MiB; this PR does not add zip bundles or other protocol parsing. Single-PCAP EOF cannot identify a named firewall/router root cause.
