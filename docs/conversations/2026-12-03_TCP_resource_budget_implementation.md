# TCP-RESOURCE-02 bounded reassembly implementation handoff

Date: 2026-12-03
Repository: yqh-core/netparse-ops-lab
Branch: feat/tcp-resource-02-bounded-reassembly
Base: main at 6addfde987cc97e37ff3fdf5098528748e1f5aa5
Status: implementation committed to branch; PR/CI acceptance pending.

## Latest main and completed work

PR #16 merged at 6addfde. Post-merge Parser CI 47068121887 and Project Integrity 47068121907 both passed. The high-cardinality interval benchmark compares list and optional SortedContainers at 16k/32k/64k; 64k reverse-disjoint favored SortedContainers by about 47–50%, while random shuffle gained only about 3–8%. Keep the built-in list production index; do not add the candidate as a runtime dependency.

## Implementation in this branch

- Added `netparse/resource_budget.py`: per-flow/generation, per-analysis and shared batch-global ledgers.
- `analyze_sessions()` owns one per-analysis budget and passes it through each connection generation.
- `analyze_capture_batch()` creates one shared batch ledger and passes it to each capture analysis; capture index namespaces batch flow keys.
- `analyze_streams()` accounts segments and retained payload; the directional reassembler accounts interval growth and logical OOO bytes.
- On overflow, resource-limit events include scope, dimension, limit, observed attempt, capture index/point, flow generation, direction, first affected packet, sequence range and action.
- Affected stream status is `incomplete_resource_limit`; coverage completeness is false and Full hash scope is explicitly a contiguous prefix before the limit. Session-level `TCP_STREAM_RESOURCE_LIMIT` warning is distinct from packet/network fault findings.
- Header/session findings remain available; no-limit response fields are unchanged.

Initial preview guardrails: per flow 64 MiB retained payload / 16 MiB out-of-order / 20k segments / 20k intervals; per analysis 128 MiB / 64 MiB / 100k / 100k / 10k active flows; batch 192 MiB / 96 MiB / 150k / 150k / 20k active flows. These values are not yet accepted defaults; they must pass the current 100 MiB workflow and be revisited with authorized field-capture distributions.

## Tests added

- Per-flow segment and retained-payload cap, including exact-at then above.
- Per-flow interval growth and out-of-order byte cap.
- Diagnostics-only retains no payload but is bounded by metadata.
- Per-analysis budget shared by multiple flows.
- Batch budget shared by multiple capture points.
- Active-flow admission.

## Mandatory next acceptance

1. Verify exact PR HEAD with Parser CI, Project Integrity/plaintext guard, Python 3.10–3.13, Node syntax and TShark Golden.
2. Run the entire existing 10/100 MiB API benchmark workflow, including selected-frame details, server paging/full export, same-run A/B and no-limit packet/session/findings/stream/correlation parity.
3. Confirm budget overhead stays within the existing performance guard and that default 100 MiB test captures do not become incomplete unexpectedly.
4. Add/fix boundary cases uncovered by CI; read back every changed GitHub file and sync exact runs/SHAs.
5. Merge only the exact green head. Then proceed to TCP-LIFECYCLE-01 (offline EOF, FIN/RST late data, tuple reuse, cancellation/reap, cleanup and soak).

## Boundaries

This only bounds TCP reassembly state. It does not bound ParsedPacket/session-fact working sets, cross-point signature materialization, SQLite report store, HTTP/browser memory, or total worker RSS. No 500 MiB claim. No ZIP/TAR extraction or other protocol work in this package. No WSL.
