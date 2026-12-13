# 2026-12-13 · PR #162 / #165 merges and PR #166 RTCP scope handoff

## Main and active PR
- Main handoff base: `3d814b0671f278ef4f95ffcdebf74846ba7fb790`.
- PR #162 merged `79395634ac3137777eb59465de7e39e307565a3a`; exact and main post-merge Parser CI / Project Integrity all SUCCESS.
- PR #165 merged `3d814b0671f278ef4f95ffcdebf74846ba7fb790`; exact and main post-merge Parser CI / Project Integrity all SUCCESS.
- PR #166 open at branch `feat/rtcp-unknown-types-report-block-provenance-2026-12-13`, exact head `c62e1dc2cee0495ab24da0b62898df40267764e0`. Do not merge until exact-head Parser CI succeeds.
- PR #163/#164/#167 stale or superseded PRs closed unmerged.

## PR #162 / #165 merged functionality
- #162: RTCP reporter side and reported RTP direction use exact negotiated SDP RTCP/RTP endpoint pairs, not reporter IP only.
- #165: RTCP padding P bit only on final individual compound packet; padding count nonzero, in bounds and multiple of four. Single reduced-size RTCP packet remains valid.

## PR #166 scope
- Unknown/assigned-but-unparsed RTCP types in RTCP-mux-safe 192–223 preserve common-header type/length/offset facts and do not break later compound subpackets. Packet-specific bodies remain opaque; no guessed SSRC/body semantics.
- SR/RR report blocks carry index, 24-byte length, UDP payload-relative start/end offsets. Communications includes parent RTCP subpacket offset/length; field tree exposes target SSRC, loss metrics, highest sequence, jitter, LSR and DLSR at exact absolute frame offsets.
- Tests cover unknown type continuation, 31 RR report blocks, offsets, and a cross-PCAPNG Section/interface negative case: SIP/SDP/RTP in `(0,0)`, matching-looking RR in `(1,0)` and `(0,1)` must remain unconfirmed. Service partitions scope and sets cross-scope correlation `not_performed`.
- TCP A/B scope classification is fail-closed. Only exact RTCP-only insertions in shared decoder.py/communications.py are exempted when removing the exact insertion restores baseline line-for-line and parent RTCP context matches. All mixed/unrelated edits remain TCP-sensitive. The 5% non-TCP RSS ceiling and strict TCP RSS gate are unchanged.

## Exact-head CI at handoff
- PR #166 head `c62e1dc2cee0495ab24da0b62898df40267764e0`.
- Project Integrity `49105902221`: SUCCESS.
- Parser CI `49105902249`: IN_PROGRESS.
- Python 3.10/3.11/3.12/3.13: SUCCESS.
- TShark 5.0.0 oracle: IN_PROGRESS.
- 10 MiB full-vs-diagnostics: SUCCESS; inline-vs-on-demand: IN_PROGRESS; 100 MiB, paging/export, A/B, adversarial and high-cardinality: PENDING.
- Cross-scope test wording failure on prior head was only an exact-string mismatch (`not uniquely linked` vs actual `could not be uniquely linked`); fixed in current head.

## Project truth and next steps
- Product v0.3.1 local Preview, not production. KB v1.8.0 / 21 rules / 13 active / 8 planned; active synthetic-only; field-confirmed 0, production-verified 0.
- D1-A authorized field PCAP parity BLOCKED; D1-C production decoder NOT_SELECTED.
- Finish exact-head PR #166 checks; merge only if all are green and verify main post-merge Parser CI / Project Integrity. Then finish remaining B3-3 scope/time/report-block evidence and proceed B3-4 ClockEvidence → B4 REGISTER-to-release → D2.5-A transports → D2.5-B cross-protocol KB.

New-session recovery: read `PROJECT_STATE.json`, this memo, docs/58, docs/63, docs/64, docs/65 and live PR #166/Actions. Trigger phrase: 按 GitHub 的项目计划和工作方法进行推进。