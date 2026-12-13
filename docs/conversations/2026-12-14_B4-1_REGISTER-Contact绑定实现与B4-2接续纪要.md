# 2026-12-14 B4-1 REGISTER Contact binding merge 与 B4-2 接续纪要

## Live baseline

- Repository: `yqh-core/netparse-ops-lab`
- Main merge SHA: `bcef137bda6123c151a42e566d270cc9ee5ad72e`
- B4-1 PR [#207](https://github.com/yqh-core/netparse-ops-lab/pull/207), merged.
- Exact head: `ce025a45b89913113d85bd68b726995f02bd96c6`
- Exact-head Parser CI `49140414253`: SUCCESS.
- Exact-head Project Integrity `49140414239`: SUCCESS.
- Python 3.10–3.13: each 582 passed / 2 skipped.
- TShark 5.0.0, 10/100 MiB analysis, paging/export, same-run A/B, adversarial interval and high-cardinality reverse/shuffled intervals all passed on exact head.
- Main post-merge Project Integrity `49141195773`: SUCCESS.
- Main post-merge Parser CI `49141195758`: SUCCESS on main merge SHA `bcef137`; Python 3.10–3.13, TShark 5.0.0, 10/100 MiB, paging/export, same-run A/B and adversarial/high-cardinality all passed.
- Product remains v0.3.1 local Preview, not production. KB v1.8.0 / 21 entries (13 active, 8 planned), active rules synthetic-only; field-confirmed=0; production-verified=0; D1-A BLOCKED; D1-C NOT_SELECTED.

## B4-1 delivered

- Reused existing SIP safe-header parser and strict REGISTER transaction association.
- Parsed request Contact list safely across quoted display names and angle-bracket URI commas.
- Request-side requested Contact expiry and response-side Registrar-granted Contact expiry are separate.
- Granted values come only from matching 2xx REGISTER response Contact expires parameters; the global Expires header is recorded separately, never substituted for per-contact grant.
- A 2xx without a Contact list is represented as `contact_list_not_observed`; no grant is inferred from the request.
- Contact URIs remain in-memory keys scoped to one registration group; output carries only opaque refs `contact-001`, etc.
- Wildcard Contact `*` is all-bindings unregister only when it is the sole Contact value and the request has Expires:0. A single Contact expires=0 is a per-binding removal, not global unregister. Mixed wildcard and other Contacts are invalid/ambiguous, not a successful unregister.
- Later successful unregister without a binding list does not reuse a stale earlier grant snapshot.
- Tests cover multiple Contact, quoted display-name comma, requested vs granted expiry, wildcard unregister, single-contact removal, mixed removal+refresh, invalid wildcard combination, response missing Contact list, and privacy.

## B4-1 source interpretation

RFC 3261 §10.2.1.1–10.2.3 and §10.3 distinguish requested expiry from Registrar-selected expiry, state that a 2xx REGISTER returns the current binding list and each Contact has an expires parameter, and restrict Contact:* to a single wildcard Contact with Expires:0. The exact source link and summary are in research §8 and docs/70 §15. The product intentionally does not infer grants from request data or response-global Expires.

## B4-2 next: per-Dialog call and release lifecycle

Consume existing `sip.transactions[]`, `calls.groups[].dialogs[]`, SDP/effective media facts and A4 `iter_transport_finding_records`; do not rewrite SIP parsing.

Stages:
- INVITE / 100 / 180 / 183.
- PRACK only when 100rel evidence supports exact provisional response correlation.
- INVITE 2xx / ACK.
- CANCEL's own transaction separately from INVITE 487.
- BYE / matching 2xx per Dialog, with release pending when response isn't observed in the capture.
- Multiple To-tag Dialog forks remain separate; release of one fork cannot close established siblings.
- re-INVITE / UPDATE by exact CSeq method, transaction and Dialog; glare/491 isn't initial INVITE failure.

Record transaction/dialog refs, request/response frames, source evidence, capture/Section/interface scope, completeness and correlation quality. Use OBSERVED/DERIVED/CANDIDATE/INCOMPLETE/NOT_OBSERVED_IN_CAPTURE/UNKNOWN. Do not auto-link different Calls based on Call-ID alone, IP or time. Do not claim remote failure when the corresponding response is simply not in the capture.

Tests: INVITE no response; provisional only; 183/100rel PRACK matched/missing/mismatch; 2xx no ACK; CANCEL 200 vs INVITE 487; BYE no 2xx, BYE 2xx, duplicate BYE; two forked Dialogs with one released; re-INVITE/UPDATE/491; reordered/incomplete observation; multiple PCAPNG interfaces; TCP multi-message framing; UDP boundaries; malformed/truncated capture.

## New session restore

1. Read `PROJECT_STATE.json` and this handoff.
2. Read docs/70 §15, docs/72 §10, docs/28, and research §8.
3. Verify main HEAD and Parser CI `49141195758` terminal state.
4. Start B4-2 only after both post-merge main gates are SUCCESS.
5. Keep B4-2 per-Dialog scope separate from B4-3 SDP/media and B4-4 cross-phase identity; update GitHub at each finished slice.
