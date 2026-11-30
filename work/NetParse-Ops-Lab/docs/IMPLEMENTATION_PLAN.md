# TCP Troubleshooting — Current Implementation Plan

Product baseline: v0.3.1 Preview. Current work package: **TCP-OPS-01**. Status: **IN_PROGRESS**.

## Product goal

Build a simple TCP troubleshooting helper plus a plain-language knowledge base for common network-operations problems. The primary users are general network operators and support staff, not protocol specialists.

## User experience

1. Pick a symptom using ordinary wording, or upload a PCAP/PCAPNG capture.
2. See what the capture actually shows.
3. Read a short explanation of likely reasons.
4. Get a few practical next checks.
5. Expand technical evidence only when needed.

Default output sections: **What we observed / Possible reasons / What to check next**. Keep each section short; explain technical terms and avoid unexplained abbreviations.

## Initial scenarios

1. Cannot establish a TCP connection.
2. Connection is established but access/transfer is slow.
3. Repeated retransmissions / possible packet loss.
4. Unexpected RST reset.
5. Timeout / peer does not respond.
6. Transfer stalls / zero window.
7. One-way communication.
8. Unexpected close / FIN versus RST.

## Work order

- Write one short knowledge entry for each initial scenario.
- For each entry, identify only the packet evidence needed to recognize the symptom.
- Connect the existing parser to those checks; add parsing only when required by a scenario.
- Simplify the main UI so non-specialists see a short explanation first and packet details only on expansion.
- Validate every scenario with a small, repeatable capture and check whether a general operator can understand the result.

## Knowledge-entry template

**What you see → What it may mean → What the capture shows → Common causes → What to check next → When the capture is not enough.** Keep each entry short and action-oriented.

## Scope limits

- Existing TCP Field Schema v1.0.0, IANA registry and matrix tests remain internal engineering assets; they are not goals for further expansion by themselves.
- Do not chase full RFC/IANA Option semantics or exhaustive protocol conformance unless a common troubleshooting scenario requires it.
- Do not start a full TCP state machine, HTTP/TLS deep framing, multi-engine benchmarks or DNS/DHCP/SNMP/OSPF/BGP analyzers without a clear user-facing need.
- Do not make a root-cause claim from weak or one-sided evidence. State what is visible, what is only suspected and what additional capture is needed.
- Avoid lengthy technical documents and jargon-heavy default UI copy.

## Acceptance

- A user can choose a common problem without knowing its protocol field name.
- The result clearly states the observed symptom, plausible reasons and concrete next checks.
- Every diagnosis points to understandable packet evidence and explains its limits.
- A non-specialist operator can follow the main result without first reading RFC documents.
- The eight initial scenarios each have a short knowledge entry and a repeatable validation capture.

## Retained foundation and current status

The existing parser already reads PCAP/basic PCAPNG, common TCP fields, session clues and phase-one stream reassembly. The schema, registry and test work already completed is retained; no need to delete it. Continue using only the parts that help the scenarios above.

Local technical baseline previously verified: 99 passed / 1 skipped; compileall passed; the committed 10-frame TShark Golden has zero value, byte-position and frame mismatches. GitHub Actions bootstrap is still blocked before readable steps/logs. These are engineering status notes, not the product's main acceptance criteria.

## Next action

Create the eight concise TCP knowledge entries, beginning with connection failure, slow transfer and repeated retransmissions. Then simplify the main screen and result card around the user's problem rather than protocol fields.