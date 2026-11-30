# NetParse Ops Lab — Active Development Worktree

This is the active development workspace based on v0.3.1 Preview. Historical release snapshots under src/ remain unchanged.

## Product goal

Build a straightforward TCP troubleshooting helper and a plain-language knowledge base for common network-operations problems. It should be useful to general operators and support staff, not only protocol specialists.

## User flow

1. Select a symptom in plain language, or upload a PCAP/PCAPNG capture.
2. Show the important TCP behaviour observed in the capture.
3. Explain likely causes and the next practical checks in a few short sentences.
4. Keep packet fields, abbreviations and RFC/IANA references behind expandable details.

## Initial scenarios

Connection failure; slow connection or transfer; repeated retransmissions; RST reset; timeout/no response; zero-window/transfer stall; one-way communication; unexpected close (FIN/RST).

## Scope rules

- Implement only the packet fields and logic needed by these scenarios.
- Keep default UI copy concise and understandable without deep TCP knowledge.
- Treat packet evidence as clues, not automatic root-cause proof.
- Do not pursue exhaustive IANA Option semantics, full TCP conformance, HTTP/TLS deep framing, multi-engine benchmarking or other protocol analyzers unless a real user scenario requires them.
- Existing field schema, registry snapshots and tests remain internal foundations, not user-facing product goals.

## Existing technical status

PCAP/basic PCAPNG parsing, common TCP field decoding, session clues and phase-one stream reassembly already exist. The local demo must not be exposed to untrusted networks without appropriate access control.

See `docs/19_TCP常见问题排查与知识库产品原则.md` and `docs/IMPLEMENTATION_PLAN.md` for the current, deliberately simplified scope.
