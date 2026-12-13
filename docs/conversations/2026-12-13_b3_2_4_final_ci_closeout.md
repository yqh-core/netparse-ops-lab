# B3-2.4 main post-merge CI closeout — 2026-12-13

- Main: `914fef07b77756d60880e51deb606039e5dbff82`
- Parser CI [49065103196](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49065103196): SUCCESS
- Project Integrity [49065103213](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49065103213): SUCCESS
- Python 3.10/3.11/3.12/3.13: SUCCESS
- TShark 5.0.0 oracle: SUCCESS
- TCP 10 MiB full/diagnostics and on-demand details: SUCCESS
- TCP 100 MiB full analysis, paging/export: SUCCESS
- Adversarial interval and high-cardinality reverse/shuffled intervals: SUCCESS
- Main push skipped PR-only same-run base-vs-PR A/B by workflow design. PR #143 and #144 exact-head Parser CI each passed same-run A/B.
- This is automated/synthetic verification only; it does not establish authorized field-PCAP parity, field-confirmed KB or production acceptance.

Next: B3-2.4 RTP Findings evidence audit/stream-stop contract; SDP m-line `port/number-of-ports` parser verification; then B3-3 RTCP reporter/target → B3-4 ClockEvidence → B4 REGISTER-to-release → D2.5-A UDP/TCP/SCTP → D2.5-B KB.
