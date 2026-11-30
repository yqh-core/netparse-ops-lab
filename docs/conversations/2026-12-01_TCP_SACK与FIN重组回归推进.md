# TCP SACK scoreboard 与 RST 迟到包回归推进（2026-12-01）

## 1. 当前主线基线与本分支来源

- 仓库：yqh-core/netparse-ops-lab
- 本轮最新 main HEAD（开始移植时）：`4c22a36566c25dca27dce3a5b3ffcef3d8f06705`
- 本轮工作分支：`feat/tcp-sack-scoreboard-and-rst-oracle-rebased-2026-12-01`
- 基线已包含 PR #2（RFC 5681 base duplicate-ACK）和 PR #3（FIN gap-fill / 4-tuple reuse）的合并成果。
- PR #3：<https://github.com/yqh-core/netparse-ops-lab/pull/3>
- PR #3 merge commit：`19ad1425f11a2e593dc5f1104a669d56596f8f0e`
- PR #3 CI：Parser run `46458772416`，Python 3.10 / 3.11 / 3.12 / 3.13 每个矩阵 **120 passed, 2 skipped**；TShark golden value/position/frame diff 全为 0。Project integrity run `46458772447` 全通过，包含 project-state/JSON 和 plaintext guard。
- 本分支已基于 PR #3 之后的 main 重建，避免旧分支覆盖 main 新加入的 FIN-gap/tuple-reuse 变更。旧分支 `feat/tcp-sack-and-fin-reassembly-oracles-2026-12-01` 不作为后续 PR 源头。

## 2. 本轮主要标准纠偏：RFC 5681 duplicate ACK + SACK

标准依据：
- RFC 5681 Section 2：<https://www.rfc-editor.org/rfc/rfc5681.html#section-2>
- Wireshark TCP Analysis：<https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html>

需要分开记录以下状态：

1. 当前 ACK 是否等于连接中观察到的 greatest cumulative ACK；
2. 当前报文是否为纯 ACK（无 payload，SYN/FIN/RST 关闭）；
3. peer 方向是否仍有未确认 sequence space；
4. 当前通告窗口值是否等于**上一 incoming ACK 的窗口值**；
5. 如果启用了 SACK，当前 ACK 是否带有此前未知的 SACK sequence-space 信息。

特别注意：RFC 的窗口条件比较的是窗口值；它不要求上一 incoming ACK 的 ACK number 必须与当前 ACK 相等。上一 ACK 数值可能因抓包乱序而较低，但其窗口仍是 last-ACK window history。Wireshark 的 GUI analysis 还使用了 next-expected-sequence / last-seen-ACK 等更严格的显示启发式；零窗口场景也可能出现实现口径差异。项目以 RFC 语义作为基础定义，并在 parity 中保留与 Wireshark heuristic 的差异，不要把某一 display field 当作 RFC 的逐字规则。

## 3. 本分支已实现的代码改动

### 3.1 Negotiated SACK alternative

文件：`work/NetParse-Ops-Lab/netparse/sessions.py`

- 只有双方 SYN 都携带 SACK Permitted（Kind 4）时，才使用 SACK block 作为 duplicate-ACK 的可选证据。
- 当前累计 ACK 不前进、peer 方向仍有 outstanding data 时，窗口变化可以由**此前未知的 SACK sequence-space 信息**提供替代证据。
- 重复 SACK block 不被当作新信息；部分扩展只有新覆盖的区间算新信息。
- SACK block 用 TCP 32-bit serial-number arithmetic 映射到相对累计 ACK 的偏移；跨 0 回绕的 block 仍是连续 range。
- 小于当前 cumulative ACK 的 DSACK/history ranges 不作为新的 out-of-order data signal。

### 3.2 ACK state baseline correction

- 所有 ACK-bearing segments 更新 greatest ACK 和 last incoming ACK advertised-window baseline。
- 携带 payload 的 ACK 会更新基线，但自身不会被计为 duplicate ACK。
- duplicate-ACK base 条件只比较当前 ACK 是否等于 greatest ACK，以及当前窗口值是否等于 last incoming ACK 的窗口值；不要求前一个 ACK number 与当前 ACK 相等。
- RFC base rule 没有要求非零窗口；Wireshark GUI 的 non-zero-window heuristics 可能更严格。项目保留并测试 RFC 规则，不能把它写成与 Wireshark 所有显示标记等价。

### 3.3 Persistent, bounded SACK scoreboard

- scoreboard 存储为相对当前 cumulative ACK 的非负 offset intervals。
- ACK advancement 时，将尚未累计确认的区间按 ACK advance 平移，并移除已经被 cumulative ACK 确认的区间；不能简单清空，否则旧 block 会被错误地重复识别为新信息。
- 每方向最多 4,096 个 disjoint ranges。
- 超限后停止使用 SACK 替代路径，输出 `TCP_SACK_SCOREBOARD_LIMIT` finding；直到新的累计 ACK 前进后重新建立 scoreboard。基础窗口不变路径仍可按规则工作。
- 这既防止假阳性，也为极端 SACK-range input 建立内存上限。

## 4. 本分支新增测试

文件：
- `work/NetParse-Ops-Lab/tests/test_tcp_duplicate_ack_rules.py`
- `work/NetParse-Ops-Lab/tests/test_stream_reassembly.py`
- `work/NetParse-Ops-Lab/tools/tcp_finding_parity.py`

静态测试库存（尚未由本分支 CI 验证）：
- duplicate-ACK rules：23 tests
- stream reassembly：19 tests
- finding parity：12 tests

重点覆盖：
- SACK bilateral negotiation gate；
- window change + new SACK information；
- repeated block / partial overlap / 32-bit wrap；
- DSACK/below-cumulative-ACK exclusion；
- SACK scoreboard range cap；
- cumulative ACK advances but old still-unacknowledged SACK block must not be counted again；
- payload-bearing ACK updates last incoming window baseline but is not a duplicate ACK；
- last incoming ACK number is lower due capture reordering but its advertised window is unchanged；
- RFC base duplicate ACK with unchanged zero window and outstanding data；
- PR #3's FIN-overtakes-gap oracle and same-4-tuple generation/RST assertions are preserved on this branch;
- RST arrives before lower-sequence payload is captured later: offline forensic reassembly still preserves the observed payload bytes.

Important scope distinction:
- PR #3 verifies the valid FIN-overtakes-gap case and connection-generation split for tuple reuse.
- This branch adds the RST-before-late-payload offline oracle.
- Neither of these alone proves live connection close-state retention, timeout cleanup, memory reclamation or long-running soak.

## 5. Competitor research and resource-limit conclusions

Current source-level audit in `docs/research/tcp_tool_competitor_audit_2026-11-30.md` Section 10:
- PcapPlusPlus `TcpReassemblyConfiguration`: closed-connection delay default 5s; cleanup batch default 30; `maxOutOfOrderFragments=0` means unlimited out-of-order fragments.
- GoPacket `tcpassembly.Assembler`: per-connection/global buffered-page limits default 0 (unlimited); regular Flush calls are needed to prevent unbounded growth.
- Therefore, exposed configurable limits do not imply safe defaults. NetParse must decide per-flow, global-flow and total-byte limits explicitly, and degrade with visible incomplete/gap evidence instead of silently dropping data.

Sources:
- <https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h>
- <https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/src/TcpReassembly.cpp>
- <https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go>

## 6. GitHub synchronization

This rebased branch contains:
- SACK logic and ACK-state changes in `netparse/sessions.py`;
- duplicate-ACK rule tests;
- RST late-payload test appended to the current mainline stream tests while preserving PR #3's FIN gap-fill test;
- parity output with SACK duplicate reason and blocks;
- updated K3, D22, reusable methodology, competitor audit, control tower, implementation plan, README, state file and this handoff memo.

No production engine change was made. No new feature is marked PRODUCTION_PASS.

## 7. Immediate next actions (strict order)

1. Create PR against main from this rebased branch; check changed-file list to ensure PR #3 files are preserved.
2. Wait for real Actions evidence: Python 3.10–3.13 full pytest, TShark golden replay, project-state/JSON, plaintext guard. Do not claim tests passed until all jobs finish.
3. After CI, rerun the same four authorized field PCAPs from the user's local corpus. Save local report JSON and capture SHA only; do not upload original PCAPs.
4. Attribute the historical 78 duplicate-ACK deltas frame-by-frame using frame/time/SEQ/ACK/window/SACK evidence. Classify as ATTRIBUTED / PARTIALLY_ATTRIBUTED / UNATTRIBUTED; unknown items remain UNATTRIBUTED.
5. Continue live state lifecycle work: RST late packets, FIN/RST delayed close retention, idle expiry, tuple reuse over time, per-flow/global/total-byte limits, explicit degradation, long-running soak.
6. Test TShark cancellation, timeout, child-process kill, temp-file cleanup and failure recovery.
7. Only after semantic correctness, bounded memory, field evidence, licensing and deployment review should the project choose a streaming adapter or production engine.

## 8. Current open-state summary

- mainline PR #2 / PR #3: merged; PR #3 CI green at 120 passed / 2 skipped per Python version.
- Current branch: SACK scoreboard + RST late-payload oracle, rebased on latest main; PR/CI pending.
- Scale POC: 10/100 MiB packet/session count parity only; Python MemoryError at 500 MiB under 6 GB cap.
- Finding baseline: 1,667 connections / 0 hard / 197 soft / 30 blind; 78 duplicate-ACK deltas still need authorized field-PCAP rerun and frame attribution.
- Production parser engine: undecided.
- Live FIN/RST close-state cleanup and resource caps/soak: not yet complete.
- Other protocols: not in scope.


## PR #4 tracking

- PR: <https://github.com/yqh-core/netparse-ops-lab/pull/4>
- Head: `b8da5cce59efa30289100bab98860c2403af4bfa`
- Base: main `4c22a36566c25dca27dce3a5b3ffcef3d8f06705` (after PR #3)
- Status at memo update: OPEN / CI PENDING.
- Static test inventory: duplicate ACK 23, stream reassembly 19, finding parity 12. These are test function counts, not pass counts.


## PR #4 final result

- PR #4: <https://github.com/yqh-core/netparse-ops-lab/pull/4>
- Merge commit: `69bf86e0c1f1e98ff061dfd02206b8a51389e863`
- Parser CI run `46463143178`: Python 3.10–3.13 each 138 passed / 2 skipped; all golden value/position/frame diffs 0.
- Project integrity run `46463143095`: state/JSON validation and plaintext guard passed.
- First attempt had one duplicate-ACK helper failure; fixed by making greatest ACK an explicit predicate argument. The successful matrix proves this fix across all supported Python versions.
- The authorized local field-PCAP rerun and live state/resource lifecycle tests remain open.
