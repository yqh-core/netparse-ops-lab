# TCP on-demand SessionPacketFact 与 GitHub 远程研发交接（2026-12-02）

## 本轮目标

继续 TCP-SCALE-POC-01，按用户明确要求不使用 WSL。采用 GitHub 原生远程分支/PR 工作流，不在本地 NTFS 写仓库文本。只做 TCP，不启动其他协议，也不扩展未经验证的八个 TCP 场景。

## 恢复的 GitHub 基线

- Repository：`yqh-core/netparse-ops-lab`
- main base：`fb7f55aea693186554fb2b3376d5c7ed27e38d7e`
- Product baseline：`v0.3.1 Preview`
- Active source：`work/NetParse-Ops-Lab`
- PR #11/#12/#13 已合并；PR #13 merge `7dc83690389594c17d48f2bd43d8b01d6b2f5035`
- main 原先无开放 PR/Issue；本轮建立 PR #14

## 代码变化

分支：`feat/tcp-on-demand-session-facts-2026-12-02`

PR #14：<https://github.com/yqh-core/netparse-ops-lab/pull/14>

代码提交：
- `cb26c356257fbf2177e470b214db3abaa7513243` — models.py 新增 PacketSessionFact。
- `e339f30bf79e0d42f63f9271f2c11f4a92079b0f` — sessions.py 接受轻量事实对象；只在有 fields sink 时附加派生 FieldNode。
- `01ec8b9c63811af00f737f198c57f879e3beb898` — service.py 的 on-demand 模式转成 PacketSessionFact，完成 stream analysis 后释放 payload；摘要原位裁剪并复用 TCP/IP/transport dict 与 protocol stack。
- `aa251504c1253957a80bb7d4803811f9c8feaa5f` — 新增回归测试：inline/on-demand session parity、payload 生命周期、轻量对象以及 report dict 引用复用。

实现约束：
1. 只改变 `packet_detail_mode=on_demand`。
2. inline/default 仍保留完整 ParsedPacket 和 FieldNode 输出。
3. full 模式 payload 必须保留到 analyze_streams 完成后才能释放。
4. diagnostics_only 仍不保留 payload。
5. Window Scale 在 TCP metadata 上派生；选中帧 detail endpoint 仍从原始帧重解码。
6. 共享 dict 只在 session analysis 已完成后原位裁剪，避免破坏 ACK/SACK/FIN/RST/stream 多点处理。

## 竞品依据

完整报告：`docs/research/tcp_session_facts_architecture_review_2026-12-02.md`

- Arkime Sessions API：`start` / `length` 与 field-selective query，启发后续 server-side paging。
- TShark：可按所需字段输出；packet summary 与详细字段树是不同消费者。
- GoPacket：ZeroCopy buffer 生命周期明确；NetParse 本轮不复用易失 buffer。
- PcapPlusPlus：per-flow OOO 与 closed-connection cleanup 分开；默认 OOO limit 为 unlimited，后续需显式设限。

这些是产品能力/架构证据，不作为用户需求数量的证明。

## GitHub 远程工作流变更

按用户最新明确指令“不用 WSL”。已新增 D31 决策并更新 docs/22、docs/13、docs/15 与 README：GitHub 原生 API 在服务端创建 blob/tree/commit；代码走短分支 + PR；不直接写 main；Project Integrity/plaintext guard 必须实际通过。没有关闭/绕过企业加密，也没有在 Windows NTFS 写文件。

## 验收状态

- PR #14 已创建；代码/test commits 已推上 branch。
- 本纪要写入时未将未运行/未完成的 Actions 标记为 PASS。
- 必须读取 PR #14 的 Parser CI（Python 3.10–3.13、Node syntax、TShark Golden、benchmark）和 Project Integrity/plaintext guard。
- 必须检查新增 parity 测试；若 benchmark 无改善或回归，分析事实依据、修改或回滚，不得凭对象数量推断 RSS。
- 合并前核对 PR diff、无冲突、branch head；合并后回读 main 和 Actions。

## 下一步唯一主线

1. 读取 PR #14 Actions；修复失败后重跑。
2. 核对相同 SHA 10/100 MiB API 的 peak RSS、elapsed、report bytes、packets/s、session/findings/stream/correlation parity。
3. 通过所有门禁才合并，并更新 PROJECT_STATE/README/CHANGELOG（若无版本发布则不改产品版本）。
4. TCP P0-B 真正 server-side packet paging：analysis ID、cursor、filter、TTL、size/flow/concurrency ceilings、cleanup、multi-point parity 和完整导出。
5. TCP P0-C per-flow/global sequence intervals、OOO bytes/segments、active flows 上限与显式 incomplete evidence。
6. TCP P0-D offline/live lifecycle、FIN/RST late payload、4-tuple reuse、TShark cancel/reap/soak。

500 MiB 不支持；现场 78 duplicate-ACK deltas 的四份授权 PCAP 仍须用户本地数据验证，不上传原始抓包。


## CI-driven parity correction

The first complete packet-summary parity assertion exposed a real alias: decoder sets `packet.transport = packet.tcp`, so these attributes share one metadata dict. The first summary compaction trimmed that dict to TCP keys and then trimmed the same object again to transport keys, deleting TCP seq/ack/flags/window/header_length fields. The first 100 MiB benchmark on that incomplete-output head returned 87,120,602 B and is **invalid/superseded**, not a performance result.

Corrective implementation: make the small transport projection before trimming the shared TCP dictionary; retain the TCP dictionary in place for the TCP response. Test checks the decoder alias and exact packet-summary field parity. Fix commits:
- `b5f49730041dd3af927efa00d3156c1c6bbb7f14` — preserve transport projection before compacting shared TCP metadata.
- `6a0796fe4ebed1705fecdc011a4eb8c7dd9824bc` — regression assertion for alias semantics and full packet summary fields.

Latest head at this documentation point: `6a0796fe4ebed1705fecdc011a4eb8c7dd9824bc`. Parser CI Python 3.10–3.13 and Project Integrity/plaintext guard passed; same-SHA benchmark run 46813716963 is in progress. Use only the benchmark produced by the corrected head. If it is unavailable or parity diverges, keep PR open and do not merge.


## P0-A final same-runner/same-SHA acceptance (2026-12-02)

Latest accepted head: `a6c6806e5d8f0eec5e13146e70c10dcc4f512de4` (before this final documentation sync). Parser CI run `46815221051` completed success: Python 3.10/3.11/3.12/3.13 full suite, inline JS syntax and TShark Golden all passed; benchmark job completed success. Project Integrity run `46815221102` completed success including JSON and transparent-encryption plaintext guard.

A new CI gate checked out the exact PR base `fb7f55aea693186554fb2b3376d5c7ed27e38d7e` and compared base vs PR on the **same GitHub runner**, with the **same generated 100 MiB PCAP SHA256** `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0` (104,857,572 B / 82,578 packets), through the same `analyze_capture_batch_single_capture` API contract, full TCP + `packet_detail_mode=on_demand`, two isolated runs per version with alternating order. Median results:

| Metric | Base main | PR head | Change |
|---|---:|---:|---:|
| Peak RSS | 928,610,304 B | 835,579,904 B | **-93,030,400 B / -10.0182%** |
| Elapsed | 21.702593 s | 21.509763 s | **-0.192830 s / -0.8885%** |
| Throughput | 3,804.99 pps | 3,839.64 pps | +0.91% |
| Report JSON | 97,978,387 B | 97,978,387 B | unchanged |

Parity was true for packet/session/TCP packet counts, total/non-stream/stream findings, correlated-flow JSON bytes, stream gap/overlap metrics, detail mode, same input SHA and every profiled report component. The CI gate's `all_parity`, `rss_improved`, and `elapsed_regression_within_15_percent` were all true.

This establishes a measured ~10.02% peak-RSS reduction for this 100 MiB synthetic corpus and runner, with unchanged report contract and no elapsed regression. It does not generalize to every real capture. TShark was unavailable on the 100 MiB runner; the separately installed small Golden sample passed, but **no 100 MiB TShark parity claim** is made. This is not server-side paging or a complete bounded-memory parser; 500 MiB remains unsupported.

## CI-discovered alias correction (retained as a permanent engineering rule)

Decoder intentionally aliases `packet.transport` and `packet.tcp` to the same dictionary. Strict per-frame summary parity caught that sequential in-place trimming silently removed TCP fields. The final implementation first materializes the small transport projection, then compacts the shared TCP dictionary. A prior 87,120,602 B report produced while fields were missing is invalid and superseded; it is not counted as a performance result. The permanent test now compares every summary field against the inline projection and explicitly tests the alias.
