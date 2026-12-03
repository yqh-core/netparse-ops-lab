# TCP 流状态资源治理与竞品架构复核（2026-12-02）

状态：**TCP-PAGE-01 已合并；TCP-RESOURCE-01 对抗基准已在 PR #16 精确 HEAD 验收；资源预算实现仍待推进。** 本文区分已验证事实、合成基准和待实施设计，不把资源默认值或生产能力写成既成事实。

## 1. 当前实现盘点：哪些限制是真的，哪些只是展示限制

以当前 PR #15 分支为准，主要代码边界如下：

| 层 | 当前实现/边界 | 解释 |
|---|---|---|
| 上传入口 | 单文件 100 MiB、单文件 100,000 packets；批量 8 files、总 200 MiB、总 150,000 packets | 入口粗粒度保护；不是每条 TCP 流的重组预算 |
| TCP 完整重组 | `stream.py` 保留段 Payload、accepted interval byte slices、packet indexes、ordered runs、gap/overlap evidence | Full 模式的对象数量/字节随每流观测规模增长 |
| TCP diagnostics-only | 不持有/比较 Payload bytes，但仍积累 segment metadata、intervals、out-of-order indexes、ordered segments 和 gaps | 省去 Payload 字节不等于状态内存有界 |
| TCP 展示输出 | `MAX_PREVIEW_BYTES=1024`、`MAX_GAP_REPORT=20`、`MAX_OVERLAP_REPORT=50` | 只约束 preview/findings 输出条数；不会限制 accepted intervals、segments 或内部 maps |
| Session 分组 | `sessions.py::analyze_sessions` 先按 flow 收集 packet facts，再拆 connection generations | 总 packet cap 是粗上限；未见 per-flow/global session-state budget |
| 多点关联 | `service.py::analyze_capture_batch` 构造每包 signatures，再展开 segment visibility | 完整 segment 可见性可能占用较大 report JSON；需要字段级体积剖析，不应先行裁剪 |
| 报告存储 | P0-B 临时 SQLite；process-local；有 per-analysis/global disk quotas、active report count、TTL | 解决报告摘要与浏览器传输生命周期，不解决 parser/reassembly working set |
| 浏览器首屏 | packet summary server-side page，selected frame 仍由原始本地 File.slice() 按需解码 | 限制首屏 packet rows；其它 session/correlation 证据仍需量测 |

**纠偏**：不能用预览条数、报文页大小、PCAP 字节数或 SQLite 磁盘上限代替流重组状态上限。也不能把 server-side paging 说成 parser 内部 RSS 已经受控。

### 1.1 当前区间算法的复杂度风险

`stream.py` 中使用 `bisect` 寻找插入位置，但 `accepted` / `starts` 仍是 Python list。二分查找是 O(log n)，但在 list 头部/中间插入仍需移动后续引用，单次插入可达 O(n)。大量逆序、互不重叠片段可能产生 O(n²) 总移动成本。正常顺序抓包不一定触发。

这是一项有源码依据的待测风险，不等于已证明线上会出现性能故障。下一阶段必须添加 reverse-order/disjoint 和 overlap-heavy 对抗 PCAP，测量随 segment count 增长的时间曲线，再决定保留 list、采用平衡树/区间树，或分块有序结构。不得只因为 SortedContainers 提供 B-tree-like sublists 就直接引入新依赖。

### 1.2 Session/correlation working set 风险

`analyze_sessions()` 按 flow 聚合完整 PacketSessionFact 列表。每个会话生成 `packet_signatures`；多点关联阶段再建 signature maps、occurrences 和 `segment_visibility`，on-demand 模式只在完成匹配后移除部分临时 signatures。应分别量测：
- SessionFacts 临时对象峰值；
- 每条 TCP 流与全局 stream interval / segment metadata；
- 每条 capture 的 packet summary；
- 多点 correlation 的 signature/visibility；
- 最终 report JSON 首次响应体积。
不要在未经 parity 验证前减少 segment visibility，因为它承担“某报文在哪个观察点可见/缺失”的现场定位证据。

## 2. 成熟项目做法及适用边界

| 项目 | 已观察到的设计 | 可借鉴点 | 不照搬的地方 |
|---|---|---|---|
| Linux TCP input | Out-of-order queue 使用 red-black tree 组织；接收内存受 socket 与全局 `tcp_mem` pressure accounting 约束；内存压力下存在 prune/drop 路径 | 适合大量乱序片段的数据结构；per-socket + global 两级预算；压力路径必须显式 | Linux 是在线收包栈，丢包后 TCP 可请求重传；离线 PCAP 分析不能静默丢弃后仍宣称字节流完整 |
| GoPacket tcpassembly | 提供 per-connection 与 global buffered-page limits；超限时有 flush/degrade 路径；0 表示 unlimited；缓存高水位可能保留 | 每流与全局限额分开；明确配置调用方责任 | 不能复制 unlimited 默认；flush/degrade 必须映射为 NetParse 的 incomplete evidence |
| PcapPlusPlus TcpReassembly | 提供 per-flow out-of-order fragment cap、closed connection delay、每轮 cleanup 数量等独立配置；0 值可能代表不限 | 把 OOO 片段预算、closed retention、cleanup batch 拆开 | 不能把“关闭即清理”简化成 FIN 立即释放；历史 FIN 后迟到数据案例需要回归 |
| Wireshark | 区分 TCP 序列分析和上层 dissector 所需的 TCP stream reassembly；乱序重组有独立偏好 | 基础 TCP 故障诊断与完整 byte-stream 重组按需分层 | NetParse 目前 full 是默认且 UI 消费 stream_analysis；切默认模式前必须审计 API/CLI/UI 合同 |
| Arkime | Session 搜索、服务端过滤/分页、再从会话下钻至原始 PCAP | 大结果集先检索再下钻 | 不照搬其 OpenSearch 多节点部署复杂度；当前 NetParse SQLite store 是 process-local |

参考：
- Linux `tcp_input.c`：https://github.com/torvalds/linux/blob/master/net/ipv4/tcp_input.c
- Linux TCP sysctl/global memory controls：https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html
- GoPacket：https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go
- PcapPlusPlus：https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h
- PcapPlusPlus implementation：https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/src/TcpReassembly.cpp
- Wireshark：https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html
- Arkime：https://arkime.com/
- SortedContainers trade-offs (candidate only, not selected)：https://github.com/grantjenks/python-sortedcontainers/blob/master/docs/performance-scale.rst
- Project’s prior source/issue evidence: `docs/research/tcp_tool_competitor_audit_2026-11-30.md`.

### 2.1 关键设计结论

1. 分开约束每条流与整个分析任务；只设 per-flow cap 会让大量小流绕开总预算，只设 global cap 则允许单一异常流吃掉全部预算。
2. 分开约束 Payload bytes、OOO pending bytes、segment count、interval count、active flows、closed-flow retention 和 cleanup work；这些维度彼此不能替代。
3. Full 与 diagnostics-only 都需要有界 metadata。Diagnostics-only 不应保留 payload bytes，但仍须为区间/事件对象设限。
4. Offline PCAP EOF 和未来 live capture 的 idle timeout 是不同语义。离线 EOF 应报告观测终点并最终标记 gap/incomplete；live 才需要 idle grace/periodic expiry。
5. 超限时可降级的是完整 byte-stream 内容，不是 TCP header/session findings。必须保留已有的 header-level evidence，并报告缺失区间、被影响的方向/flow generation 和 packet indexes。
6. 任何 limit hit 都要让下游知道 `stream_analysis.status` 不再是 complete；不允许继续输出看似完整的 SHA、coverage ratio 或 reconstructed data。

## 3. TCP-RESOURCE-01 目标设计（尚未实现）

### 3.1 预算矩阵

| 预算 | 作用域 | Full mode | Diagnostics-only | 超限语义 |
|---|---|---|---|---|
| Retained payload bytes | per direction / flow | 有 | 不保留 payload | stream reconstruction incomplete |
| Pending out-of-order bytes | per flow + global | 有 | 以 sequence ranges/metadata 计量 | OOO evidence truncated/degraded |
| Segment/fragment count | per flow + global | 有 | 有 | 保留 packet refs，停止追加无限 metadata |
| Disjoint interval count | per direction + global | 有 | 有 | 区间分析 incomplete，标明首次触发阈值的帧 |
| Active flow count | analysis global | 有 | 有 | 受控退化/拒绝新 flow，既有 flows 不可伪装完整 |
| Closed-flow retention | generation/lifecycle | 离线 final flush；未来 live grace | 同样 | FIN/RST 后迟到数据保持可归档状态 |
| Cleanup batch/work | analysis/live worker | 有 | 有 | 每轮清理工作有界，剩余工作可继续调度 |

**默认数值不在研究阶段猜定**。先测目标 PCAP corpus 的真实分布和 adversarial 曲线，评估内存/证据/CPU 的 trade-off，再决定默认值和高级配置可见性。

### 3.2 Machine-readable incomplete evidence

建议在每个受影响方向上新增统一状态，不直接把内部异常转成 UI 根因：

```json
{
  "status": "incomplete_resource_limit",
  "reconstruction_complete": false,
  "payload_content_status": "partial",
  "limit_events": [{
    "dimension": "per_flow_interval_count",
    "limit": 0,
    "observed": 0,
    "flow_key": "…",
    "direction": "…",
    "connection_generation": 1,
    "first_affected_packet": 0,
    "affected_packet_indices": [],
    "affected_sequence_range": null,
    "action": "stopped_retaining_new_intervals"
  }],
  "hash_scope": "contiguous_prefix",
  "coverage_is_complete": false
}
```

以上为字段形状示意，数值与枚举须在实现 ADR 中冻结。状态至少要区分 `complete`、`not_requested`、`incomplete_gap`、`incomplete_resource_limit`、`incomplete_ambiguous_sequence`。已有 `stream_sha256` 目前是 contiguous prefix 的 SHA，不得把它对外解释成整条 TCP 字节流哈希；限额触发后必须标注 hash scope 和 incomplete state。

### 3.3 对抗测试语料

- **Reverse disjoint**：先到高序号、再以逆序插入大量彼此不重叠 segment，重点测 list insertion 复杂度。
- **Random shuffle**：同一组互不重叠片段随机排列，固定 seed，多轮重复。
- **Overlap-heavy**：部分重叠、完全重复、字节冲突，验证 first-captured-byte 语义及 conflict evidence。
- **One hot flow**：单一大流、长连接、多段乱序，触发 per-flow 预算。
- **Many small flows**：大量短流，触发 global active-flow/metadata 预算。
- **Large gap / sparse ranges**：大量不连续小区间，触发 interval count，而 payload bytes 很少。
- **Mixed pressure**：大流与大量小流交错，验证 global + per-flow 同时有效。
- **Lifecycle**：FIN 先于后续低序号 payload、RST 先到、迟到数据、EOF finalization、idle/closed-flow grace、四元组重用。
- **Slow consumer / active export**：导出期间 TTL 到期、显式关闭、LRU/global quota 触发，验证 pinned export 完整输出、结束后回收。

### 3.4 验收门禁

1. 每个限额 below / exactly-at / above 的确定性边界测试。
2. limit 未触发的既有合成与 Golden corpus：packet/session/findings/stream-gap/overlap/hash scope/multi-point correlation parity。
3. 每条 resource limit 都产生精确 machine-readable incomplete event 和 packet/sequence evidence；不能静默 drop，也不能把 incomplete 当 complete。
4. Full 与 diagnostics-only 都有每流/全局资源曲线；分别报告 payload bytes、segment count、interval count、active flow count、peak RSS。
5. adversarial benchmark 报告 N、2N、4N 的 wall-time 增长，不能只测顺序流量或只测一次大文件。
6. 报告 API 首屏字节、selected detail、page latency、full export 和 SQLite bytes 分开测量；server-side paging 不作为 reassembly memory pass。
7. 验证 FIN/RST/tuple reuse 和离线 EOF 语义；未来 live capture timeout 不得反向改变离线 PCAP 结果。
8. Python 3.10–3.13、Node inline JS、TShark Golden（可用时）、Project Integrity/plaintext guard 全部通过。
9. 性能和 RSS 采用同 SHA、同 PCAP、同 runner、至少两次 A/B；报告 median 和差异。没有可比 base 时只说单次观察。
10. 不支持 500 MiB，除非另有完整 file-backed parsing/session/report working-set POC 和实测验收。

## 4. 当前阻塞/顺序

- 第一优先：完成并合并 TCP-PAGE-01 / PR #15（真正服务端分页、full export、active export lifetime pinning）。
- 第二优先：TCP-RESOURCE-01（per-flow/global state budget、interval complexity 和显式 incomplete evidence）。
- 第三优先：TCP-LIFECYCLE-01（offline/live 分离、FIN/RST late payload、tuple reuse、TShark subprocess cancel/reap、long soak）。
- 不在这些门禁完成前新增 TCP 场景或引入下一协议。

## 5. 可复用经验

`docs/21_数通协议工具市场驱动整合方法论.md` G9 将本次教训提炼为跨协议方法：先划分资源生命周期，再竞品源码对照、固定样本做 adversarial workload、明确预算/不完整语义、性能 parity 门禁，最后才实施。每个新协议只复用方法，不复制 TCP schema。


## Final current-head verification: a014fe4 (2026-12-02)

Parser CI run `46906298847` completed success on SHA `a014fe488b7741c0ba3874e4f83321dfb576f004`; all four Python versions, JS syntax, TShark Golden and benchmark job passed. Project Integrity run `46906298631` completed success on the same SHA. Benchmark job `143549594789` completed success.

Deterministic 100 MiB PCAP:
- Input 104,857,572 B; SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`; 82,578 packets; 66 TCP sessions.
- Analysis 31.308550 s; 200 initial packet rows; initial response 17,582,894 B; temporary SQLite 136,196,096 B; peak RSS after analysis/export 599,044,096 B.
- Full JSON 97,978,831 B; export 2.694650 s; 1,480 response chunks / max allowed 6,081; 60 s hard gate passed.
- Page offsets 0/200/400/600/800 each returned 200 rows; query times 25.560/8.837/8.160/8.750/7.882 ms; median 8.750 ms.
- Original capture and payload are not persisted; server paging is not parser-internal reassembly memory boundedness; store remains process-local.

Final same-run base-vs-PR on-demand SessionFacts A/B:
- Same deterministic 100 MiB PCAP SHA, 2 repeats per side.
- Baseline median: peak RSS 855,400,448 B; elapsed 29.050024 s; 2,843.07 packets/s; report 97,978,387 B.
- PR median: peak RSS 835,428,352 B; elapsed 28.845249 s; 2,862.88 packets/s; report 97,978,387 B.
- Peak RSS reduction 19,972,096 B (2.3348%); elapsed improved 0.204774 s (0.7049%); report byte delta 0.
- Packet count, session count, TCP packet count, finding counts, non-stream/stream finding counts, report bytes, correlated-flow JSON, stream gap/overlap, packet detail mode, input SHA and report components all parity true. Acceptance flags: all_parity=true, rss_improved=true, elapsed_regression_within_15_percent=true.

This final verification includes the active-export pinning change (`active_exports`/deferred delete) and the corrected test that asserts full export contains all 4,000 rows, not the 200-row page. PR #15 is now ready to merge subject to verifying its exact latest documentation commit checks; it has not yet been merged.

### Additional P0-C data-model warning

The current packet page size controls only packet-summary rows. The first JSON response remains 17,582,894 B for 200 packet summaries, which indicates other report components (notably session and correlated-flow visibility) need component-level byte attribution before any pruning. Do not remove visibility records merely to reduce response bytes; first establish which cross-point packet evidence is required and add parity tests.

## Final latest-HEAD verification: cb6fd7a (2026-12-02)

The latest PR documentation/state HEAD `cb6fd7a7c0977b2ecd0ba249618aebba0458e42e` was tested end-to-end:
- Parser CI run `46908537510`: success. Python 3.10/3.11/3.12/3.13 each **182 passed, 2 skipped**; inline browser JS syntax and committed TShark Golden replay passed. The full TCP benchmark job `143557611526` succeeded, including 10 MiB Full vs Diagnostics-only, selected-frame on-demand details, near-limit 100 MiB analysis, 100 MiB paging/export and same-run base-vs-PR A/B.
- Project Integrity run `46908537590`: success on the same HEAD.
- 100 MiB deterministic input SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`; 104,857,572 bytes, 82,578 packets, 66 TCP sessions.
- Analysis elapsed 17.285527 s; first page 200 packet rows; initial response 17,582,894 bytes; SQLite report DB 136,196,096 bytes; peak RSS 599,293,952 bytes.
- Page offsets 0, 200, 400, 600, 800 all returned 200 rows. Query latencies 20.515 / 5.529 / 4.808 / 4.413 / 4.316 ms; median **4.808 ms**.
- Full JSON 97,978,831 bytes exported in **1.529344 s** using **1,480 chunks** (bound 6,081; hard time gate 60 s). JSON closes correctly.
- Same-run base-vs-PR A/B, two repeats each: baseline median RSS 855,308,288 bytes / 16.904024 s / 4,885.12 packets/s; PR median RSS 835,383,296 bytes / 16.944871 s / 4,873.38 packets/s. RSS reduction 19,924,992 bytes (**2.3296%**). Elapsed delta +0.040848 s (**+0.2416%**, within 15% acceptance). Report bytes 97,978,387 on both sides (delta 0). All packet/session/TCP/findings/stream/correlation/detail-mode/input-SHA/report-component parity true; acceptance all_parity=true, rss_improved=true, elapsed_regression_within_15_percent=true.
- Active-export pinning code is included and tests passed: TTL, explicit close and LRU cannot physically remove a report DB while an export holds a reference; pending cleanup runs after the final export releases.

Boundary remains unchanged: 17.58 MB first response (needs future component-size attribution), process-local SQLite, no raw PCAP/payload persistence, no parser-internal memory boundedness claim, no 500 MiB support.


## 6. Executable adversarial interval baseline (TCP-RESOURCE-01)

The deterministic harness `work/NetParse-Ops-Lab/tools/benchmark_tcp_interval_complexity.py` measures current Full and Diagnostics-only production functions. It reports median wall time, semantic summaries, corpus hashes and N-to-2N scaling exponents for ordered, reverse-disjoint, fixed-seed shuffled, sparse-range and overlap-heavy traffic.

It deliberately defines **no hard latency threshold** and changes no production data structure. RSS is process high-water and cumulative across cases, not a per-case comparison. After P0-B merge, run:
```bash
python tools/benchmark_tcp_interval_complexity.py --sizes 1000 2000 4000 8000 16000 --repeats 3 --output artifacts/tcp-interval-complexity/baseline.json
```
The matching `tests/test_tcp_interval_adversarial.py` freezes reverse-order, sparse-gap and overlap/first-captured-byte semantics. Do not infer production O(n²) failure from source alone; compare the current list index with block-sorted and balanced-tree candidates only after same-runner evidence.

## 7. First adversarial baseline results (PR #16, 2026-12-02)

Latest tested PR #16 head at this measurement: `852edb6eaa59055eb73bcf2e4e4b3b4ff1c02d5c`; Parser CI `46912702952` completed success, including the benchmark job `143572491486`. Project Integrity `46912703062` passed.

The first benchmark used two repeats at N=1,000/2,000/4,000/8,000, all five patterns, Full and Diagnostics-only. Median wall time at N=8,000:

| Pattern | Full | Diagnostics-only |
|---|---:|---:|
| Ordered | 35.376 ms | 21.212 ms |
| Reverse-disjoint | 43.639 ms | 36.485 ms |
| Fixed-seed random shuffle | 48.901 ms | 35.757 ms |
| Sparse ranges | 44.899 ms | 28.419 ms |
| Overlap-heavy | 53.745 ms | 29.123 ms |

Across adjacent N→2N steps, observed time exponents ranged approximately 0.55–1.36. The reverse/random inputs were slower than ordered input, but the tested range did **not** demonstrate a clear quadratic wall-time curve or a user-visible bottleneck: the slowest 8k case was ~49 ms for random Full and ~54 ms for overlap-heavy Full. This is a small synthetic CPU benchmark, not a 100k-flow/real-capture conclusion. Do not replace the production index or introduce a third-party sorted-container dependency on this evidence alone.

### 7.1 Higher-cardinality confirmation now added

The same CI job now runs a targeted second pass at N=16k/32k/64k for reverse-disjoint and fixed-seed random-shuffle, both Full and Diagnostics-only, two repeats. This isolates the patterns most likely to exercise list insertion movement and avoids multiplying the full five-pattern matrix at larger sizes. The benchmark still has no hard time threshold; inspect memory/time/semantic summaries and CI duration before deciding whether a tree/block index prototype is justified.

### 7.2 Resource-budget ownership correction

Current code confirms `analyze_streams()` is called inside `analyze_sessions()` for each connection generation. A counter created only inside `analyze_streams()` would therefore be a per-flow/per-generation limit, not an analysis-global limit. Correct ownership model for the future budget:
- `analyze_sessions()` creates one analysis-scope budget for a single capture/session analysis and passes it into every `analyze_streams()` / direction call.
- `analyze_capture_batch()` creates one shared budget for the whole multi-point analysis and passes it into each per-capture analysis. If product policy instead chooses independent per-capture budgets, label them as such; never call them global to the batch.
- Per-direction/per-generation counters stay local to the stream; shared analysis counters aggregate Full and Diagnostics-only metadata across every flow. A global budget must not be recreated for each flow.
- Keep input/ParsedPacket working-set, reassembly state, report-store disk and browser transport as separate budgets. Adding a reassembly budget does not bound the earlier ParsedPacket list.
- Reuse the established SACK scoreboard overflow pattern as a semantic reference: limit hit emits a warning and suspends the affected inference rather than silently claiming complete evidence. Do not couple the new generic budget implementation to the SACK-specific scoreboard.

Future implementation must preserve the difference between per-flow cap, per-analysis cap and per-batch cap in machine-readable limit events and documentation.

## 7.3 Exact latest-head high-cardinality benchmark and decision (2026-12-03)

Evidence: exact PR #16 HEAD e4428ef5e02203d73f7ff8cab2cf37ebb70941e8; Parser CI 46918217624; Project Integrity 46918217684; benchmark job 143592410968. The 16k/32k/64k high-cardinality stage completed successfully with two repeats per case.

| Pattern / mode | List 16k / 32k / 64k (s) | SortedContainers 16k / 32k / 64k (s) |
|---|---:|---:|
| Reverse-disjoint / Full | 0.127806 / 0.343306 / 1.022590 | 0.114281 / 0.244251 / 0.538433 |
| Reverse-disjoint / Diagnostics-only | 0.104931 / 0.314484 / 0.937397 | 0.094365 / 0.215518 / 0.471597 |
| Random shuffle / Full | 0.132481 / 0.355593 / 0.978977 | 0.154145 / 0.376925 / 0.905060 |
| Random shuffle / Diagnostics-only | 0.108277 / 0.290376 / 0.801037 | 0.119976 / 0.311313 / 0.774289 |

At 64k, SortedContainers reduces reverse-disjoint elapsed time by approximately 47.3% in Full and 49.7% in Diagnostics-only. Random-shuffle improvement is only approximately 7.5% and 3.3%; at 16k and 32k it is slower for random shuffle. List N-to-2N observed exponents for reverse/random are approximately 1.43–1.58; candidate values approximately 1.10–1.31. The first 1k–8k five-pattern pass remained below ~54 ms at 8k.

**Decision:** retain the built-in list index as production default and do not introduce SortedContainers as a runtime dependency. The candidate helps a narrow reverse-disjoint stress pattern but offers little gain on randomized arrivals; evidence is synthetic, single-flow and runner-specific. Revisit only with authorized field-capture distributions, mixed-flow benchmarks and same-runner end-to-end API A/B. No production parser behavior changed in PR #16.

**Measurement boundary:** workflow RSS is process high-water and cumulative across cases, not a per-case RSS delta. This run establishes elapsed-time observations and semantic benchmark completion, not quantified memory improvement or production capacity.

## 7.4 Rechecked mature-tool resource and lifecycle contracts (2026-12-03)

- **GoPacket tcpassembly:** current upstream AssemblerOptions exposes MaxBufferedPagesPerConnection and MaxBufferedPagesTotal. On limit hit, the assembler degrades/flushes queued data. The documented defaults are zero (unlimited), and the package warns that memory can grow without regular Flush* calls. Reuse the two-scope accounting and explicit degradation contract, but do not copy unlimited defaults or treat forced flush as complete offline stream evidence. Sources: https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go and https://pkg.go.dev/github.com/gopacket/gopacket/tcpassembly.
- **PcapPlusPlus TcpReassembly:** maxOutOfOrderFragments is per-flow; zero means unlimited. closedConnectionDelay deliberately retains closed-connection metadata so packets after FIN can still be detected; maxNumToClean bounds cleanup work per purge. Reuse separate OOO, closed-flow-retention and cleanup-work dimensions, but preserve offline PCAP EOF as a final observation boundary. Sources: https://pcapplusplus.github.io/api-docs/next/structpcpp_1_1_tcp_reassembly_configuration.html, https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h and https://pcapplusplus.github.io/api-docs/next/_tcp_reassembly_8h.html.

**Cross-project correction:** upstream controls are useful, but some ship unlimited defaults or degrade by flushing. The offline investigator must never treat forced partial data as complete. Defaults must come from bounded capture distributions and explicit user-visible trade-offs.

## 8. TCP-RESOURCE-02 bounded reassembly implementation (2026-12-03)

### 8.1 Ownership and budget dimensions

The first implementation is isolated in `work/NetParse-Ops-Lab/netparse/resource_budget.py` and is passed through the existing orchestration boundary:

- `analyze_sessions()` owns one analysis ledger for all connection generations in a single capture.
- `analyze_capture_batch()` owns one batch ledger and passes the same object into every capture analysis. Capture index prefixes flow keys so identical 4-tuples at different observation points do not collapse into one flow.
- `analyze_streams()` receives the budget set for the current connection generation. It does not create a new analysis-global counter.
- Per-flow/generation limits and per-analysis/batch limits are checked atomically before a segment or interval is committed.

The first guardrail values in code (bytes are exact bytes):

| Scope | Retained payload bytes | Out-of-order bytes | Segments | Intervals | Active flows |
|---|---:|---:|---:|---:|---:|
| Per flow/generation | 67,108,864 | 16,777,216 | 20,000 | 20,000 | — |
| Per capture analysis | 134,217,728 | 67,108,864 | 100,000 | 100,000 | 10,000 |
| Multi-capture batch | 201,326,592 | 100,663,296 | 150,000 | 150,000 | 20,000 |

**Default-value caveat:** these are initial preview safety envelopes anchored to the currently admitted 100 MiB/file, 200 MiB/batch, 100k/150k packet ceilings. They are not asserted to be statistically optimal for field traffic. CI's deterministic 100 MiB workload, authorized operator captures and future mixed-flow/long-soak evidence must be used to recalibrate them. If a supported ordinary workload hits a cap, revise the envelope with recorded evidence rather than silently relaxing it.

Full mode charges retained payload bytes. Diagnostics-only charges zero retained payload bytes because it intentionally retains no payload, but still charges segments, intervals and logical out-of-order sequence bytes. Segment and interval counts are different dimensions: one packet can create multiple newly retained disjoint slices.

### 8.2 Limit-hit semantics and report contract

The first rejected mutation creates a machine-readable event containing:

- scope (`per_flow`, `analysis`, or `batch`) and dimension;
- limit and attempted observed total;
- capture index and user-supplied capture point;
- connection generation and direction (or `both` for flow-wide admission/segment limits);
- first affected packet and affected sequence range, where available;
- action taken (stop retaining a new flow, segment or interval).

The affected stream direction is marked `incomplete_resource_limit`; the stream's `coverage_is_complete` becomes false and the coverage ratio is nulled rather than suggesting complete coverage. Full-mode SHA output is explicitly scoped as `contiguous_prefix_before_resource_limit`; it is not a full-stream hash. A session-level `TCP_STREAM_RESOURCE_LIMIT` warning is separate from network fault findings. Existing TCP header, ACK/window/FIN/RST/session findings remain available.

The product must distinguish tool-side truncation from packet loss or capture omission. A resource-limit event is an analysis-quality warning, not a network root cause. The operator should narrow the time range/filter and re-run or inspect a different observation point.

### 8.3 Scope limits that remain

This budget bounds only TCP reassembly state and the data newly retained for it. It does **not** bound the earlier `ParsedPacket`/`PacketSessionFact` list, per-capture session-fact working set, cross-point signature/visibility materialization, SQLite report database, HTTP response or browser. Do not claim a bounded full-parser RSS from this change. The 500 MiB input ceiling remains unsupported.

Offline PCAP EOF, FIN/RST late data retention, tuple reuse cleanup, TShark cancellation/reap and long-soak behavior remain TCP-LIFECYCLE-01, after this package is accepted.

### 8.4 Automated acceptance in the active PR

New deterministic tests cover per-flow segment and retained-payload limits, interval-growth and out-of-order-byte limits, Diagnostics-only metadata degradation, per-analysis sharing across multiple flows, batch-global sharing across capture points and active-flow admission. The existing suite remains the no-limit regression contract.

Pending before merge: exact-head Python 3.10–3.13 Parser CI, inline JS, TShark Golden, Project Integrity/plaintext guard, 10/100 MiB service workflow, selected-frame, server paging/full export, same-run base-vs-PR A/B, no-limit packet/session/findings/stream/correlation parity and observed overhead. This section records implementation intent; it is not a passed-CI or accepted-release claim.


## 8.5 Final TCP-RESOURCE-02 acceptance (2026-12-03)

PR #17 was merged into `main` at `0719797470206a0fd47bf7bff4d8217756804a80`. Final PR head `fdfde6239e56ece37aac35716291c7aa884e8470` passed Parser CI run `47072077690` and Project Integrity run `47072077671`. Python 3.10/3.11/3.12/3.13 each reported **198 passed, 2 skipped**. One third-party warning is emitted by Starlette's TestClient for the deprecated `anyio.abc.BlockingPortal` alias; no project test failed. Main push Project Integrity `47073301864` passed and main Parser CI `47073301746` passed after merge.

### 100 MiB same-runner/same-SHA A/B

Input: 104,857,572 bytes; SHA-256 `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`; 82,578 packets; 66 TCP sessions. Base is merged main `6addfde987cc97e37ff3fdf5098528748e1f5aa5`; PR is final head `fdfde6239e56ece37aac35716291c7aa884e8470`; same API, same runner, two isolated repeats per side.

| Metric | Baseline median | PR median | Change |
|---|---:|---:|---:|
| Peak RSS | 855,277,568 B | 835,248,128 B | **-20,029,440 B (-2.3419%)** |
| Elapsed | 21.822989 s | 22.450156 s | +0.627167 s (**+2.8739%**) |
| Packets/s | 3,784.22 | 3,678.28 | -2.8% |
| Report JSON | 97,978,387 B | 97,978,387 B | 0 B |

Acceptance flags: `all_parity=true`, `rss_improved=true`, `elapsed_regression_within_15_percent=true`. Packet/session/TCP packet counts, finding counts, non-stream/stream findings, report bytes, correlated-flow JSON, gap/overlap evidence, packet detail mode, input SHA and report components all match. The resource ledger adds a small measured CPU overhead while reducing peak RSS on this deterministic corpus; do not generalize this percentage to all field captures.

### 100 MiB paging and full export

On the same deterministic input: analysis 26.456973 s; 82,578 packets / 66 sessions; initial JSON 17,582,894 B with 200 packet rows; temporary SQLite database 136,196,096 B; peak RSS after analysis 564,887,552 B. Server pages at offsets 0/200/400/600/800 each returned 200 rows; query times 29.637/7.368/7.037/6.866/6.737 ms, median **7.037 ms**. Full report export was 97,978,831 B in **2.111474 s**, 1,480 chunks (hard bound 6,081), correct JSON close byte `}`; peak RSS 564,887,552 B. Raw PCAP and payload were not persisted. The SQLite store remains process-local.

### Final adversarial interval data-structure comparison

Final-head 64k medians:

| Pattern / mode | Built-in list | SortedContainers |
|---|---:|---:|
| Reverse-disjoint Full | 1.177320 s | 0.669755 s |
| Reverse-disjoint Diagnostics-only | 1.030795 s | 0.545343 s |
| Random-shuffle Full | 1.176363 s | 1.148027 s |
| Random-shuffle Diagnostics-only | 1.010223 s | 0.970683 s |

SortedContainers is approximately 43% faster on reverse-disjoint Full and 47% on reverse-disjoint Diagnostics-only, but only about 2.4% / 3.9% faster on random-shuffle. It remains a test/benchmark-only optional dependency. **Production keeps the built-in list** because the gain is workload-specific and the measured current-list 64k cases stay around 1.0–1.2 seconds; do not add a runtime dependency on this synthetic evidence alone. The N-to-2N exponents on reverse list inputs trend roughly 1.25–1.62, while the candidate is closer to 1.02–1.22; this is an algorithm comparison signal, not proof of a user-visible field incident.

### Correctness follow-up retained in the accepted head

The final PR head includes a regression guard for snaplen/IP-truncated input: Full stream reconstruction must not create a byte-stream direction from TCP header payload-length metadata when the corresponding captured payload bytes are absent. Diagnostics-only can still use its decoded sequence geometry, but Full only reconstructs captured payload bytes. This preserves the earlier evidence contract and prevents missing captured bytes from becoming invented stream content.

### Accepted scope and remaining limits

The accepted budget covers only TCP reassembly state. It does **not** bound the earlier ParsedPacket/PacketSessionFact working set, cross-point signatures/visibility, SQLite/report store, API or browser memory, or total process RSS. The current 64/16 MiB per-flow, 128/64 MiB per-analysis and 192/96 MiB batch byte ceilings plus segment/interval/flow-generation ceilings remain *preview safety guardrails*, not statistically tuned operator defaults. Revisit them against authorized field captures before calling them optimal. The 100 MiB pipeline is validated; **500 MiB remains unsupported**.

Next TCP-only work is TCP-LIFECYCLE-01: offline EOF versus live idle expiry, late payload after FIN/RST, tuple reuse and connection generations, TShark cancellation/timeout/terminate/reap, cleanup and long soak. Do not start another protocol before lifecycle acceptance.


## 9. TCP-LIFECYCLE-01 initial implementation: offline EOF is not FIN/RST (2026-12-03)

### 9.1 The evidence distinction

A PCAP/PCAPNG is an offline observation window. Its input EOF only says that the supplied evidence ends. It does not create a TCP FIN, RST, successful close handshake or proof that the live socket stayed open.

The active branch feat/tcp-lifecycle-01-offline-capture-boundary adds a per-session capture_lifecycle object with:
- capture_mode=offline_file and boundary=input_eof;
- status: no_close_control_observed, half_close_observed, both_fin_observed, or reset_observed;
- observed FIN/RST senders and last observed flow packet index/time;
- network_socket_state=not_inferable_from_capture_alone;
- explicit interpretation text.

RST takes precedence if both FIN and RST were observed. Two FIN senders means FIN was observed from both endpoints, not that all FINs were acknowledged or all application work completed. One FIN is a one-sided/half-close observation. No FIN/RST is an informational visibility state only; it must not inflate warning/error counts or be treated as a device/network root cause.

The browser session card presents a short bilingual lifecycle label; the detailed interpretation remains in the report for JSON/export consumers.

### 9.2 Mature-tool lifecycle patterns: what transfers and what does not

| Project | Verified behavior | Appropriate lesson | Boundary |
|---|---|---|---|
| PcapPlusPlus TcpReassembly | Closed connection information is retained for a delay so late packets after FIN can still be detected; current next docs show default 5-second delay, cleanup batch default 30, and zero OOO fragment cap means unlimited. | Keep close-control observation separate from immediate destruction; batch cleanup to avoid a large cleanup spike. | This is a live packet reassembly lifecycle. Do not add a wall-clock grace period to deterministic offline PCAP EOF. |
| GoPacket tcpassembly | Per-connection and total buffered page limits exist; current defaults are zero/unlimited. Per-connection cap flushes the lowest sequence/contiguous data; global cap degrades by flushing the connection receiving the next packet. | Explicit per-connection + global ownership and observable degradation. | Its flush policy is optimized for a live sniffer, not a forensic tool that must preserve capture incompleteness instead of silently implying a complete stream. |
| Wireshark | TCP sequence analysis and TCP stream reassembly are separate preferences; stream reassembly can be disabled to reduce memory/processing, and out-of-order reassembly has an additional preference. | Keep header/sequence diagnosis available independently of application byte-stream reassembly. | Do not confuse disabling stream reassembly with disabling TCP sequence analysis or claim higher-layer payload is fully decoded. |

Sources:
- PcapPlusPlus API docs: https://pcapplusplus.github.io/api-docs/next/structpcpp_1_1_tcp_reassembly_configuration.html
- PcapPlusPlus cleanup/late-packet behavior: https://pcapplusplus.github.io/api-docs/next/_tcp_reassembly_8h.html
- GoPacket tcpassembly options and flush behavior: https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go
- GoPacket package documentation: https://pkg.go.dev/github.com/google/gopacket/tcpassembly
- Wireshark User Guide TCP reassembly: https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html

### 9.3 TShark timeout behavior

The current TShark adapter is a synchronous offline PDML reference path, not the primary API parser. The lifecycle branch:
- wraps a PDML command timeout as TSharkExecutionTimeout so CLI users receive a readable diagnostic instead of a raw traceback;
- treats a timeout during the secondary --version lookup as missing metadata, because PDML parsing already succeeded;
- relies on subprocess.run(timeout=...) cleanup of its direct child and explicitly does not claim process-group cancellation or descendant cleanup.

Future asynchronous cancellation, process-group termination/reap and temporary workspace ownership must be implemented only at a caller that actually owns an async task/process tree. Tests need to fault-inject timeout, non-zero exit, stderr failure, caller cancellation, pipe closure and cleanup.

### 9.4 A/B acceptance adjustment for additive lifecycle metadata

The 100 MiB A/B still compares packet/session/TCP counts, findings, stream gap/overlap, correlation bytes and all prior report components. The new capture_lifecycle field is an intentional additive session JSON field:
- the comparator requires deterministic lifecycle state counts across repeated PR runs and their sum to equal session count;
- it excludes session_json_bytes and the denominator-derived field_tree_share_of_report_ratio from old component equality and reports the added session bytes separately;
- total report_bytes_delta must equal the session lifecycle metadata byte delta; all other report components and protocol findings remain identical.

This prevents an intentional, documented metadata addition from being misreported as a parser semantic regression while still making its exact response-size cost visible.

### 9.5 Remaining lifecycle package work

- Existing deterministic tests for FIN capture order vs sequence space, late payload after FIN/RST and four-tuple generation reuse remain required.
- Add bounded offline cleanup/finalization and explicit live-idle semantics only if a live-capture caller is implemented; do not add speculative timers to file input.
- Verify TShark timeout/CLI behavior, CI, Golden, no-limit report parity, 100 MiB same-run A/B and full export on the exact PR head.
- Slow consumers, concurrent exports, report-store cleanup and worker soak remain report/process lifecycle gates, not changes to TCP sequence semantics.
- No other protocol until TCP lifecycle acceptance. No 500 MiB claim.

The current code changes are on feat/tcp-lifecycle-01-offline-capture-boundary; this section records implementation intent, not an accepted PR until exact-head CI passes.


## 10. TCP-LIFECYCLE-01 first slice final acceptance (2026-12-03)

PR #19 merged at `15bf2d5dce454aa7eb2d5ccc37dee1af93201f6d`. Exact head `ee48fa078047d8d1b8caf6b2f0c43c1fb550bbe9` passed Parser CI `47076242607` and Project Integrity `47076243527`. Python 3.10/3.11/3.12/3.13 each **204 passed / 2 skipped**; inline browser JS and committed TShark Golden replay passed. Main post-merge Project Integrity `47077318681` passed; main Parser CI `47077318535` had four Python matrix jobs passed and its post-merge benchmark job running at this state sync.

### Final 100 MiB A/B contract

Same input SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`, 82,578 packets / 66 TCP sessions; same runner, API and two isolated repeats per side.

| Metric | Baseline | Lifecycle PR | Change |
|---|---:|---:|---:|
| Peak RSS | 855,298,048 B | 835,397,632 B | **-19,900,416 B (-2.3267%)** |
| Elapsed | 17.634915 s | 17.597151 s | -0.037764 s (-0.2141%) |
| Report JSON | 97,978,387 B | 98,008,562 B | +30,175 B |
| Session JSON | baseline | +30,175 B | exact report delta |

Parity flags: all pre-existing packet/session/TCP/finding/non-stream/stream/correlation/detail-mode/input-SHA/report components (excluding only additive session_json_bytes and denominator-derived field_tree_share_of_report_ratio) are true. `capture_lifecycle_metadata_deterministic=true`; `lifecycle_metadata_size_is_accounted_for=true`. Status distribution on the 66-session deterministic corpus: 64 `no_close_control_observed`, 1 `half_close_observed`, 1 `reset_observed`. The field tree bytes themselves remain unchanged.

### 100 MiB server paging/export

- Input 104,857,572 B / SHA above / 82,578 packets / 66 sessions.
- Analysis 18.633113 s; first response 17,613,069 B / 200 packet rows; SQLite 136,224,768 B; peak RSS 599,617,536 B.
- Server pages at offsets 0/200/400/600/800, each 200 rows; median page query **5.066 ms**.
- Full JSON **98,009,006 B**, **1,481 chunks**, export **1.506907 s**, JSON closed correctly.
- Raw PCAP/payload not persisted; report store remains process-local. TShark was not installed on the 100 MiB CI runner, so no 100 MiB TShark parity claim is made; the committed TShark Golden sample replay passed.

### Interval index decision on the final lifecycle head

| Pattern (64k) | Built-in list Full / Diagnostics | SortedContainers Full / Diagnostics |
|---|---:|---:|
| Reverse-disjoint | 0.772911 / 0.679563 s | 0.586034 / 0.443399 s |
| Random-shuffle | 0.926142 / 0.757942 s | 1.028665 / 0.885076 s |

SortedContainers wins reverse-disjoint but loses on random-shuffle. Keep the built-in list in production; no runtime dependency. This synthetic comparison does not identify a user-visible field bottleneck.

### Remaining TCP-LIFECYCLE-01 scope

The offline EOF/FIN/RST observation slice is accepted, not the entire lifecycle program. Still required: fault-injection for flow cleanup/late packets/tuple generations and exception paths; bounded closed-flow retention without wall-clock expiry for offline files; temporary resource/report cleanup under slow consumer/export; long-soak. Live capture is not currently a product mode, so do not invent idle timers. Synchronous TShark timeout only guarantees its direct child; no process-group/descendant cancellation claim. Add that only if an actual async process-tree owner exists. No other protocol until remaining TCP lifecycle gates are complete. No 500 MiB support.


Main post-merge verification confirmation: Parser CI 47077318535 and Project Integrity 47077318681 both SUCCESS on merge SHA 15bf2d5dce454aa7eb2d5ccc37dee1af93201f6d. The lifecycle slice is accepted; remaining cleanup/soak work remains open as specified above.
