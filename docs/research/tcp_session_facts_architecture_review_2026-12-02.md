# TCP session facts：数据访问与状态生命周期竞品对标（2026-12-02）

## 范围与证据等级

本报告只回答一个工程问题：TCP 抓包分析在解析完成前后，哪些报文数据必须保留、哪些应按需读取、哪些可在完成状态分析后释放。竞品功能属于 PRODUCT-CAPABILITY / REPOSITORY-CANDIDATE，不能据此推断用户需求规模。来源在 2026-12-02 检查。

## 成熟工具观察

### Arkime：会话检索与分页访问

Arkime Sessions API 的 `/api/sessions` 接受常用 SessionsQuery 参数，明确提供 `length`（返回条数）和 `start`（分页偏移），并支持请求指定返回字段。官方 API 还将 sessions、CSV、PCAP 导出等作为独立访问路径。

可借鉴：列表访问契约应明确 page window、total/filtered count 和所需字段；不要让 UI 下载完整结果再本地切片。后续 NetParse P0-B 可以用更轻的临时 SQLite/JSONL 存储实现同类合同，而不是引入 Arkime 的 OpenSearch 集群。

来源：
- https://arkime.com/apiv3 （Sessions API、SessionsQuery 的 start/length/fields）
- https://arkime.com/learn （官方 API 文档入口）

### TShark / Wireshark：摘要与详细解码的分离

TShark 官方 man page 支持读取已保存 capture，并将解码结果写入 stdout 或文件；`-T fields` 可按字段输出，而不是必须为 UI 构造每包完整层级 field tree。Wireshark 同时提供丰富的逐帧字段树供深入检查。

可借鉴：packet list 与 packet detail 是两个不同消费者。列表只需要稳定摘要；用户选中某帧后，再从原始抓包读取那一帧并解码详细字段。NetParse PR #11 已采用本地 File slice + stateless packet-detail endpoint，本轮不重复开发 TShark dissector。

来源：
- https://www.wireshark.org/docs/man-pages/tshark
- https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection

### GoPacket：reader 与 packet buffer 生命周期

GoPacket pcapgo 支持 PCAP/PCAPNG reader，提供普通 packet read 与 ZeroCopyReadPacketData。Zero-copy 读取降低分配，但返回数据会与 reader 的复用缓冲区生命周期绑定，不能假设数据在下一次读取后仍有效。

可借鉴：只有消费者同步完成、或已将跨包/跨 flow 所需数据复制到自有缓冲区后，才可复用底层读缓冲。NetParse full TCP stream 在分析阶段仍要访问 payload，因此 PR #14 不做 zero-copy buffer reuse；只缩短 decoded object 和不必要字段树的生命周期。

来源：
- https://github.com/google/gopacket/blob/master/pcapgo/read.go
- https://github.com/google/gopacket/blob/master/pcapgo/doc.go

### PcapPlusPlus：乱序片段与 closed-flow cleanup 独立管理

PcapPlusPlus TcpReassemblyConfiguration 分开暴露 closedConnectionDelay、maxNumToClean 与 maxOutOfOrderFragments。文档明确指出 maxOutOfOrderFragments 默认 0 表示 unlimited；connection 关闭后会保留一段时间，以便处理 FIN/RST 之后到达的报文。

可借鉴：后续 P0-C 必须分别设 per-flow/global OOO 与 interval 限额、closed-flow grace/cleanup；不能复制成熟库的无限量默认值，也不能在 FIN/RST 时立刻清掉所有证据。该点不属于本轮 P0-A 的实现范围。

来源：
- https://pcapplusplus.github.io/api-docs/next/structpcpp_1_1_tcp_reassembly_configuration.html
- https://pcapplusplus.github.io/api-docs/next/_tcp_reassembly_8h.html
- https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h

## NetParse 当前实际差距

- PR #13 已把上传入口改为 file-backed reader，但 session analysis 前仍会保留 capture 内所有 ParsedPacket。
- PR #11/#12 已把 detail tree 移出 on-demand 列表响应，并把 UI DOM 列表限制为 200 行；但 200 行分页不是 server-side paging。
- 100 MiB 报告仍约 97,977,988 B，packet summary 约 80,589,778 B；峰值 RSS 约 928,370,688 B（PR #13 同 SHA 基线）。
- TCP session analysis 需要 TCP/IP metadata、diagnostics、frame index/time 与 payload 生命周期；stream analysis 需要在完成重组前保留 payload。UI summary 只需其子集。

## P0-A 最小决策：PacketSessionFact

PR #14： https://github.com/yqh-core/netparse-ops-lab/pull/14

- inline 模式继续使用完整 ParsedPacket，不改变默认字段树合同。
- on-demand 模式解码当前帧后立即转换成轻量 PacketSessionFact，不把 FieldNode list、frame_hex、payload_hex 的空字段外壳保留在 capture-wide list 中。
- PacketSessionFact 保留 session/stream 所需的 index、timestamp、capture metadata、protocol stack、summary、diagnostics、TCP/IP/transport metadata、error 和 payload。
- payload 在 analyze_sessions/analyze_streams 期间保留，完成后释放。
- sessions 的 Window Scale 派生字段仍写入 TCP metadata；仅当 packet 对象存在 fields sink 时才附加 FieldNode，on-demand detail 由用户选中后重新解码。
- 关联/会话分析完成后，TCP/IP/transport dict 原位裁剪为 summary 所需字段，并由 report 直接引用；不再新建一份 dict projection。

## 必须通过的反证与验收

1. 同一样本 inline 与 on-demand 的 sessions / findings / stream_analysis 逐值一致。
2. full 模式 payload 在 session/stream analysis 前可访问；analysis 完成后被释放。
3. diagnostics_only 不保留 payload，sequence diagnostics 保持既有行为。
4. packet summary 与 fact 的 TCP/IP/transport dict、protocol stack 是相同对象引用，证明没有第二份投影 copy；HTTP JSON 内容仍与基线字段合同一致。
5. 单帧按需详情能重新解码出与 inline 的字段 ID、raw_hex、Window Scale 派生值一致。
6. Python 3.10–3.13 full suite、Node syntax、TShark Golden、Project Integrity/plaintext guard 通过。
7. 相同 SHA 的 10/100 MiB 真实 batch API benchmark 必须报告 RSS、elapsed、packets/s、report bytes、session/findings/correlation/stream parity。对象设计变化不等于已经获得比例确定的 RSS 收益。

## 不在本次范围

Server-side paging、analysis ID/TTL/temp storage、per-flow/global resource caps、offline/live lifecycle、TShark cancel/reap/soak 均仍是后续 P0。500 MiB 仍不支持；本报告不作生产就绪声明。


## CI 发现的 metadata aliasing 纠偏（2026-12-02）

严格摘要 parity 测试最初失败，定位到 decoder 中 `packet.transport = meta` 与 `packet.tcp = meta` 指向**同一 dict**。如果 summary builder 先将该 dict 原位裁剪成 TCP 字段集合，再将 transport 同一 dict 原位裁剪成更小的 transport 字段集合，前一步刚保留的 `seq/ack/flags/window/header_length` 会被第二步删除。最初 100 MiB on-demand benchmark 因此得到较小但字段不完整的 87,120,602 B 响应；该数字是无效结果，已明确废弃，不得作为性能收益。

修复：在修改共享 dict 前，先对更小的 transport subset 创建独立投影；然后仅对共享的 TCP metadata dict 做原位裁剪。最终 JSON 的 TCP 与 Transport 内容各自保持原响应合同。测试显式检查 decoder alias、summary transport projection 的值与完整 packet summary 对照。修复提交：`b5f49730041dd3af927efa00d3156c1c6bbb7f14` 和 `6a0796fe4ebed1705fecdc011a4eb8c7dd9824bc`。

可复用教训：做对象去重 / 原位压缩前，必须建立实际对象引用图（alias graph），不能只按字段 schema 想象它们是独立对象。需要覆盖别名正例、非别名对象、修改顺序和最终 wire JSON parity。共享对象只允许在最后一个内部消费者完成后裁剪；多个响应字段如果对同一对象需要不同的 projection，应保留一份必要的小型 projection，而不是以破坏协议字段换取表面内存收益。

修复后最新 PR CI：四个 Python 版本与 Project Integrity/明文守卫均通过；最终同 SHA 10/100 MiB benchmark 仍须等待该最新 head 的运行结果，不引用已废弃数字。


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
