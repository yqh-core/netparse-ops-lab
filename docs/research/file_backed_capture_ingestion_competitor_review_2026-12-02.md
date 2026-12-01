# File-backed capture ingress：成熟实现对标与本项目取舍（2026-12-02）

## 1. 本轮要解决的具体问题

PR #12 已将 on-demand 100 MiB batch response 压缩到 97,977,988 B，并将 FieldNode tree 从列表响应剔除；但实测峰值 RSS 仍为 1,033,506,816 B。代码审查发现：
- 单文件 REST 对 UploadFile 执行 read(MAX_CAPTURE_BYTES + 1)，将整份上传读成 bytes。
- 批量 REST 循环读取所有 UploadFile，并把每份 bytes 同时保存在 captures 列表中，再开始分析。
- PCAP 读取器虽然逐记录 yield，但此前仅接受 bytes，因此入口不能直接传入上传临时文件。
- 分析服务在 session/finding 完成前仍保留全部 ParsedPacket；full 模式还保留 payload_bytes。这是另一层独立内存占用。

本轮最小目标仅为：不再额外创建/同时持有每个完整上传文件的 Python bytes 副本，让 API 上传临时文件可直接被 parser 读取。

## 2. 成熟工具证据与可借鉴点

### GoPacket / pcapgo
- 官方 reader 接受 io.Reader，不要求调用者先把整个 capture 读入单一 bytes buffer。
- ReadPacketData 返回单包数据；ZeroCopyReadPacketData 复用 reader 内部 packet buffer。
- ZeroCopy API 的关键约束是下一次读取会覆盖/使上一次返回的数据失效；它减少每包分配，但并非对底层文件完全 zero-copy。
- NetParse 当前 session/reassembly 可能需要跨包保留 payload，因此本次不复用会失效的 packet buffer；每个 record 仍得到独立 bytes。先解决上传整文件副本，之后再以对象生命周期测试决定是否能安全复用 buffer。

来源：
- https://github.com/google/gopacket/blob/master/pcapgo/read.go
- https://github.com/google/gopacket/blob/master/pcapgo/doc.go

### PcapPlusPlus TCP reassembly
- 采用回调式 TCP 重组，按连接与方向交付重组数据，并显式处理 out-of-order queue 与 closed connection 状态。
- API 暴露 closed-connection grace、每次 purge 最大条目、out-of-order fragment cap 等配置。
- 文档/头文件中 out-of-order 上限的默认值可为 0（不限量）；不能把成熟库默认参数直接复制成生产资源策略。
- NetParse 取舍：重组内存上限必须由本项目显式设定，并以 finding/evidence 标注超限后数据不完整；不得静默丢弃或仅限制单流而忽略全局总量。

来源：
- https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h
- https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/src/TcpReassembly.cpp

### Wireshark
- TCP subdissector reassembly 与 TCP out-of-order reassembly 是独立开关。
- 只做 TCP sequence analysis 的场景可以关闭 subdissector reassembly，以减少内存与处理开销；是否开启 out-of-order reassembly 另行选择。
- NetParse 取舍：继续将 sequence geometry（SEQ/ACK、gap、out-of-order、overlap range）与 payload byte reconstruction 分层；诊断模式不能因不保留 payload 而丢掉序列几何证据。

来源：
- https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection

## 3. 本分支实现边界

分支：feat/file-backed-pcap-ingress-2026-12-02，基于 main 81f1db04bb6f9101fe1c1d36856c8473c535690a。
- iter_capture() 同时接受既有 bytes 输入与 seekable binary file。
- classic PCAP 从 24-byte global header 开始，随后逐条读取 16-byte packet header 和该 frame。
- PCAPNG 按 block 读取，保留 SHB endian、interface metadata、EPB/SPB packet offsets；不构造整个文件的 bytes 副本。
- 对 file-like input 保留并恢复调用者原始 cursor（包括 generator 正常完成或关闭）。
- service 对 file-like input 以 seek/tell 计算大小；SHA-256 用 1 MiB chunks 增量计算并恢复 cursor。
- 单文件 API 与 batch API 直接传递 UploadFile.file；保留现有 100 MiB per-file、200 MiB batch、8-file、100k per-file packet、150k batch packet 限制。
- batch 仍保留上传文件句柄列表，但不再在开始解析前额外把所有完整文件都读成 bytes。
- bytes API 与 CLI 调用仍兼容；packet-detail endpoint 仍只读取单个受 4 MiB 限制的 raw frame。

尚未验证：这一改动是否能降低实际 peak RSS/wall time，必须用同一 PCAP SHA、同一 runner 和真实 API benchmark 证明。当前代码只移除额外整文件 bytes 副本。

## 4. 不得越界的结论

本次不是全流程流式解析：
- 全部 ParsedPacket 仍在 session analysis 之前留存。
- full 模式 payload_bytes、per-flow reassembly state、session findings 与 response packet summaries 仍有各自生命周期。
- 当前 100 MiB 峰值约 1.03 GB 是旧 mainline 实测值；新分支尚无可比较 benchmark。
- 200 行 UI pager 仅限制 DOM，不限制全量 response 与 browser-side packet summary memory。
- 500 MiB 未支持；TShark 缺失的 runner 不能记为 TShark parity pass。

## 5. 验收与下一阶段

本分支必须先通过：
1. Python 3.10–3.13 完整测试矩阵。
2. 同一 bytes / file-like 解析对照：packet count、frame bytes、timestamps、link type、interface ID、data offsets、TCP fields/findings、session/correlation 输出完全一致。
3. PCAP/PCAPNG endian、SHB/IDB/EPB/SPB、截断 header/block/frame、非法 trailer、cursor restore 和 size-limit HTTP 413 覆盖。
4. TShark Golden（若 runner 安装 TShark）；否则明确写 comparator unavailable，不得声称 pass。
5. Node inline JavaScript syntax + Project Integrity/plaintext guard。
6. 相同 10 MiB 与 100 MiB SHA 的真实单文件与 batch API benchmark：response bytes、packet/session/correlation/finding parity、peak RSS、wall time、packets/s。RSS 未实测前不宣称改善。

通过后下一项仍是 TCP：packet summary contract 和真实服务端 cursor/chunk paging；缩短 ParsedPacket/payload 生命周期；per-flow + global sequence intervals、OOO bytes/segments、active flows 上限及显式 incomplete evidence；offline EOF 与 live idle/closed-flow grace 分离；FIN/RST late payload、4-tuple reuse、长流、乱序、soak；TShark timeout/cancel/reap/temp cleanup。

## 6. 可复用给下一个协议的经验

流式不是一个布尔特性。逐层审计并分别度量：
1. HTTP ingress 是否 whole-file read；
2. capture reader 是否 record-at-a-time；
3. decoded packet object 是否 batch-retained；
4. protocol/session state 是否 bounded；
5. payload/body buffer 是否需要跨包持有；
6. report/JSON 是否一次性物化；
7. browser 是否只请求当前列表窗口。

每层都需要独立的 ownership contract、resource ceiling、parity tests 和 benchmark。不能因为第 2 层逐条 yield 就宣称 1–7 层都已 bounded。

## 7. CI-driven corrections and current validation (2026-12-02)

The first PR CI run exposed an upload file-object contract mismatch: Starlette's upload handle supported the seek/tell operations used for size calculation, but its advisory seekable() flag evaluated false. The reader now validates capability through the actual tell/seek operations. The regression is covered by the existing TestClient upload and batch tests.

Coverage was expanded to include big-endian PCAPNG with both EPB and SPB blocks, a non-zero initial cursor, truncated block trailer error handling with cursor restoration, plus single-file and batch-size HTTP 413 tests. The benchmark worker was switched from Path.read_bytes() to a file handle so that 10/100 MiB measurements exercise the file-backed path end-to-end through analyze_capture_batch. CI then found a stale cleanup variable in the worker; it now deletes the file-handle variable.

Latest PR-head full test suite: Python 3.10–3.13 all passed (Parser CI run 46702269921); Project Integrity passed (46702268565). Benchmark job 142839120294 is still running in the latest verification snapshot. PR #13 is not merged yet. Do not claim memory improvement until the benchmark data is inspected.


## 8. PR #13 最终结果与 hash/read-pass 纠偏（2026-12-02）

PR #13 已合并到 main（`7dc83690389594c17d48f2bd43d8b01d6b2f5035`）。第一版 file-backed SHA 用独立的全文件 chunk pass，100 MiB 峰值 RSS 929,259,520 B 但耗时约 28.52s。随后将 SHA 更新融合至 parser 的文件读取过程，格式 magic 使用不参与 digest 的 peek，并修复 `BufferedReader.peek(4)` 返回长度可能大于 4 的边界；CI 的 bytes/file SHA equality 捕获并关闭了 probe 重复计入问题。

最终同 SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`：104,857,572 B，82,578 packets，66 sessions，141 findings，response 97,977,988 B，packet JSON 80,589,778 B，peak RSS 928,370,688 B，21.699772s / 3,805.48 pps。PR #12 old mainline same sample：RSS 1,033,506,816 B、21.544068s / 3,832.98 pps。RSS -105,136,128 B（-10.17%），elapsed +0.155704s（+0.72%），response size/output semantics unchanged。TShark absent on this 100 MiB benchmark runner; no TShark parity claim for this size.

Validation: Parser CI 46704236041 Python 3.10–3.13 pass + TShark Golden 4.6.6 sample replay pass; Project Integrity 46704236074 pass; benchmark 142846126959 pass. Merge-main parser run 46705032337 had four Python jobs pass with benchmark still running at state update; Project Integrity 46705032068 pass.

The result removes the additional full-upload bytes copy only. `ParsedPacket` and `analyze_sessions` flow lists still retain full packet objects; packet summary response remains ~80.6 MB; current pager limits DOM only; server-side page store/cursor, object lifetime reduction, per-flow/global OOO and interval caps, explicit incomplete evidence, offline/live lifecycle and process cleanup remain open. 500 MiB unsupported.
