# TCP file-backed upload ingress 与竞品对标推进纪要（2026-12-02）

## GitHub 基线与接续状态
- 仓库：yqh-core/netparse-ops-lab
- 本轮起始 main：81f1db04bb6f9101fe1c1d36856c8473c535690a
- PR #11 / #12 已合并；起始时 open PR = 0。
- Mainline Parser CI：46621107806 success。
- Mainline Project Integrity：46621770118 success。
- 最新工作分支：feat/file-backed-pcap-ingress-2026-12-02（本纪要提交时尚待 PR/CI）。

## 纠偏结论
此前 100 MiB batch API / on-demand 实测：97,977,988 B response、1,033,506,816 B peak RSS、82,578 packets、66 sessions、141 findings。UI 200-row pagination 只限制 DOM，不能代表服务端分页或摘要内存有界。

源码审计发现：
1. single API 对 UploadFile 执行 read(MAX_CAPTURE_BYTES+1)；
2. batch API 将每个上传完整 read 成 bytes 并暂存在 captures 列表；
3. service 仍将所有 ParsedPacket 存在 parsed 列表，随后交给 analyze_sessions；
4. full TCP 模式仍可能保留 payload_bytes 和 stream state。

本轮只消除第 1/2 点导致的额外整文件 bytes 副本；没有声称第 3/4 点已解决，也没有声称 peak RSS 已下降。

## 已写入分支的代码变更
- netparse/pcap.py：iter_capture 接受 bytes 或 seekable file-like；classic PCAP 按 packet record 读取；PCAPNG 按 block 读取；保留原始文件 cursor、packet data offsets 与 CapturePacket schema。
- netparse/service.py：文件输入以 seek/tell 取大小；SHA256 以 1 MiB chunks 计算并恢复 cursor；batch total bytes 用文件大小汇总。
- netparse/api.py：single/batch API 直接传递 UploadFile.file，不将完整上传预读为 bytes；保持 100 MiB/file、200 MiB batch 和既有 file/packet limits。
- tests/test_tcp_scale_poc.py：增加 classic PCAP bytes/file parity + cursor restore、PCAPNG EPB bytes/file parity、service single/batch parity 与 correlation 对照。

主要 feature branch code commits：
- d4a61422b1f64a38960052e327c3949febe68b06 — pcap file reader
- aeede5783c562a41a5093f55b2577fd46e13fa76 — cursor restore fix
- 7bc95f281a55a1caaf77b47f53547f951eeead7c — service size/hash/file support
- 03ab1a3fc12f0caf9e6a27da8687cd73ed63c9ce — API passes file handles
- 26ed6b9ffea6da30baac17278545a589b2a76605 — preserve HTTP 413 size checks
- 4da178b5aee543b946bfbe5c170ac5318bdd76ff — file-backed parity tests
- 20d8b38f89f316d2036b15aa88d7121ad3cd8f04 — PCAPNG EPB fixture correction

## 竞品证据
- GoPacket pcapgo NewReader(io.Reader)、ReadPacketData 与 ZeroCopyReadPacketData：后者复用缓冲区，下一次 read 会使上次 buffer 内容失效；只有对象生命周期允许时才安全。NetParse 当前 session/reassembly 会跨包保留 payload，本轮不使用易失复用 buffer。
  - https://github.com/google/gopacket/blob/master/pcapgo/read.go
- PcapPlusPlus TcpReassembly：回调式双向连接重组、乱序队列、closed-flow grace/purge 控制；某些 out-of-order fragment 默认配置可以是 unlimited，不能照搬为无界默认。
  - https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h
  - https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/src/TcpReassembly.cpp
- Wireshark：TCP subdissector reassembly 和 out-of-order reassembly 独立控制；sequence analysis 可以与 payload reassembly 分离。
  - https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection

完整取舍见 docs/research/file_backed_capture_ingestion_competitor_review_2026-12-02.md。

## CI 与尚未完成
截至本纪要编写时，新 feature branch 有源码与测试提交，但 PR、GitHub Actions 及实际 10/100 MiB benchmark 尚未完成。
- 不得将其记录为 CI PASS / merge / PRODUCTION_PASS。
- 还需要 API TestClient 上传、Python 3.10–3.13、TShark Golden、Node JS、Project Integrity。
- 本轮增加 EPB 测试；SPB、多个 section、大小端、截断与 trailer 还须额外回归确认。没有完整 PCAPNG 组合 parity 前不得宣称全覆盖。
- 本轮不声称 RSS 改善；增量 SHA hashing 会多一次文件顺序读取，wall time 要实测。
- 不声称支持 500 MiB。

## 下一会话必须从哪里继续
1. 读取 PROJECT_STATE.json，确认 feature PR / CI 最新状态。
2. 修复本 PR 暴露的 PCAP/PCAPNG 差异与 API 回归，不跳过失败项。
3. 真实单文件/batch 10/100 MiB benchmark，以相同 SHA 比较 response/RSS/time/parity。
4. 下一 P0：packet summary schema 最小化 + 真正服务端 cursor/chunk pagination。
5. 随后最小 session packet facts、ParsedPacket/payload lifetime、per-flow/global OOO limits、显式 incomplete evidence、offline/live lifecycle 和 process cleanup。
6. 四份授权现场 PCAP 仍应本地留存，78 duplicate-ACK deltas 未逐帧归因，不上传原始 PCAP。
7. TCP-only，不启动 DNS/UDP 等其他协议任务。

## CI 反馈、纠偏与最新状态（2026-12-02 补记）

- 首轮 Parser CI 确认 API UploadFile 句柄的 seek/tell 能力正常，但其 advisory seekable() flag 被报告为 false；旧检查直接拒绝，导致 3 个 API 测试 400。修复为实际执行 tell/seek 验证，不依赖该 advisory flag。
- 扩大 PCAPNG file-like 测试：增加大端 section 的 EPB + SPB、cursor 起始非零、截断 trailer 后异常路径也恢复 cursor；增加单文件 413 与 batch 总量 413 测试。
- benchmark worker 从 path.read_bytes() 改为 path.open('rb') 直接传入 analyze_capture_batch，确保 10/100 MiB benchmark 真正走 file-backed reader，而不是仍基于 bytes 输入。
- CI 随后捕获 benchmark worker 的 cleanup 仍删除旧变量 data；已改为释放 capture_file。
- 最新 PR #13 head：227841dbe196627a4117158138596abf5fa4baf5。Python 3.10/3.11/3.12/3.13 四个完整测试 job success（Parser CI run 46702269921）；Project Integrity 46702268565 success。benchmark job 142839120294 尚在执行；PR 仍 open，未 merge。任何 benchmark 结果未确认前不能宣称 RSS 改善。


## 最终验收与合并（2026-12-02 补记）

### PR #13 状态
PR #13 已合并至 main：`7dc83690389594c17d48f2bd43d8b01d6b2f5035`（PR head `4b2b4dab8818ab3cca0416a1dac33c6d839922e6`）。

- Parser CI `46704236041`：Python 3.10、3.11、3.12、3.13 全量测试通过；TShark Golden 4.6.6 sample replay 通过。
- Project Integrity `46704236074`：通过。
- File-backed benchmark `142846126959`：通过，含 10 MiB 和 near-100 MiB 两组。
- Merge-main Parser CI `46705032337`：四个 Python 版本 full test jobs 通过；10 MiB benchmark 在同步时仍进行中。Merge-main Project Integrity `46705032068` 通过。

### 100 MiB 实测
输入 104,857,572 B，SHA256 `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`；82,578 packets、66 sessions、141 findings；report 97,977,988 B，其中 packet JSON 80,589,778 B、session JSON 16,528,296 B、correlated-flow JSON 850,121 B；peak RSS 928,370,688 B；elapsed 21.699772 s / 3,805.48 pps。

对比旧 mainline PR #12 同一 SHA：RSS 1,033,506,816 B → 928,370,688 B（-105,136,128 B / -10.17%）；elapsed 21.544068 s → 21.699772 s（+0.155704 s / +0.72%）；response size/output counts unchanged。第一版 separate hash pass 慢到 28.52 s；hash 融合至 parser read pass 并排除 magic peek 后恢复到接近基准吞吐。100 MiB runner 无 TShark，明确 comparator unavailable。

### 进入下一阶段
真正未完成的资源瓶颈是 `ParsedPacket` 全量留存到 `analyze_sessions` 完成，TCP flows 又持有 packet refs；packet summary 80.6 MB 与 browser 全量 response 仍存在。下一会话先实现 minimal session packet facts / 缩短对象寿命，再设计 server-side page API 的 analysis ID/cursor、TTL/storage limit、cleanup 和多点 correlation parity。不要把现有 200 DOM rows 当服务器分页；不要开始其他协议。 per-flow/global OOO/interval limits 与 incomplete evidence、offline/live lifecycle 和 subprocess cleanup 继续排在后续。
