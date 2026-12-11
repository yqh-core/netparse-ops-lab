# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前可试用版本为 **v0.3.1 本地 Preview**，仅供本机/受控环境验证，不是公开托管服务或生产发布包。最新工作状态以 [PROJECT_STATE.json](PROJECT_STATE.json) 为准。

## 仓库文本完整性与 GitHub 远程工作流

本仓库曾发生企业透明加密导致文档提交后不可读的问题，历史事件与字节级守卫口径见 [docs/22](docs/22_仓库明文与WSL工作纪律.md)。当前会话采用 **GitHub 原生远程工作流**：直接在 GitHub 上创建工作分支、写入 Git 对象、提交并创建 PR，不要求 WSL，也不在 Windows NTFS 本地工作区写仓库文件。

- 所有代码变更先进入独立分支和 PR，不直接写入 main。
- 每个 PR 必须通过 Project Integrity 的 JSON 校验和明文/加密文件守卫，以及 Parser CI 的完整测试、Golden 和基准门禁。
- 合并前后都回读 GitHub 文件、commit 和 Actions 结果；CI 未完成或未通过时不得宣称交付。
- 本地 Windows NTFS 文档写入风险仍然存在；若将来需要本地工作树开发，应先选择安全的明文工作面，不能把本次远程流程解释成关闭或绕过企业加密。

## 当前阶段（2026-12-11）

**产品基线：v0.3.1 本地 Preview；D2.3 CaptureObservation 与 D2.3.1 timestamp/scope safety 已合并。** 当前 main：`79116943bcad90d4fd1a63b667b2f54e38693fd7`。D2.3.1 clean-base PR [#72](https://github.com/yqh-core/netparse-ops-lab/pull/72) 已合并，旧脏 PR #71 已关闭且未合并。PR 精确 HEAD `c07ed724` 的 Python 3.10–3.13、TShark 5.0.0、TCP 10/100 MiB、分页/A-B/对抗门禁和 Project Integrity 全通过；main post-merge Parser CI `48817512161` 与 Project Integrity `48817512088` 均成功。

- **端到端架构：** `docs/44` 定义抓包可信度→L2/L3→UDP/TCP/SCTP→SIP 注册/事务/Dialog→SDP revision/m-line→RTP/RTCP→释放的统一流程。
- **D2.1.1 已完成：** 固定 TShark 5.0.0 LinkType/VLAN/QinQ/SLL/SLL2/Raw IP/PCAPNG 多接口对照；8 份合成抓包、70 字段比较、0 值/偏移不一致。
- **D2.2 已完成：** IPv4/IPv6 fragment facts、受限分组、重复/重叠/缺口/截断/资源限额诊断、IPv6 reserved/payload/capture-boundary 检查；不做 IP fragment reassembly，不完整 UDP/SCTP 不进入应用 parser，fragmented TCP 不进入 TCP stream/session。
- **D2.2 精确验收：** PR HEAD `9dce0548ba883bc25b9e88ef1fc2f88d47b1fc33` 的 Parser CI [#48724461689](https://github.com/yqh-core/netparse-ops-lab/actions/runs/48724461689) 与 Project Integrity [#48724461499](https://github.com/yqh-core/netparse-ops-lab/actions/runs/48724461499) 全部成功；合并后 main Parser CI [#48725862761](https://github.com/yqh-core/netparse-ops-lab/actions/runs/48725862761) 与 Project Integrity [#48725862763](https://github.com/yqh-core/netparse-ops-lab/actions/runs/48725862763) 也全部成功。
- **TCP 性能守护：** 100 MiB 同机 base/PR A/B 核心事实/报告 parity 全通过；fragment metadata 额外报告 1,057 B 完整记账；peak RSS 下降 2.3357%，耗时增加 0.8455%（低于 15% 门槛）；对抗性与高基数区间测试通过。main push 的 PR-only A/B 按设计跳过，合并前 PR A/B 已通过。
- **D2.3.2 Capture Quality 首屏：已合并。** PR [#74](https://github.com/yqh-core/netparse-ops-lab/pull/74)，merge `88abe566368b14c5ae9da903cbaa40998bad99a1`。Python 3.10–3.13、TShark 5.0.0、Project Integrity、TCP 10/100 MiB、paging/export、同轮 A/B、对抗性与高基数区间门禁全部通过；A/B RSS 中位数下降 1,302,528 B（0.1570%），耗时增加 0.2177%，报告字节差 0、核心 parity 全通过。首屏复用 `capture_observation`，显示质量覆盖、方向/时间/截断/drop metadata、专家元数据下钻、finding 严重度/置信度/风险边界和帧跳转。详细合同见 [docs/49](docs/49_D2.3.2_Capture_Quality首屏与证据下钻实施设计.md)。
- **当前下一工作包：D2.4 Multi-observation / clock model。** 在跨抓包/跨传感器关联前，先明确 capture_id、sensor/interface/Section、接口角色、时钟源/精度/偏移可信度；未知时钟不做强关联。D2.5 再做 UDP/TCP/SCTP Finding，随后完善 SIP/SDP/RTP/RTCP 生命周期诊断与 KB。
- **现场案例：** [PR #75](https://github.com/yqh-core/netparse-ops-lab/pull/75) 已合并，加入 9001→8001 内部互拨人工逐帧证据（匿名 frame refs）。当前状态 `CASE_FRAME_PINNED_MANUAL_PARSE`；未完成 TShark 字段/值/偏移对照及设备配置核验，最终根因仍未证实。
- **并行阻塞：** D1-A 生产字段/值/偏移 parity 仍 BLOCKED；D1-C 生产 decoder 仍 NOT_SELECTED；KB v1.5.0 的 12 条 active 规则仍 synthetic-only，field-confirmed=0、production-verified=0。
- **隐私边界：** 不上传原始现场 PCAP、认证材料、SNMP community、音频或 subscriber identity。

## 有线调度端到端执行入口

- [2026-12-11 D2.3.2 合并与内部互拨逐帧案例纪要](docs/conversations/2026-12-11_D2.3.2_merge_and_internal_call_frame_evidence_2026-12-11.md)

- [全局产品架构、协议分析与执行计划](docs/48_有线调度通信运维全局架构与协议执行计划.md)
- [D2.3.2 Capture Quality 首屏与证据下钻实施设计](docs/49_D2.3.2_Capture_Quality首屏与证据下钻实施设计.md)
- [匿名内部互拨案例：号码查询未命中](docs/research/dispatch_case_2026-12-11_internal_extension_lookup_miss.md)
- [工具链许可证与能力核验](docs/research/wired_dispatch_toolchain_verification_2026-12-11.md)

## 既有架构与执行资料

- [统一架构、协议阶段与故障诊断模型](docs/44_有线调度通信运维统一架构与协议诊断模型.md)
- [架构复核、协议工作包与执行基线](docs/45_有线调度通信运维架构复核与协议工作包执行基线.md)
- [架构复核、协议工作包和下一阶段执行基线](docs/45_有线调度通信运维架构复核与协议工作包执行基线.md)
- [产品化收敛与下一阶段执行基线](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [D2 抓包链路、LinkType 与承载层路线](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-11 架构复核、协议工作包与市场调研纪要](docs/conversations/2026-12-11_有线调度通信运维架构复核_协议工作包与市场调研纪要.md)
- [每次会话 GitHub 同步协议](docs/13_研发工作流与每次会话GitHub同步协议.md)
- [市场/工具/现场运维证据更新](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md)

## 历史研究与架构资料

**早期 TCP-SCALE-POC-01 · 大文件流式处理与 TCP 重组正确性 POC（历史验证与研究资料）**

- [市场调研与整合原则](docs/20_市场调研驱动的数通工具整合原则.md)
- [首轮用户问题证据](docs/research/market_signal_evidence_2026-11-30.md)
- [TCP 工具市场问题与竞品源码审计](docs/research/tcp_tool_competitor_audit_2026-11-30.md)
- [直接竞品源码审查与新增 PCAP 工作流线索](docs/research/competitor_source_audit_2026-11-30.md)
- [TCP-SCALE-POC-01 运行规程与验收边界](work/NetParse-Ops-Lab/docs/TCP_SCALE_POC_01.md)
- [TCP 发现级对照与逐帧证据报告](work/NetParse-Ops-Lab/docs/TCP_FINDING_PARITY.md)
- [可复用的数通协议工具整合方法论](docs/21_数通协议工具市场驱动整合方法论.md)
- [已有 389 条研究登记资料](docs/research/network_protocol_analysis_research_register_2026-11-27_TEXT-EXTRACT.txt)
- [当前研发总控台](docs/11_长期研发总控台.md)

已有 TCP 解析代码和测试保留为可复用基础，但不再以协议字段完整度或自拟场景清单决定产品方向。

TCP follow-up branch `feat/tcp-sack-scoreboard-and-rst-oracle-rebased-2026-12-01` is based on current main after PR #3. It retains the FIN-gap and 4-tuple reuse regression work, and adds negotiated SACK duplicate-ACK logic, bounded ACK-relative scoreboard semantics, and an RST-late-payload offline oracle. PR #4 is merged (`69bf86e0`); CI passed on Python 3.10–3.13 with 138 passed / 2 skipped each, golden diffs 0 and project integrity/plaintext guard pass. Authorized field-capture rerun remains pending.


PR #5 (`9f2755fc`) merged the opt-in frame-level duplicate-ACK decision attribution and API/CLI/UI stream-reassembly consumer audit. CI passed Python 3.10–3.13 (151 passed, 2 skipped each), Golden diff 0 and project integrity/plaintext guard. Original authorized field PCAPs are still required to close the historical 78 frame deltas.


Current TCP follow-up branch `feat/tcp-diagnostics-only-opt-in-2026-12-01` keeps full byte-stream reconstruction as the default and adds an explicit diagnostics-only mode plus lazy PCAP/PCAPNG record iteration. PR and CI validation are pending; this is a first-stage memory reduction, not a complete streaming parser.


### Current TCP increment (2026-12-01)

PR #7 merged: <https://github.com/yqh-core/netparse-ops-lab/pull/7> (merge `a73e2991`). PR #6 was closed unmerged because of old branch history; PR #7 is the cleanly rebased version. It adds opt-in payload-free TCP sequence diagnostics (gaps, out-of-order and unverified overlap ranges), lazy PCAP/PCAPNG record iteration, and a bilingual mode selector. Full byte-stream reconstruction remains the default. Merge-commit Parser CI `46560659262` passed on Python 3.10–3.13 (158 passed / 2 skipped each; TShark Golden diff 0); Project Integrity `46560659231` passed. This is not a full streaming parser and does not claim to fix the 500 MiB MemoryError.


PR #8 merged: <https://github.com/yqh-core/netparse-ops-lab/pull/8> (`16116ffd`). Adds evidence-bounded FIN capture-order vs TCP sequence-space findings based on PcapPlusPlus #1979. Merge-commit Parser CI `46561433478` passed on Python 3.10–3.13 (162 passed / 2 skipped each; TShark Golden diff 0); Project Integrity `46561433439` passed. No field-PCAP reproduction is claimed.


### Current TCP report-architecture increment (2026-12-01)

PR #10 is merged; its component profiler confirmed that FieldNode tree JSON occupies 202,820,990 B (74.90%) of the 270,780,298 B full report for the 10 MiB / 8,270-packet synthetic capture. This is why diagnostics_only alone was not enough.

PR #11 merged: <https://github.com/yqh-core/netparse-ops-lab/pull/11> (merge commit 3c93fd703a41773f286b5ec00f0db587f08f09be). The UI requests compact packet summaries, then slices the original PCAP/PCAPNG File and sends only the selected frame to a stateless detail endpoint; REST inline defaults remain compatible. Python 3.10–3.13 tests, TShark Golden, Project Integrity and benchmarks passed. At 10 MiB, full JSON fell 271,094,420→11,902,435 B (-95.61%) and peak RSS 1,317,806,080→132,902,912 B (-89.91%); diagnostics_only JSON fell 245,588,856→11,120,596 B (-95.47%) and RSS 1,204,170,752→124,334,080 B (-89.67%). At 100 MiB, full TCP/on-demand processed 82,578 packets / 66 sessions, returned 113,981,297 B JSON, retained no FieldNode objects and peaked at 1,082,085,376 B RSS. The next TCP priority is virtualized packet-list rendering, compacting post-correlation session metadata, then file-backed input and explicit flow/OOO resource ceilings. 500 MiB support is not claimed.

Architecture research and reusable next-protocol method: docs/research/tcp_packet_analysis_architecture_patterns_2026-12-01.md. Session handoff: docs/conversations/2026-12-01_TCP按需报文详情与架构对标推进.md.


### Latest TCP batch/API increment (2026-12-01)

PR #12 merged: <https://github.com/yqh-core/netparse-ops-lab/pull/12> (merge commit d516a61c8c2172a77b1aa5335c52e84e8e836ac7). On-demand batch responses omit packet_signatures only after correlation while preserving segment_visibility; inline remains compatible. The UI packet list renders at most 200 rows per page and keeps full-summary search/filter. The benchmark now measures the actual analyze_capture_batch response: at 10 MiB, full JSON dropped 273,180,133→10,634,143 B (-96.11%) and peak RSS 1,324,126,208→128,856,064 B (-90.27%); diagnostics_only JSON dropped 247,674,713→9,852,448 B (-96.02%) and RSS 1,210,216,448→120,324,096 B (-90.06%). At 100 MiB, the batch API returned 97,977,988 B JSON for 82,578 packets / 66 sessions; peak RSS was 1,033,506,816 B. Packet list pagination bounds DOM, not in-memory summaries; 500 MiB support is not claimed.

Current work remains TCP-only: next reduce packet-summary response data, then server-side paging/file-backed input and explicit per-flow/global reassembly resource limits. Handoff: docs/conversations/2026-12-01_TCP批量报告压缩与报文分页.md.


### TCP file-backed upload ingress (PR #13 merged 2026-12-02)

Merged as `7dc83690389594c17d48f2bd43d8b01d6b2f5035`. The API passes `UploadFile.file` directly to the parser; classic PCAP records and PCAPNG blocks are read incrementally; SHA-256 is calculated in the same parse pass without a second whole-file read. Python 3.10–3.13, TShark Golden sample replay, Project Integrity and 10/100 MiB benchmark gates passed. On the same 104,857,572-byte capture (82,578 packets, 66 sessions), report JSON remains 97,977,988 B, but peak RSS fell from 1,033,506,816 B to 928,370,688 B (-10.17%) with elapsed time increasing only 0.72% (21.544s to 21.700s). TShark was unavailable on the 100 MiB benchmark runner, so no large-capture TShark parity claim is made. ParsedPacket/session/payload retention and the 80.6 MB packet-summary response remain open; the current 200-row UI pager is DOM-only, not server-side paging. Research: `docs/research/file_backed_capture_ingestion_competitor_review_2026-12-02.md`; handoff: `docs/conversations/2026-12-02_TCP_file_backed_upload_ingress_and_competitor_review.md`.


### TCP P0-A accepted (2026-12-02)

PR #14: <https://github.com/yqh-core/netparse-ops-lab/pull/14>. On-demand mode now uses compact `PacketSessionFact` records; it retains payload only through stream analysis, then releases it; packet-summary metadata is reused without changing the response contract. Same-runner/same-SHA 100 MiB A/B against main: RSS 928,610,304→835,579,904 B (-10.0182%), elapsed 21.702593→21.509763 s (-0.8885%), report JSON remains 97,978,387 B, all packet/session/findings/stream/correlation/report-component parity true. Parser CI 46815221051 and Project Integrity 46815221102 passed. TShark was unavailable for the 100 MiB runner; no 500 MiB claim. Next TCP P0 is genuine server-side packet paging, not another DOM pager.


### TCP P0-A / P0-B 状态（2026-12-02）

PR #14 已合并：on-demand PacketSessionFact 同 runner / same-SHA 100 MiB A/B 峰值 RSS 降低约 10.03%，耗时改善约 1.42%，report bytes 和所有 packet/session/findings/stream/correlation parity 不变。当前只继续 TCP P0-B：把现有 DOM-only pager 改为真正 server-side packet summary paging；使用临时 SQLite、analysis ID、稳定 offset、server-side search/protocol stack filter、TTL/quota、complete JSON streaming export。选中帧继续用用户本地 File.slice()。研究/边界见 docs/research/tcp_server_side_paging_architecture_review_2026-12-02.md。



### TCP P0-B server-side paging — performance and lifecycle correction (2026-12-02)

PR #15 now includes keyset-batched report export, bounded ~64 KiB HTTP chunks, and active-export pinning so TTL/close/LRU cannot interrupt an in-flight full report. The deterministic 100 MiB corpus (82,578 packets; SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`) measured 2.095 s full export vs 320.089 s on the earlier cursor implementation; 1,480 chunks (limit 6,081), 6.67 ms median page query, 200 initial packet summaries. Same-run SessionFacts A/B at commit `be1038a` preserved all report parity and reduced median RSS 2.31%, elapsed 1.17%. Export-lifecycle pin fix is on current PR HEAD and requires its own final same-run A/B result before merge. Current 17.58 MB initial response and process-local SQLite store remain known boundaries; no parser-internal RSS or 500 MiB support claim.

### TCP next package

TCP-RESOURCE-01 is researched but not implemented. It will add per-flow/global byte and metadata budgets, adversarial reverse-order interval benchmarks, active-flow ceilings and explicit incomplete evidence. See `docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md` and methodology G9.


### TCP-PAGE-01 final verification (2026-12-02)

PR #15 code HEAD `a014fe4`: Parser CI 46906298847, Project Integrity 46906298631, benchmark job 143549594789 all passed. Fixed 100 MiB corpus (82,578 packets / 66 sessions) full JSON export 97,978,831 B in 2.694650 s with 1,480 chunks (hard limits 60 s / 6,081 chunks), 8.750 ms median server page query and 200 rows per page. Full packet/session/finding/stream/correlation parity true. Same-run two-repeat A/B: peak RSS -2.3348%, elapsed -0.7049%, report bytes unchanged. Active-export pin test ensures TTL/close/LRU cannot interrupt an in-flight export and defers DB cleanup. PR #15 still open pending the docs/state commit's own CI/Integrity and merge verification.

Next TCP-only package: TCP-RESOURCE-01 per-flow/global reassembly budgets, reverse-order interval complexity, active-flow limits and explicit incomplete evidence; see `docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md`. No WSL, no 500 MiB claim.


### Final TCP-PAGE-01 latest-head rerun (2026-12-02)

Latest tested docs/code head `cb6fd7a`: Parser CI `46908537510` and Project Integrity `46908537590` both passed; Python 3.10–3.13 each 182 passed / 2 skipped. The full 100 MiB workflow passed. Fixed PCAP SHA `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`, 82,578 packets / 66 sessions; full JSON 97,978,831 B exported in 1.529344 s / 1,480 chunks, 4.808 ms median page query, 200 rows/page. Same-run A/B: peak RSS 855,308,288→835,383,296 B (-2.3296%), elapsed 16.904024→16.944871 s (+0.2416%, within 15%), report bytes unchanged and all parity true. Active export pin protects report DB from TTL/close/LRU until transfer completes. PR #15 awaits one final status-sync commit check and exact-SHA merge.


### TCP-P0-B merged / TCP-P0-C started (2026-12-02)

PR #15 merged into main at `083e33c`. The 100 MiB report paging/export and active-export lifetime protections passed the exact-head pipeline and same-run A/B. Next package is TCP-RESOURCE-01: a fixed-seed adversarial interval insertion benchmark and semantic tests precede any production resource caps or data-structure replacement. See `docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md`; benchmark CI measures ordered/reverse/shuffled/sparse/overlap inputs in Full and Diagnostics-only modes. No WSL, no 500 MiB claim.


### TCP-RESOURCE-01 / PR #16

PR #15 server-side paging is merged to main at `083e33c`. PR #16 adds deterministic adversarial interval benchmarks (ordered/reverse/shuffled/sparse/overlap; Full + Diagnostics-only) and semantic tests before any production reassembler change. CI/Project Integrity status and current next steps live in `PROJECT_STATE.json` and docs/11.


### TCP-RESOURCE-01 measured baseline and next gate (2026-12-02)

The first 1k–8k adversarial run did not show a clear quadratic wall-time curve (maximum Full case ~53.7ms at 8k; adjacent observed exponents ~0.55–1.36). PR #16 CI now extends reverse/random patterns to 16k/32k/64k before any interval index replacement. Resource budget owner must be above the per-flow stream call: `analyze_sessions` for per-analysis, `analyze_capture_batch` for batch-global; see research §7.

### TCP resource benchmark and field-workflow handoff (2026-12-03)

PR #16 exact HEAD e4428ef passed Parser CI 46918217624 and Project Integrity 46918217684. At 64k, SortedContainers was ~47–50% faster for reverse-disjoint inputs but only ~3–8% faster for random shuffle. This is synthetic single-flow evidence; keep the built-in list production index and no runtime dependency. Full measurements and upstream caveats are in docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md.

Next: implement per-flow / per-analysis / per-batch TCP stream budgets and explicit incomplete evidence. User-facing field workflow requirements are documented in docs/22_现场排障工作流与风险定位产品要求.md. Current UI accepts separate PCAP/PCAPNG files and capture-point labels; ZIP/TAR extraction, generic deep-protocol selection and NAT tuple-translation-aware node localization are not delivered features.
### TCP resource benchmark and field-workflow handoff (2026-12-03)

PR #16 exact HEAD e4428ef passed Parser CI 46918217624 and Project Integrity 46918217684. At 64k, SortedContainers was ~47–50% faster for reverse-disjoint inputs but only ~3–8% faster for random shuffle. This is synthetic single-flow evidence; keep the built-in list production index and no runtime dependency. Full measurements and upstream caveats are in docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md.

Next: implement per-flow / per-analysis / per-batch TCP stream budgets and explicit incomplete evidence. User-facing field workflow requirements are documented in docs/22_现场排障工作流与风险定位产品要求.md. Current UI accepts separate PCAP/PCAPNG files and capture-point labels; ZIP/TAR extraction, generic deep-protocol selection and NAT tuple-translation-aware node localization are not delivered features.

### TCP-RESOURCE-02 implementation (2026-12-03)

The latest main has merged PR #16 at `6addfde`; main Parser CI and Project Integrity pass. The next TCP-only branch adds per-flow, per-analysis and cross-capture batch reassembly budgets plus machine-readable incomplete evidence. It preserves the production list interval index and adds no runtime sorted-container dependency. Exact PR-head CI, 100 MiB parity/performance and no-limit regression checks are pending. See `PROJECT_STATE.json`, `docs/11_长期研发总控台.md §9.37` and `docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md §8`.


### TCP-RESOURCE-02 accepted; TCP-LIFECYCLE-01 next (2026-12-03)

PR #17 merged at `0719797470206a0fd47bf7bff4d8217756804a80`. Final head Parser CI `47072077690` / Project Integrity `47072077671` both passed. Four Python versions each 198 passed / 2 skipped. The 100 MiB A/B preserved every report parity field, reduced peak RSS 2.3419% and increased elapsed 2.8739% within the 15% gate. 100 MiB server paging/export and final 64k adversarial interval benchmark passed. Next TCP-only package is lifecycle correctness (offline EOF, FIN/RST late data, tuple reuse, cancel/reap, cleanup/soak); see `PROJECT_STATE.json` and docs/11 §9.38.


### TCP-LIFECYCLE-01 in progress (2026-12-03)

The next TCP-only work package makes offline capture EOF distinct from observed FIN/RST. Active branch: feat/tcp-lifecycle-01-offline-capture-boundary. Session JSON and UI now distinguish no close control observed, one-sided FIN, both FIN and RST while explicitly marking live socket state as not inferable from a PCAP alone. TShark PDML timeout is surfaced as a readable CLI error; a secondary version lookup timeout does not invalidate parsed packets. Exact-head CI and 100 MiB A/B are pending; see PROJECT_STATE.json, docs/11 §9.39 and the TCP resource/lifecycle research report §9.


### TCP-LIFECYCLE-01: offline capture boundary slice accepted (2026-12-03)

PR #19 merged at `15bf2d5`. Offline PCAP EOF is distinct from observed FIN/RST, with explicit caveats that live socket state cannot be inferred from a single capture. TShark PDML timeout has a readable CLI error; a secondary version lookup timeout does not invalidate parsed packets. Exact PR CI passed; the 100 MiB A/B preserved prior diagnostic parity and attributed all +30,175 report bytes to the new session metadata. The broader lifecycle package remains in progress (cleanup, fault injection and soak); see `PROJECT_STATE.json` and docs/11 §9.40.


Main post-merge CI for PR #19 was confirmed: Parser CI 47077318535 and Project Integrity 47077318681 both passed. The accepted offline EOF slice does not close the remaining TCP lifecycle cleanup/soak work.


## 有线调度通信运维（2026-12-10）

**当前主线：** TCP/PCAP 是共享底座；有线调度 IMS 的 SIP/SDP/RTP/RTCP/SCTP/Diameter POC 已进入 main，PR #39 已增加确定性注册、呼叫、分叉、早期媒体、媒体质量和释放场景回归语料。当前工作包仍为 **DISPATCH-IMS-D1**，不是生产验收。

- [端到端分析架构与下一阶段实施计划](docs/37_有线调度IMS端到端分析实施计划与架构更新.md)
- [当前全局复核基线](docs/35_有线调度通信运维全局复核与项目执行基线.md)
- [总体架构与端到端流程](docs/26_有线调度通信运维总体架构与端到端流程.md)
- [故障知识库与风险诊断规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [协议分析矩阵与验收计划](docs/28_有线调度协议分析矩阵与验收计划.md)
- [成熟工具语义对照](docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md)
- [Decoder Adapter ADR-36](docs/36_Decoder_Adapter候选评估与集成决策ADR.md)
- [本轮架构复核与会话交接](docs/conversations/2026-12-10_有线调度IMS架构增量复核与下一阶段路线.md)

### 当前状态与验收边界

- **本轮复核的 main 基线（PR #39 合并后、PR #40 文档同步前）：** 4191a64e60080a24ce91f3b46ff528733b4ea7a5。
- **最新已核验门禁：** Python 3.10–3.13、TShark 5.0.0 IMS synthetic oracle、Project Integrity、TCP 10 MiB benchmark 均 SUCCESS。
- **D1-A：** 授权脱敏现场 IMS 报文 frame/field/value/offset 对拍仍未完成；没有可用授权输入时保持 BLOCKED。
- **D1-B：** 已完成版本/源码/职责审计；基于 PR #39 合成语料的成熟工具同语料实际运行对照仍 OPEN。
- **D1-C：** Decoder Adapter ADR 仍是 PROPOSED；生产 decoder 保持 NOT_SELECTED。
- **知识库：** v1.5.0 共 20 条（12 active / 8 planned）；12 条 active 均为 synthetic regression only，field-confirmed=0、production-verified=0。
- **隐私：** 原始现场 PCAP 中出现过 SIP Digest 与明文 SNMP community；原件、认证材料、真实身份、敏感 AVP 和音频不得进入公开仓库、CI artifact 或普通日志。
- **产品体验：** 默认按一次通话的注册→呼叫信令→SDP→双向媒体→释放显示；先展示阶段、风险、证据和 1–3 项下一步，高级字段折叠展开。

生产解码器选型、现场规则确认和生产验收均未完成。

## 当前阶段（2026-12-11）

**产品基线：v0.3.1 本地 Preview。当前唯一实施工作包：DISPATCH-IMS-D2.1（抓包链路、LinkType、VLAN/SLL/SLL2 回归）。** 最新 main HEAD：`105c95f8d801c61d766e8c5ef0379dba5fac605e`。

- **D1-B 成熟工具运行对照已合入：** PR #43/#46 提供 TShark、sngrep、VoIPmonitor 对照；PR #50 合入 HOMER 11.0.367 + heplify 2.1.2 HEP ingest/query。main 合并提交 `06b8898fc152796b3673de1ce33819c329b2c84e` 的 HOMER run #11、Parser CI #616、Project Integrity #792 均 SUCCESS。
- **D2 规划已合入：** PR #49 / commit `105c95f8d801c61d766e8c5ef0379dba5fac605e`；详见 [D2 抓包链路与承载层扩展计划](docs/43_D2抓包链路与承载层扩展计划.md)。
- **D2.1 实施中：** clean-base PR [#53](https://github.com/yqh-core/netparse-ops-lab/pull/53)，head `6dd791cb200ea379c2accdb267794b52f31f399d`。扩展 Linux SLL v1 packet/hardware/address 元数据和截断/非法地址长度诊断，并补 QinQ/VLAN、SLL/SLL2 测试。Parser CI run #618、Project Integrity #796 最后回读仍在运行，未宣称通过。
- **VoIPmonitor 已验证的 synthetic connected media：** 5 CDR、1 connected CDR、4.0 秒 connected duration、3 RTP stream rows、2 RTCP nonzero rows；不是现场音频/终端播放验证。
- **HOMER 已验证的 synthetic HEP 流程：** PCAP replay → HEP → HOMER DuckLake 查询；使用隔离临时数据，不把 HOMER 当 raw-PCAP dissector。
- **D1-A 现场验证仍 BLOCKED：** 需要授权脱敏现场 PCAP 完成 protocol/frame/field/value/offset parity。原始抓包含 SIP Digest 与 SNMP community，不得进入公开 GitHub/CI。
- **D1-C 生产 decoder 仍 NOT_SELECTED：** 需完成 license、distribution、Windows/Linux、privacy、resource、timeout/cancel/cleanup/fallback ADR。
- **知识库：** v1.5.0 共 20 条（12 active / 8 planned）；12 条 active 目前全部 synthetic-only，field-confirmed=0、production-verified=0。

## 有线调度端到端架构与执行入口

- [产品化需求与统一业务分析流程](docs/39_有线调度通信运维产品化收敛与下一阶段执行基线.md)
- [协议矩阵与故障知识库规范](docs/28_有线调度协议分析矩阵与验收计划.md) · [风险/知识规则规范](docs/27_通信运维故障知识库与风险诊断规范.md)
- [D1-B HOMER HEP 运行验收](docs/41_D1B_HOMER_HEP_ingest_query对照计划与验收.md) · [连接媒体与 HEP 状态](docs/42_2026-12-11_D1B连接媒体与HOMER_HEP承接状态.md)
- [D2 抓包链路、分片与承载层计划](docs/43_D2抓包链路与承载层扩展计划.md)
- [2026-12-11 社区/工具与运维证据研究](docs/research/ims_dispatch_release_and_operator_evidence_refresh_2026-12-11.md) · [D2 成熟工具覆盖核验](docs/research/d2_capture_link_and_transport_tool_coverage_2026-12-11.md)
- [D2.2 IPv4/IPv6 分片事实与 clean-base 重建纪要](docs/conversations/2026-12-11_D2.2_IP分片事实首切片实现与接续纪要.md)
- [本会话架构复核与接续纪要](docs/conversations/2026-12-11_通信运维工具架构与D2接续纪要.md)
- [机器状态](PROJECT_STATE.json) · [长期研发总控台](docs/11_长期研发总控台.md)

