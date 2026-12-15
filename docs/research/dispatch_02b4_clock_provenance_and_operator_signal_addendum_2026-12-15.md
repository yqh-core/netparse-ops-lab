# 2026-12-15 · 02B.4 可信时间与开源运维信号增补

**用途：** 为有线调度 RTP-stop 02B.4 提供时间来源、采集时钟与运维证据边界。  
**证据级别：** GitHub issue / maintainer 回复是可追溯工程案例，不是市场份额、故障发生率或目标现场根因统计。  
**产品基线：** `yqh-core/netparse-ops-lab`；02B.4 实施分支 `feat/dispatch-02b4-trusted-capture-clock-2026-12-15`；PR [#240](https://github.com/yqh-core/netparse-ops-lab/pull/240)。

## 1. 开源项目与运维案例复核

| 项目/记录 | 创建/更新与当前状态（2026-12-15复核） | 可复用的工程信号 | NetParse 的处理 |
|---|---|---|---|
| [HOMER #1160](https://github.com/sipcapture/homer/issues/1160) | 2026-12-12 创建；12-14 关闭；12-15 maintainer 回复称修复进入 11.0.392，版本 bump/tag 当时仍待完成 | writer schema 变更后，DuckLake compaction 遇到旧/新 Parquet schema 不一致，可导致重启循环 | 将存储 schema/version/compaction 作为独立 storage/query 故障域；不把它归为网络丢包 |
| [HOMER #1162](https://github.com/sipcapture/homer/issues/1162) 与 [PR #1164](https://github.com/sipcapture/homer/pull/1164) | #1162 于 12-14 关闭；PR #1164 于 12-14 合并 | DuckDB settings WAL 中的 DDL migration 在异常退出后 replay 失败；修复增加 migration 后 CHECKPOINT 与不可重放 WAL 隔离恢复 | 需区分采集/解析成功与存储/WAL/restart 失败；保留 ingest/write/query 各阶段状态 |
| [heplify #422](https://github.com/sipcapture/heplify/issues/422) | 2026-12-02 创建；当前 OPEN，最近回复为“将检查” | SIPRTCP 模式过滤器可能把大量 RTP UDP 包送入 RTCP 用户态解析，报告 CPU 7–9 倍上升与 rtcp_fail 计数暴涨 | 采集过滤范围与解析器拒绝计数必须分开；高负载/过滤错误不应被误判成网络 QoS 故障 |
| [heplify #411](https://github.com/sipcapture/heplify/issues/411) | 2026-11-12 创建；11-25 关闭 | UDP SIP 分片未被正确重组/转发的用户案例 | 保留 IP fragment visibility 与应用层 SIP completeness 独立状态；旧版本案例不等同当前版本缺陷 |
| [VoIPmonitor #142](https://github.com/voipmonitor/sniffer/issues/142) | 2026-11-03 创建；当前 OPEN | IPFIX SIP-over-UDP 解析把 UDP checksum 误当 SIP length，约 1% 记录被截断；用户附带了自行构建并验证的解析补丁，覆盖 IPv4 options 与 IPv6 | 对 IPFIX variable-length record、IPv4 IHL、IPv6 header、UDP length 与应用负载边界做独立 fixture；在没有复现前不声称本项目存在同一 bug |
| [VoIPmonitor #143](https://github.com/voipmonitor/sniffer/issues/143) | 2026-11-17 创建；当前 OPEN | REGISTER 批量写入缺少 transaction，重试触发重复键并可能卡住存储队列 | KB 需区分 SIP REGISTER 在 PCAP 中存在、解析器已解析、后端已持久化、UI 已可查询等阶段 |
| [VoIPmonitor #117](https://github.com/voipmonitor/sniffer/issues/117) | 2025-01 创建；2025-02 更新；无近期活动 | CDR/录音指标与实际通话体验不一致，作者怀疑高负载下数据处理延迟 | 作为历史“测量/展示与现场体验不一致”案例；不当作当前故障频率证据 |
| [PcapPlusPlus #1979](https://github.com/seladb/PcapPlusPlus/issues/1979) | 2025-09-29 创建；2025-12-03 更新；OPEN | TAP 双向采集场景中 FIN 之后仍出现数据帧，重组器可能忽略 late data | TCP 回归必须区分 FIN 观察顺序、序列空间、half-close、tuple reuse 和采集乱序；不要把 FIN 所在帧简单当作数据流结束 |
| [sngrep #466](https://github.com/irontec/sngrep/issues/466) | 2023-12 创建；2023-12 更新；OPEN | 一个 TCP stream 中可包含多条 SIP message，不能把 packet/segment 等同 SIP message | 沿用 TCP byte-stream framing 与 Content-Length；不会以单包为一条 SIP 消息 |

## 2. 对产品流程的直接结论

这些案例共同说明：用户看到的“没有响应”“记录缺失”“媒体质量差”可能出现在不同阶段。NetParse 的短报告应按以下顺序给结论：

1. **采集是否可信：** capture、Section/interface、方向、snaplen、过滤、丢弃、截断、时间戳完整度和 recorder continuity。
2. **协议事实是什么：** 先保留原始帧与字节范围，再展示 IP/传输层/SIP/SDP/RTP/RTCP 解析结果。
3. **数据链路在哪一步停止：** raw capture → decode/reassembly → normalized finding → HEP/ingest → storage/query → GUI/CDR。
4. **能证明到哪一步：** 明确区分 OBSERVED、DERIVED、HYPOTHESIS；Severity、Confidence、Capture Completeness 分开。
5. **给 1–3 项下一步：** 先检查最可能且可验证的环节，不让普通运维用户面对一整页专家字段。

不因上游 issue 直接添加 active KB 规则。只有本项目中可复现的确定性测试、独立技术佐证与具体运维价值同时成立，才进入 implementation gate。

## 3. 02B.4 时间信任边界

### 必须分开的两种时间

- **可信 host UTC：** 用于签名记录、密钥、collector registry 和策略的 issued/expiry/not-before/not-after 检查。来源是应用启动时注入的 host-managed time source，不能从请求、PCAP 或客户端 `now` 取得。
- **capture clock calibration：** 描述特定 capture digest + PCAPNG Section/interface 的原始 timestamp 如何映射到 reference clock，且必须有签名、注册身份、offset、uncertainty、resolution、evidence refs 和有效期。

PCAP timestamp precision、PCAPNG `if_tsoffset`、本地时区、packet arrival delta 都不能单独证明 UTC 同步。跨 PTP/TAI/UTC 的自动换算暂不支持，必须等待独立可审计的 time-scale conversion evidence。

### 本次代码最小切片

PR #240 新增 `netparse.capture_clock_trust`：
- Host-injected `TrustedUtcTimeSource` / `TrustedUtcReading`。
- Purpose-separated signed record `capture_clock_calibration`，密钥只能通过原有 allowlist + host secret source 解析。
- HMAC 验证时同时检查 host UTC uncertainty interval 两端；密钥和签名记录必须在整个不确定度区间内有效。
- 精确绑定 input SHA-256、capture_id、Section/interface、collector、sensor 与 host-provided site。
- 复用原 `ClockEvidence`，只接受已验证 UTC→UTC 校准、匹配 timestamp resolution 且覆盖观测窗口两端的 evidence。
- 原始 capture timestamp 不改写；标准输出同时保留 raw 证据与派生 UTC assessment time。

本切片不接入生产 `service.py` / NOC，不启用 RTP-stop candidate；不实现云 KMS/Vault 具体供应商 adapter；不宣称现场验证或生产验收。合并门槛以 PR #240 exact-head Parser CI / Project Integrity 与 main post-merge 检查为准。

## 4. 工具整合边界

- **Wireshark/TShark：** 字段、值、byte offset 与标准协议行为对照；不能替代采集完整性证明。
- **sngrep：** SIP call list / ladder 的工作流对照；不是完整 TCP/SIP parser oracle。
- **heplify：** 采集 agent 与 HEP 转发；其 BPF、drop、CPU 与 protocol counters 应作为 capture/ingest telemetry，不作为 raw PCAP 的等价替代。
- **HOMER：** HEP ingest、decode、writer、storage、query 生命周期参考；不把轻量 local-first 工具扩成大数据湖。
- **VoIPmonitor：** capture-first、NIC/drop、CDR 与媒体质量交叉核对；不将单一 CDR/MOS 指标当作线路根因。
- **PcapPlusPlus：** 作为 TCP reassembly 反例/边界测试来源，不直接引入依赖；先审查许可证、平台、安全与资源影响。

## 5. 验收和后续顺序

当前顺序不变：
1. 完成 02B.4 host UTC 与 capture clock provenance，保留 fail-closed；
2. 02B.5 exact Dialog/Fork/SDP revision/MediaLeg runtime wiring；
3. 02B.6 fail-closed Finding/NOC；
4. 02B.7 integrated positive/negative/unknown/ambiguous/revoked/expired/clock/scope/drop/privacy/resource tests；
5. Stage 02B 全部关闭后，再进行 D2.5-B1 failure-domain-aware Finding/KB 清理与扩展。

**公开证据边界：** 以上 issue 是可追溯的案例样本，不能被表述成各类故障的市场占比、故障率或 NetParse 现场根因统计。任何未经授权的 PCAP、通话标识、凭据、社区串或语音载荷均不得写入公开仓库。


## 6. New SIP/RTP workflow comparator: SIPNAB (2026-12-15)

**Repository:** [NormB/sipnab](https://github.com/NormB/sipnab)  
**Snapshot:** version 0.5.293 in Cargo.toml / changelog dated 2026-12-15; MIT OR Apache-2.0. The project explicitly identifies itself as pre-1.0 and warns that its public API/CLI may change before 1.0. It is therefore a valuable optional black-box workflow comparator, not a runtime dependency or a stable integration contract.

### What is useful to benchmark

- One local-first binary can inspect PCAP, live interfaces and HEP signaling; it offers TUI, CLI, JSON/report output, REST, Prometheus and optional MCP tools.
- The operator journey starts with a list of calls, filters failed/poor calls, then opens one call report with SIP transactions, media streams, timing and evidence frames. This is a useful example of progressively disclosed complexity.
- Its MCP design has a small core bundle for the questions that explain one call, and named optional bundles such as signaling, captures, media and server. The docs explain that registering every tool costs context before an agent asks a question. NetParse should retain the same product principle: default surface small, expert functions opt-in.
- It exposes capture health separately from call-level analysis. Metrics include captured packets, kernel/interface drops, undecodable frames, invalid timestamps and reassembly timeouts. These should be compared against NetParse's L0 capture completeness and transport Findings, not treated as interchangeable data.
- HEP provides signaling, not RTP audio. A HEP-only observation must not be presented as a complete media capture.

### Issue-to-test lessons (do not equate upstream cases with NetParse bugs)

| SIPNAB issue | Maintainer resolution / status | NetParse implication |
|---|---|---|
| [#926 · BPF excludes non-first fragments](https://github.com/NormB/sipnab/issues/926) | Closed 2026-11-26; maintainer says generated-filter fragment handling and incomplete-IP-datagram counters shipped in 0.5.276. User-supplied port filters remain exactly as supplied but get a warning. | Zero kernel/interface drop counters do not prove filter visibility. Add/retain fragment visibility and filter-scope warnings; distinguish filtered absence from packet loss. |
| [#969 · selected RTP leg WAV export](https://github.com/NormB/sipnab/issues/969) | Closed 2026-12-01; fixed in PR #973 and released in 0.5.280. A selected media leg is exported alone; whole-call export remains distinct. | Keep export selection bound to exact MediaLeg/epoch and test one-way/multi-leg calls so a UI selection cannot silently broaden the export. |
| [#617 · OpenSIPS topology-hiding Call-ID mapping](https://github.com/NormB/sipnab/issues/617) | Closed 2026-11-03; shipped in 0.5.232 with explicit JSON-RPC mapping events from OpenSIPS and a correlation-method provenance (mapping, decoded, header, sdp, timing). | A future cross-B2BUA/topology correlation can consume an explicit trusted mapping, but must carry its own provenance, ambiguity handling, expiry and capture scope. Do not infer hidden Call-ID equivalence from string similarity or timing alone. |

### Comparison boundary and adoption decision

- Use SIPNAB's published PCAP samples and stable CLI reports as optional SIP/SDP/RTP black-box comparison cases after recording the exact binary version, build features and command line.
- It is not a substitute for TShark field/value/offset oracle; nor does a successful SIP call report establish field-PCAP parity, authorized field validation or production readiness.
- Its pre-1.0 CLI/API can change, and its scope is SIP/RTP rather than NetParse's generic Ethernet/IP/TCP/UDP/SCTP and multi-stage evidence pipeline. Keep it optional and pinned in a comparison harness only; do not add it as a runtime dependency.
- Reuse the user-facing interaction idea (short default call report, evidence drilldown, small MCP core bundle) without copying the growing feature surface or claiming feature parity.

Repository and issue states were checked through GitHub on 2026-12-15. Public issue samples are qualitative engineering evidence, not market-share or failure-rate statistics.
