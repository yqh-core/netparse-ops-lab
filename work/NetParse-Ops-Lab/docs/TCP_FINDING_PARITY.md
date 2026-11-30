# TCP-FINDING-PARITY-01 — NetParse 与 TShark 的 TCP 发现级对照

状态：EXECUTED（1667 条连接，0 处 hard mismatch；RFC 5681 SACK 替代分支已补实现，现场差异重跑待完成）  
日期：2026-11-30  
前置：TCP-SCALE-POC-01 已证明 ingestion 层一致（报文数 / 会话数），本轮验证 **TCP 发现层**是否一致。

## 1. 目的与边界

规模 POC 的 ingestion 证据只在 10 / 100 MiB 合成抓包上建立：两条 Python / TShark 路径的报文数与会话数一致；500 MiB 时 Python 路径在 6 GB 地址空间上限下 MemoryError，只有 TShark 路径完成。因此 500 MiB 不能声称双边 parity。现场排障真正依赖的是**发现（finding）**：重传、乱序、重复 ACK、序列缺口、零窗口、RST/FIN。
如果两边对这些发现的判定不同，那么"用 TShark 对拍"就只是校验了字段，没校验了结论。

因此本轮做的是**逐连接、逐发现类别**的对照，并把差异分成三类，避免"一个数字不一样"被笼统地当成 bug 或被笼统地忽略：

| 类别 | 含义 | 处理 |
| --- | --- | --- |
| **hard** | 两边必须一致的硬事实：连接集合、每连接报文数、载荷字节数、RST/FIN 事件数、零窗口事件数 | 不一致 = 引擎缺陷，必须修 |
| **soft** | 两侧规则不同导致的口径差：重传分类、重复 ACK 判定、乱序容忍、丢包推断、keep-alive 识别 | 记 delta 并写明**两侧规则原文**，可归因，不算缺陷 |
| **blind** | 本抓包**本身不支持**该结论（例如中途抓包没看到初始序列号，NetParse 无法计算序列空间缺口） | 单列为"能力盲区"，不算不一致 |

## 2. 工具

`work/NetParse-Ops-Lab/tools/tcp_finding_parity.py`

- NetParse 侧：直接复用生产链路 `read_capture -> decode_packet -> analyze_sessions`，不另写一套判定。
- TShark 侧：单次 `-T fields` 扫描，字段输出写入临时文件后逐行读取；Python 侧不再用 `capture_output=True` 缓存整份字段文本。设置子进程超时，退出路径自动关闭临时文件。对重复 ACK 额外记录帧号、时间、SEQ、ACK、原始窗口、SACK block 与 Window Update 标记。
- 连接配对键：`规范化四元组 + 初始序列号(ISN)`。四元组复用时双方都会切分代际，ISN 用于把同一代际对上；中途抓包双方都没有 ISN，同样能对上。
- 输出：文本摘要 + `--json` 完整报告（逐连接明细，含 NetParse 独有指标）。
- 回归测试库存：`tests/test_tcp_finding_parity.py` 12 项；`tests/test_tcp_duplicate_ack_rules.py` 23 项（SACK 协商、新 SACK、重叠/回绕、ACK baseline、greatest-ACK 检查、scoreboard 上限及 ACK advancement）；`tests/test_stream_reassembly.py` 共 19 项（保留 PR #3 FIN-gap / tuple reuse 覆盖，追加 PR #4 RST 先到、迟到 payload 的离线取证 oracle）。PR #4 四版本 CI 全量结果为 138 passed / 2 skipped。

## 3. 对照口径（两侧规则原文）

| 类别 | NetParse 规则 | TShark 规则 |
| --- | --- | --- |
| 报文数 / 载荷字节 | 逐包累加 `payload_length` | `tcp.len` 求和 |
| RST / FIN | 标志位事件 | 同 |
| 零窗口 | 通告窗口为 0 的报文 | `tcp.analysis.zero_window` |
| 重传 | 与已观测序列空间重叠（先到者为准） | 自身重组引擎分类，拆 fast/spurious |
| 重复 ACK | RFC 5681 Section 2：纯 ACK、无 SYN/FIN、ACK 等于最大累计 ACK、对端有未确认数据，且窗口与上一 incoming ACK 相同；若双方协商 SACK，可用此前未知的 SACK 信息替代窗口不变条件；SEG.SEQ 相等不是基础条件 | Wireshark 文档要求零 payload，非零且未变化的窗口**或**有效 SACK，且连接已建立、SYN/FIN/RST 关闭 |
| 乱序 | 落在尚未到达的序列空间之前的段 | 相对其重组窗口 |
| 缺口 | 序列空间实际缺口（`TCP_SEQUENCE_GAP_CANDIDATE` / `gap_regions_total`） | 推断丢包 `tcp.analysis.lost_segment` |
| keep-alive | 零载荷 ACK 且 seq = SND.NXT-1，且有匹配响应 | 直接识别 keep-alive 模式 |

## 4. 实测结果

| 抓包 | 连接数 | hard mismatch | soft delta | blind |
| --- | --- | --- | --- | --- |
| 内置样本 `samples/tcp_ops_lab.pcap` | 1 | **0** | 1 | 0 |
| POC 合成 10 MiB | 66 | **0** | 0 | 0 |
| POC 合成 100 MiB | 66 | **0** | 0 | 0 |
| 现场核心网抓包 A（异常时段） | 420 | **0** | 55 | 8 |
| 现场 IMS 抓包 B（正常时段） | 369 | **0** | 19 | 6 |
| 现场核心网抓包 C（正常时段） | 325 | **0** | 67 | 8 |
| 现场 IMS 抓包 D（异常时段） | 420 | **0** | 55 | 8 |
| **合计** | **1667** | **0** | **197** | **30** |

> 现场抓包按 `docs/16_安全与语料隐私治理.md` 留在本地语料目录，不入库；仓库只留工具、口径与聚合结论。

**soft delta 分布**：重复 ACK 78、缺口证据 58、keep-alive 55、乱序 4、重传 2。
这些数字是差异类别统计，不代表全部差异的具体触发条件已被逐帧证明。POC 合成语料上 gap delta 为 0；现场 gap 类差异仍需按 ACK/SACK 与抓包起点解释。重复 ACK 的旧根因归因已撤回，新的帧级证据采集用于逐条确认，不能再写成“窗口更新导致漏报”。

**blind 30 处**全部来自"中途抓包未见初始序列号"的流：NetParse 在没有 ISN 时不给出序列空间结论，而 TShark 仍会基于 ACK/SACK 推断丢包。这类差异**不是谁对谁错，而是抓包能否支撑该结论**。

## 5. 重复 ACK 差异：撤回旧归因，按标准重新对拍（K3）

实测基线：1667 条连接中 duplicate-ACK soft delta 共 78 条。此前报告将其归因于“窗口更新时重复计数被清零”，并称 TShark 只要求 ACK 不前进；**这一解释不符合 RFC 5681 与 Wireshark 文档，已撤回**。

### 5.1 标准与竞品规则核验

RFC 5681 Section 2 的基础重复 ACK 定义包含：接收 ACK 的一侧仍有未确认数据；ACK 不携带数据；SYN/FIN 关闭；ACK number 等于当前最大累计确认号；通告窗口与上一 ACK 相同。RFC 另允许支持 SACK 的 TCP 利用此前未知的 SACK 信息作为重复 ACK 依据。  
Wireshark TCP Analysis 文档对其 Duplicate ACK 标记说明为：零 payload；非零且未变化的窗口，**或**有效 SACK；连接状态已建立；SYN/FIN/RST 未设置。它并不是“只要 ACK 不前进”。

- RFC 5681 Section 2：<https://www.rfc-editor.org/rfc/rfc5681.html#section-2>
- Wireshark User’s Guide — TCP Analysis：<https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html>

### 5.2 已确认的 NetParse 规则问题与本次修正

旧代码将连续 ACK 的 `(SEG.SEQ, ACK, window)` 三元组要求完全相同。RFC 5681 的基础定义没有把 SEG.SEQ 相等列为判定条件，因此这是 NetParse 额外收紧的条件，可能造成差异。本次代码只移除这一项额外限制：

- 保留 ACK 等于当前最大累计 ACK 的判断；所有 ACK-bearing segment（包括携带 payload 的 ACK）都会更新 greatest-ACK / last-incoming-ACK-window 基线，但只有无 payload、SYN/FIN/RST 关闭的纯 ACK 才会被计作 duplicate ACK；
- 基础路径保留通告窗口不变条件，不把窗口变化自动算作重复 ACK；
- **SACK 新信息替代路径已实现**：只有两端在 SYN 中协商 SACK Permitted，且当前 ACK 携带此前未见的 SACK sequence-space 区间时，才可在窗口变化情况下构成 duplicate ACK；
- SACK 区间按 32 位回绕拆分比较，重复区间不算新增；每方向最多跟踪 4,096 个离散区间，超限后停止 SACK 替代推断并发出限制提示，直到累计 ACK 前进后重新建立 scoreboard。

### 5.3 78 条差异的正确处理方式

当前仍不能证明 78 条差异都由 SEG.SEQ 限制引起，也不能声称本次修改已经让现场计数与 TShark 一致。对拍工具已增强为记录两侧逐条证据：

- frame number / timestamp；
- raw SEG.SEQ / ACK / advertised window；
- SACK block count / left edge / right edge；
- TShark Window Update 标记；
- NetParse 产生重复 ACK 事件的 frame、duplicate count、判定理由（unchanged window / new SACK information）和 SACK blocks。

下一轮对原授权现场语料重跑后，按帧将差异归类为：SEG.SEQ 额外限制、SACK 新信息、窗口变化、未确认数据不可见、连接起点/观测位置偏差，或仍未解释。若不能逐帧对应，就保持 UNATTRIBUTED，不猜测根因。

## 6. 复现

```bash
cd work/NetParse-Ops-Lab
python -m pytest -q tests/test_tcp_finding_parity.py
python tools/tcp_finding_parity.py --pcap samples/tcp_ops_lab.pcap
python tools/tcp_finding_parity.py --pcap <capture.pcap> --json out.json --fail-on-hard-mismatch --tshark-timeout 900
```

## 7. 仍未完成

- 对照只覆盖当前 parser 支持的 IPv4 / TCP 固定头与常见 Options；IP 分片、IPv6 扩展头、隧道封装未纳入。
- SACK 新信息替代路径已实现并有确定性单元/会话级测试；原授权现场 PCAP 尚未重跑，无法证明旧 78 条 duplicate-ACK delta 已全部归因或现场计数已对齐。
- 现场语料为**单机单点**抓包；多点关联、连接代际在多点抓包下的对照尚未做。
- 与 Wireshark GUI 的逐帧可视化复核未做；当前是字段/事件对照，帧级输出用于下一轮调查。
- **生产解析引擎仍未选定**；零 hard mismatch 仅说明已定义的硬事实集合一致，不等于 TCP finding 完全等价或可以换用 TShark。


## 8. ACK-frame decision attribution (2026-12-01)

The parity path obtains TShark duplicate-ACK frames first, then asks NetParse to retain state-machine decision evidence only for those frame numbers plus frames NetParse itself classified as duplicate ACK. The normal application call to `analyze_sessions()` does not retain a full per-ACK decision history; verbose capture is opt-in.

For each retained ACK frame, NetParse records:
- frame / timestamp / direction / SEQ / ACK / raw advertised window;
- last incoming ACK number and last incoming advertised-window value;
- greatest cumulative ACK before the current segment and whether the current ACK matched it;
- peer next sequence and whether peer data was outstanding;
- payload length, flags and pure-ACK result;
- bilateral SACK negotiation, observed vs usable SACK blocks, and whether previously unseen SACK information was present;
- final state-machine decision and one exact reason code.

Reason codes include `first_ack_baseline`, `ack_advanced`, `ack_below_greatest`, `not_pure_ack`, `no_outstanding_data`, `no_previous_ack_window`, `unchanged_ack_window`, `new_sack_information`, `sack_not_negotiated`, `no_new_sack_information`, and `window_changed_without_new_sack`.

Each TShark duplicate-ACK frame is joined to NetParse's same-frame decision:
- `BOTH_CLASSIFIED_DUPLICATE_ACK`;
- `TSHARK_ONLY_NETPARSE_REJECTED` plus the exact NetParse rejection reason;
- `UNATTRIBUTED` when the frame number is invalid or no matching NetParse decision exists.
NetParse-only duplicate-ACK frames are also listed.

**Interpretation boundary:** this is an auditable explanation of NetParse's own state-machine decision for the matching frame. A reason such as `ack_below_greatest` or `no_new_sack_information` identifies the condition that rejected the frame in NetParse; it does not prove why a Wireshark version marked it, nor prove the underlying network cause. Missing mappings remain `UNATTRIBUTED`. The historical 78 soft deltas are not closed until the original four authorized PCAPs are rerun and their individual frame lists are reviewed.
