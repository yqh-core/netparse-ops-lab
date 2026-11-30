# TCP-FINDING-PARITY-01 — NetParse 与 TShark 的 TCP 发现级对照

状态：EXECUTED（1667 条连接，0 处 hard mismatch）  
日期：2026-11-30  
前置：TCP-SCALE-POC-01 已证明 ingestion 层一致（报文数 / 会话数），本轮验证 **TCP 发现层**是否一致。

## 1. 目的与边界

POC 只证明了「读得进来、算得一样快慢」。现场排障真正依赖的是**发现（finding）**：重传、乱序、重复 ACK、序列缺口、零窗口、RST/FIN。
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
- TShark 侧：**单次流式** `-T fields` 取所需字段（报文数、载荷、标志位、以及 `tcp.analysis.*` 判定列），内存与抓包体积无关。
- 连接配对键：`规范化四元组 + 初始序列号(ISN)`。四元组复用时双方都会切分代际，ISN 用于把同一代际对上；中途抓包双方都没有 ISN，同样能对上。
- 输出：文本摘要 + `--json` 完整报告（逐连接明细，含 NetParse 独有指标）。
- 回归测试：`work/NetParse-Ops-Lab/tests/test_tcp_finding_parity.py`（10 项，固定判定规则，不依赖抓包）。

## 3. 对照口径（两侧规则原文）

| 类别 | NetParse 规则 | TShark 规则 |
| --- | --- | --- |
| 报文数 / 载荷字节 | 逐包累加 `payload_length` | `tcp.len` 求和 |
| RST / FIN | 标志位事件 | 同 |
| 零窗口 | 通告窗口为 0 的报文 | `tcp.analysis.zero_window` |
| 重传 | 与已观测序列空间重叠（先到者为准） | 自身重组引擎分类，拆 fast/spurious |
| 重复 ACK | 连续纯 ACK 的 **(seq, ack, window) 三元组必须完全相同**，且对端仍有未确认数据 | 确认号不前进即计一次 |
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
POC 合成语料在改进口径后 soft delta 归零——说明此前 10/100 MiB 上那条 gap delta **不是**引擎分歧，而是两侧口径不同（NetParse 观测到缺口、TShark 推断丢包）。

**blind 30 处**全部来自"中途抓包未见初始序列号"的流：NetParse 在没有 ISN 时不给出序列空间结论，而 TShark 仍会基于 ACK/SACK 推断丢包。这类差异**不是谁对谁错，而是抓包能否支撑该结论**。

## 5. 本轮发现的产品级问题：重复 ACK 判定过严（K3）

证据：`127.0.0.1:3306 ↔ 127.0.0.1:50244` 等现场流，TShark 记 8 次重复 ACK，NetParse 记 0 次。
根因（`netparse/sessions.py`）：NetParse 要求连续纯 ACK 的 **(seq, ack, window) 三元组完全相同**且对端仍有未确认数据，
**接收端一旦做窗口更新，重复 ACK 计数即被清零**；TShark 只要求确认号不前进。

现场影响：**窗口更新期间发生的重复 ACK 会被漏报**——而"窗口更新 + 重复 ACK"正是快重传触发与接收窗口收缩的典型现场。
这会让"重复 ACK / 快重传"类诊断在现场漏掉，而不是报多。

建议（**待决策，未在本轮改判定规则**）：把重复 ACK 的判定拆成两个证据级别——
- `duplicate_ack`（观察事实）：确认号未前进且存在未确认数据，**不要求窗口相同**；
- `duplicate_ack_event`（RFC 5681 触发）：连续 3 次满足上一条，才升级为快重传候选。
这样"事实"与"触发"分层，与项目既有"候选不下结论"的原则一致，且现场可用性更高。

## 6. 复现

```bash
cd work/NetParse-Ops-Lab
python -m pytest -q tests/test_tcp_finding_parity.py
python tools/tcp_finding_parity.py --pcap samples/tcp_ops_lab.pcap
python tools/tcp_finding_parity.py --pcap <capture.pcap> --json out.json --fail-on-hard-mismatch
```

## 7. 仍未完成

- 对照只覆盖 TCP 固定头与常见 Options；IP 分片、IPv6 扩展头、隧道封装未纳入。
- 现场语料为**单机单点**抓包；多点关联、连接代际在多点抓包下的对照尚未做。
- 与 Wireshark GUI 的逐帧可视化复核未做（当前只对比计数与判定列）。
- **生产解析引擎仍未选定**；本轮结论是"两边在硬事实上等价"，不等于"可以换用 TShark"。
