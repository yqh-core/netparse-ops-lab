# TCP-SCALE-POC-01 — 可复现基准工具与运行规程

状态：EXECUTED（10 / 100 / 500 MiB 三档均有实测；Python / TShark ingestion parity 仅在 10 / 100 MiB 成立；500 MiB Python 路径 MemoryError；生产引擎仍未选定）  
日期：2026-11-30（执行）/ 2026-11-30（本次补录）  
产品版本不变：v0.3.1 Preview

## 1. 本轮新增内容

- `tools/tcp_scale_poc.py`：无第三方依赖的确定性 Ethernet/IPv4/TCP PCAP 生成器和双引擎基准入口。
- `tests/test_tcp_scale_poc.py`：校验合成帧 IPv4 checksum、场景序列、样本可重复性、NetParse 解码与会话分析。
- `tools/__init__.py`：保证测试可稳定导入工具模块。

脚本会生成 PCAP，分别在隔离子进程中运行：
- `python`：当前 NetParse 的 `read_capture -> decode_packet -> analyze_sessions` 全量内存路径；
- `tshark`：本机 TShark `-T fields -e frame.number -e tcp.stream` 逐行读取路径。

每个进程分别报告 wall time、packets/s、peak RSS 和 packet count；报告包含生成文件大小、报文数和 SHA-256。

## 2. 本地运行

在 `work/NetParse-Ops-Lab` 目录：

```bash
python -m pytest -q tests/test_tcp_scale_poc.py
python tools/tcp_scale_poc.py --sizes-mib 10
python tools/tcp_scale_poc.py --sizes-mib 10 100
python tools/tcp_scale_poc.py --sizes-mib 10 100 500
```

结果写入 `artifacts/tcp-scale-poc/report.json`，生成的 PCAP 也保存在同目录。不要把大体积生成文件提交进 Git；归档报告 JSON、机器环境和样本 SHA-256 即可。

如 TShark 未安装，脚本会将其记为 `UNAVAILABLE_OR_FAILED`，不会伪造对照结果。请记录 `tshark --version`、CPU、RAM、OS、Python 版本和存储类型。

## 3. 当前场景覆盖

合成前导样本包含：
- TCP 三次握手；
- 完全相同的数据重传；
- 乱序到达的数据；
- FIN 后同序列号 payload 的边界样本（这是控制序列空间重叠的异常样本，不是合法的 FIN 越过缺口乱序 oracle）；
- RST；
- 相同四元组的新连接代际；
- 后续多流大批量 payload 用于规模测量。

注意：原规模生成器的 FIN 后同序列号 payload 只是异常重叠样本，不能证明 FIN 越过缺口后迟到数据的正确处理。新增的 `tests/test_stream_reassembly.py::test_fin_arrives_before_missing_earlier_payload_and_gap_is_filled` 以确定性包序列验证：较高序列空间的 FIN 先于缺失的较低序列数据到达，后到数据填补缺口后得到连续 12-byte stream。`tests/test_tcp_scale_poc.py` 另断言相同四元组在新 SYN 后拆为 generation 1/2，并识别 `TCP_FOUR_TUPLE_REUSE` 与新代际 RST。以上是离线 PCAP 语义测试，不等同于在线 reassembly state-cache 生命周期验收。仍未覆盖 IPv6、PCAPNG 多接口、截断包、复杂 TCP options、真实双向应用数据和 12 小时 soak。不得把这些未覆盖项目宣称为通过。

## 4. 当前对比范围与解释边界

这是第一阶段 ingestion/scale POC：
- Python 基线完整读取 PCAP bytes、解析所有包、构建全部 ParsedPacket，并进行 session analysis；
- TShark 路径以 `-T fields` 逐行消费，每行一个报文，并取 `tcp.stream`（会话索引）做会话计数。

因此目前只能比较解析吞吐、峰值 RSS、报文计数；不能据此宣称两者 TCP 诊断语义完全等价。后续必须补齐：
1. 从 EK 字段构建统一会话/事件数据模型；
2. 对齐连接代际、方向、重传、spurious retransmission、duplicate ACK、乱序、gap、zero-window、RTT 等语义；
3. 对每个 finding 验证 frame number、timestamp 和原始报文回溯；
4. 加入超时、主动取消、子进程终止和临时文件清理验收；
5. 与 Wireshark/TShark、PcapAnalyzer 和 NetParse 在同一公开授权 PCAP 上完成操作任务对照。

## 5. 初步验收门槛（实验前冻结）

- **正确性门槛**：同一输入的 packet count 必须一致；任何诊断字段差异都要分类，不允许静默丢包。
- **证据门槛**：finding 必须能回溯 frame/time/flow；无法定位的统计只能标为摘要。
- **性能门槛**：在相同硬件和输入下，记录两引擎 wall time、packets/s、peak RSS；目标不是预设某个“快几倍”，而是确认大文件瓶颈与资源曲线。
- **稳定性门槛**：测试超时、进程失败、磁盘满/写失败和取消后的进程及临时文件清理。
- **产品门槛**：即使性能更好，若现有 NetParse 的会话证据和多点连接代际语义无法保留，也不能替换当前引擎。

## 6. 下一步

1. 先运行 10 MiB smoke，修正 harness 的环境和输出解析问题。
2. 再运行 100 MiB，检查 RSS 与吞吐曲线。
3. 只有 smoke 和 100 MiB 结果可靠后才运行 500 MiB，避免浪费机器资源。
4. 扩充真实授权样本和重组边界 oracle，完成语义对照。
5. 根据实测决定是否做 streaming adapter；生产引擎未选择。

## 7. 实测结果（2026-11-30，WSL2 Ubuntu 24.04，16 vCPU / 8 GB RAM，TShark 4.2.2，Python 3.12.3）

### 7.1 三档结果

| 档位 | 报文数 | Python 全量内存路径 | TShark 流式路径 | 内存倍数 | packet count parity |
| --- | --- | --- | --- | --- | --- |
| 10 MiB | 8,270 | 4.85 s / 1704 pkt/s / **300.0 MiB** RSS | 1.19 s / 6961 pkt/s / **18.7 MiB** RSS | 16x | ✅ 一致 |
| 100 MiB | 82,579 | 55.93 s / 1477 pkt/s / **2.74 GiB** RSS | 18.59 s / 4442 pkt/s / **18.5 MiB** RSS | **151x** | ✅ 一致 |
| 500 MiB | 412,839 | **MemoryError**（6 GB 地址空间上限下失败） | 472.0 s / 875 pkt/s / **18.7 MiB** RSS | — | Python 侧未完成 |

样本 SHA-256：

| 样本 | SHA-256 |
| --- | --- |
| 10 MiB | `d69f5ec1e09b53886a6e2be96cc5c985659359353cc8fd1c8d66e3f71ff1a124` |
| 100 MiB | `c4ecd310100452bee009e0c13ff72fb8147735d770014c20514f8fb29e231783` |
| 500 MiB | `35cb8b778d28a3d899278a8692b720f4760c8080e206a83204f5314be5b2be7f` |

合成样本三档预期均为 **66** 条会话。10 / 100 MiB 两档 Python 与 TShark 的 packet / session 计数实测一致；500 MiB 的 Python 进程未完成，因此该档只有 TShark 的 66 条会话结果，**没有双边 parity 结果**。

### 7.2 本轮修掉的两个 harness 缺陷

1. **TShark 计数恒为 0**：原实现用 `-T ek` 输出，却按 `-T json` 的 `layers` 字段解析，永远取不到包。改为 `-T fields -e frame.number -e tcp.stream` 后逐行计数，并顺带得到会话索引，parity 检查得以成立。
2. **峰值内存恒为空**：`resource` 仅存在于 POSIX，Windows 下回落为空；补 `GetProcessMemoryInfo` 实现后 Windows 也能出峰值内存。

### 7.3 可以下的结论

- **现架构的主要可见瓶颈是内存**：全量内存路径峰值 RSS 约为输入 PCAP 的 28–30 倍（10 MiB→300 MiB、100 MiB→2.74 GiB）；TShark 路径本次实测约 18.5–18.7 MiB RSS。该结论仅适用于这套合成语料与本机环境，不能外推为所有真实抓包的固定资源曲线。
- **500 MiB 是当前架构在本机的硬边界**：按实测线性外推需约 13.7 GiB，超出本机 8 GB；实测在 6 GB 地址空间上限下直接 MemoryError。流式路径在同样输入上完成，RSS 仍为 18.7 MiB。
- **有限 ingestion parity**：10 / 100 MiB 的 packet count 与 session count 一致；500 MiB Python MemoryError，不能判断该档双边计数是否一致。即便 10 / 100 MiB 通过，也不代表 TCP finding / stream reassembly 语义等价。

### 7.4 仍然不能下的结论（解释边界不变）

- 规模 POC 与发现级 POC 是两组不同证据。发现级报告现已对 1667 条连接比较硬事实与 TCP finding，结果为 0 hard mismatch、197 soft delta、30 blind；详见 `TCP_FINDING_PARITY.md`。软差异还需逐帧归因，不能等同于语义完全相同。
- 合成样本不含 IPv6、PCAPNG 多接口、截断包、复杂 TCP Options、真实双向应用数据与长时间 soak。
- TShark 规模基准版本为 4.2.2；发现级对照及仓库 Golden 的工具版本须分别记录，版本不同不能混作同一验收结果。
- **生产解析引擎仍未选定**：本轮证据支持继续研究流式架构，不等于 TShark 已成为生产内核。

### 7.5 归档范围

生成的三份 PCAP（10/100/500 MiB）**不入 Git**，只归档 `report.json`、机器环境与样本 SHA-256（见 `.gitignore`）。

## 8. 下一步的进展：TCP 发现级对照已完成

`TCP-FINDING-PARITY-01` 已执行：1667 条连接（合成 133 + 现场 1534），**hard mismatch 0 处**，
197 处 soft delta 按类别标记为规则/口径差异，但尚未全部逐帧归因；30 处为抓包本身不支持的结论（中途抓包无 ISN）。
详情与产品级发现（K3 重复 ACK 判定过严）见 `work/NetParse-Ops-Lab/docs/TCP_FINDING_PARITY.md`。

本工作包剩余未完成项：按 RFC 5681 修正基础重复 ACK 条件后，对原授权现场样本重跑并逐帧归因 78 条 duplicate-ACK soft delta；评估/实现 SACK 新信息例外；补足 FIN/RST 重组 oracle、取消/超时/临时文件清理和长时状态回收；再决定是否构建流式 adapter。**生产解析引擎仍未选定。**


## 8. Full vs diagnostics-only benchmark (2026-12-01)

The scale harness now supports `--mode-comparison`. It runs the same generated capture in isolated processes through the actual service entry point:
- `python_full`: `analyze_capture(..., tcp_mode="full")`;
- `python_diagnostics_only`: `analyze_capture(..., tcp_mode="diagnostics_only")`;
- optional TShark streaming baseline.

The measurement includes report JSON serialization, not only parsing. Per mode it records elapsed time, peak RSS, packet/session/TCP packet counts, serialized report bytes, stream finding counts and non-stream finding counts. The comparison reports packet/session/TCP count parity, non-stream finding parity, RSS reduction, time reduction and report-size reduction. Stream findings are deliberately reported separately because the two modes have different payload-content guarantees.

Run locally:
```bash
python tools/tcp_scale_poc.py --sizes-mib 10 --mode-comparison
python tools/tcp_scale_poc.py --sizes-mib 10 100 --mode-comparison
```

A mainline-only GitHub Actions job runs the 10 MiB comparison after the full Python matrix. It is not part of each Python version matrix and does not benchmark 100/500 MiB. The 100 MiB run should be performed only after reviewing 10 MiB memory and wall-time results; 500 MiB remains explicitly out of scope until a bounded/file-backed pipeline exists.

**Interpretation:** lower RSS in diagnostics-only demonstrates only the measured service mode on this deterministic synthetic corpus and runner. It does not prove 500 MiB support, field performance, or equivalent payload-content findings. Do not merge full vs diagnostics result into the old Python-vs-TShark ingestion parity table.


## 9. Mainline 10 MiB full-vs-diagnostics result (2026-12-01)

Run `46562108489`, deterministic capture:
- file bytes: 10,486,412
- packets: 8,270
- sessions: 66
- SHA-256: `d69f5ec1e09b53886a6e2be96cc5c985659359353cc8fd1c8d66e3f71ff1a124`

| Metric | full | diagnostics_only |
|---|---:|---:|
| elapsed | 8.794298 s | 8.459295 s |
| peak RSS | 1,316,491,264 B | 1,202,499,584 B |
| serialized JSON | 270,780,298 B | 245,271,601 B |
| packets / sessions / TCP packets | 8270 / 66 / 8270 | 8270 / 66 / 8270 |
| non-stream finding parity | true | true |

Diagnostics-only reduced peak RSS by 8.6587%, JSON bytes by 9.4204%, and elapsed time by 0.335003 s. This is a small synthetic corpus and one GitHub-hosted Ubuntu runner only. TShark was unavailable in the runner.

**Stop condition for larger benchmarks:** 10 MiB capture expands to 270.8 MB full JSON (25.8x input) and 245.3 MB diagnostics JSON (23.4x input). Do not run 100 MiB until component profiling identifies packet field tree, preview, session and serialization costs, and a compact packet-summary/on-demand-detail design is in place. No 500 MiB claim.


## 10. Report component profiler (2026-12-01)

The mode benchmark now profiles JSON components using `JSONEncoder.iterencode()` so it does not allocate a second giant JSON string. It reports:
- complete packet JSON bytes;
- packet metadata bytes excluding fields;
- nested FieldNode tree JSON bytes and share of full report;
- session JSON bytes;
- diagnostic/protocol count bytes;
- frame and payload preview byte counts;
- total FieldNode count, average/max top-level fields per packet, repeated description character count and raw-hex character count.

The profiler is diagnostic overhead and is excluded from the reported service elapsed time; peak RSS is captured immediately after full report serialization and before component profiling. This isolates the original service/JSON peak from the profiler's own work.

The next 10 MiB run should establish whether FieldNode trees, frame previews, or session evidence dominate. Do not attempt 100 MiB before this breakdown and an API/UI packet-detail design.
