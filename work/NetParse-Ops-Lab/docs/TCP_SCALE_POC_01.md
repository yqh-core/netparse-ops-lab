# TCP-SCALE-POC-01 — 可复现基准工具与运行规程

状态：HARNESS_ADDED / EXECUTION_PENDING  
日期：2026-11-30  
产品版本不变：v0.3.1 Preview

## 1. 本轮新增内容

- `tools/tcp_scale_poc.py`：无第三方依赖的确定性 Ethernet/IPv4/TCP PCAP 生成器和双引擎基准入口。
- `tests/test_tcp_scale_poc.py`：校验合成帧 IPv4 checksum、场景序列、样本可重复性、NetParse 解码与会话分析。
- `tools/__init__.py`：保证测试可稳定导入工具模块。

脚本会生成 PCAP，分别在隔离子进程中运行：
- `python`：当前 NetParse 的 `read_capture -> decode_packet -> analyze_sessions` 全量内存路径；
- `tshark`：本机 TShark `-T ek` 逐行读取路径。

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
- 先到达 FIN、后到达其序列空间之前的数据；
- RST；
- 相同四元组的新连接代际；
- 后续多流大批量 payload 用于规模测量。

注意：当前生成器覆盖了 FIN 到达顺序这一问题线索，但**还没有实现独立、可证明的 FIN/RST 重组状态机 oracle**。也尚未覆盖 IPv6、PCAPNG 多接口、截断包、复杂 TCP options、真实双向应用数据和 12 小时 soak。不得把这些未覆盖项目宣称为通过。

## 4. 当前对比范围与解释边界

这是第一阶段 ingestion/scale POC：
- Python 基线完整读取 PCAP bytes、解析所有包、构建全部 ParsedPacket，并进行 session analysis；
- TShark 路径以 `-T ek` 输出并逐行消费，只统计识别到的 packet JSON 记录。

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

