# NetParse Ops Lab · 数通协议运维解析工具（长期项目）

> 面向网络运维现场的**字段级**抓包解析工具。先把 TCP 做透，再延伸到其他协议的运维能力。
> 本仓库是项目的**全生命周期归档**：代码、版本包、调研评审、教学材料、方法论、决策记录与对话纪要。

---

## 1. 当前状态

| 项 | 值 |
| --- | --- |
| 当前版本 | **0.3.1 Preview**（2026-11-29） |
| 自动化测试 | **78 passed / 0 skipped**（本机装有 Wireshark 4.6.6；无 tshark 环境为 77 + 1 skip） |
| 字段级对拍 | 与 TShark 4.6.6：**值差 0 · 字节偏移差 0 · 帧差 0**（10 帧基线） |
| 协议覆盖 | Ethernet / VLAN / IPv4 / IPv6 / ARP / UDP / **TCP（字段级）** |
| 运维场景 | 12 类（中英双语诊断，含 expected signaling / RFC 依据 / 现场检查 / 判断边界） |
| 多点抓包 | 最多 8 份，连接代际识别 + 序列承载段关联 |
| TCP 流重组 | **阶段一**：序列空间双向重建（缺口 / 重叠 / 重传 / 乱序 / 歧义量化） |
| 线上蓝图 | https://kuy8x3hr.qwenwork.host/ （竞品调研与实施蓝图，含 0.3.0 / 0.3.1 验收章） |

## 2. 长期目标

1. **TCP 做透**：字段级解析 + 序列空间状态机 + 应用层分帧（HTTP/1.1、chunked）→ 形成可验收的生产级能力。
2. **证据链闭环**：每一条结论都能回溯到「字段值 + 字节偏移 + 规范条款 + 抓包上下文」。
3. **横向扩展**：按同一套字段契约与判定口径，依次覆盖 DNS / DHCP / SNMP / OSPF / BGP 等运维高频协议。
4. **可复现**：任何版本都能用同一份语料 + 同一套对拍脚本复现结论。

## 3. 目录结构

```
netparse-ops-lab/
├── README.md / README.en.md / CHANGELOG.md
├── docs/                     项目文档（本目录）
│   ├── 01_项目定位与长期目标.md
│   ├── 02_全生命周期管理.md
│   ├── 03_工作方法与工程约定.md
│   ├── 04_决策记录.md
│   ├── 05_版本演进与验收记录.md
│   ├── 06_对话纪要.md
│   ├── 07_路线图.md
│   ├── research/             调研报告评审与补强（md / docx / pdf）
│   ├── teaching/             TCP 教学材料（书稿 / 讲义 / 抓包 / hexdump）
│   └── blueprint/            线上蓝图页面源（index.html + 资源）
├── releases/                 全部历史版本交付包 + SHA256SUMS.txt
├── src/NetParse-Ops-Lab-v0.3.1/   当前主线源码树（完整，可直接运行）
├── assets/screenshots/       界面截图
├── tools/i18n/               双语术语库（Python + CSV）
└── scripts/verify_release.py 一键验收脚本（解压 → 跑测试 → 对拍 → 核对摘要）
```

## 4. 版本谱系

| 版本 | 来源 | 核心增量 | 验收 |
| --- | --- | --- | --- |
| 0.1.0 | 用户初版 | TCP 固定头/选项字段模型、会话分析、场景筛选、报告结构 | 27 tests |
| 0.2.0 | 协作迭代 | 双语术语层（78 字段 / 51 诊断 / 8 场景）、`field_id` 接入 | 34 tests |
| 0.2.2 | 用户迭代 | 连接代际（ISN）、simultaneous open、严格重复 ACK/快重传、多点关联收紧 | 50 tests |
| 0.3.0 | 协作迭代 | **TCP 双向流重组（阶段一）**、**TShark 字段级对拍 + 基线**、修复 tshark 适配器与依赖声明 | 65 tests |
| 0.3.1 | 用户迭代 | 首达字节优先、有符号偏移、歧义诊断、缺口总量口径、缺帧检测、Option 严格校验 | 78 tests |

> **归档说明**：0.1.0–0.3.1 的开发是在对话中迭代完成的，当时尚未建立 git 仓库。本仓库的 git 历史是**按里程碑回填**的集中归档，用于建立后续版本管理的基线，**不代表逐日提交**。真实产物（交付包、文档、截图）逐份校验并附 SHA-256。

## 5. 快速开始

```bash
# 解压当前主线并运行
cd src/NetParse-Ops-Lab-v0.3.1
python -m netparse analyze samples/tcp_ops_lab.pcap --pretty -o analysis.json
python -m netparse check
python -m netparse tshark samples/tcp_ops_lab.pcap -o tshark-pdml.json   # 需要本机 TShark
pytest -q

# 字段级对拍（需要 Wireshark/TShark 4.6.6，或回放仓库内基线）
python tools/diff_tshark.py samples/tcp_ops_lab.pcap --fail-on-mismatch
python tools/diff_tshark.py samples/tcp_ops_lab.pcap --golden golden/tcp_ops_lab.tshark-4.6.6.json

# 一键验收任意历史发布包
python scripts/verify_release.py releases/netparse_ops_lab_v0.3.1.zip
```

## 6. 仓库约定

- `main` 为当前主线；每个里程碑一个 tag（`v0.1.0` … `v0.3.1`），tag 与 `releases/` 中的交付包一一对应。
- 每次版本变更必须同时更新：`CHANGELOG.md`、`docs/05_版本演进与验收记录.md`、版本号文件与 `SHA256SUMS.txt`。
- 所有"结论"必须可复现：写入仓库的每条验收数据都附命令与环境说明。
- 明确区分**已实现 / 计划中 / 不可宣称**三类状态，文档中不得混用。

## 7. 相关交付物

| 交付物 | 位置 |
| --- | --- |
| 竞品调研与实施蓝图（线上） | https://kuy8x3hr.qwenwork.host/ |
| 调研报告评审与补强 | `docs/research/` |
| 《TCP 从抓包学》 | `docs/teaching/` |
| RCA 分析（RCA_55866_IMSI_dup_MAC_failure） | `docs/teaching/` |
| 双语术语库 | `tools/i18n/` |
