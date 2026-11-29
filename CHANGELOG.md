# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 风格与 SemVer 预发布约定。
`0.X.Y Preview`：`0.X` = 能力批次，`Y` = 该批次内修正级别。

## [0.3.1] — 2026-11-29

### 修复
- 流重组：重叠字节改为**按抓包到达顺序先到者优先**，后到低偏移段不再替换已观测字节；冲突单独记为 error。
- 流重组：无 SYN 的中途抓包改用**有符号序列号偏移**，锚点之前的后到段表示为负偏移，消除"近 4 GiB"假象。
- 流重组：迟到判定要求"低于此前最大结束位置**且贡献新字节**"，纯重复不再算乱序。
- 流重组：新增 `TCP_STREAM_SEQUENCE_AMBIGUOUS`，显式诊断恰好 2^31 的天然歧义。
- 流重组：新增 `gap_regions_total` / `gap_bytes_total` / `overlap_regions_total`，汇总口径不再被明细上限拉低。
- 对拍：检出单侧帧（缺帧/多帧），`--fail-on-mismatch` 下使其失败；Option 块严格校验非法十六进制/截断长度/越界；Option 起始偏移按位置差异报告。
- 适配：`engines/tshark.py` 在非 UTF-8 Windows 区域下不再崩溃；同时探测 `tshark` 与 `tshark.exe` 及标准安装路径。

### 新增
- 每段独立 SHA-256 且不整体入内存；缺口诊断附带相邻报文号。
- API 能力声明：TCP 流重组 `status: phase_1`，`not_implemented` 明列 IP 分片重组、应用层分帧、ICMP PMTU 解码、IPsec 解密。

### 验收
- 交付方 77 passed / 1 skipped（容器无 TShark）；独立复核 78 passed / 0 skipped。
- 实时与基线两条对拍路径：值差 0 / 字节偏移差 0 / 帧差 0。

## [0.3.0] — 2026-11-27

### 新增
- **TCP 双向流重组（阶段一）** `netparse/stream.py`：序列空间 mod 2^32、基准 ISN+1、缺口断开、重叠分类（相同/冲突）、乱序判定、连续片段与 SHA-256 预览；新增 5 个双语诊断码。
- **TShark 字段级对拍** `tools/diff_tshark.py` 与提交基线 `golden/tcp_ops_lab.tshark-4.6.6.json`；差异三分类。
- 会话卡片新增"字节流重组"面板。

### 修复
- `engines/tshark.py` 非 UTF-8 Windows 区域解码崩溃；tshark 仅靠 PATH 探测；测试依赖 `httpx` 未声明。

### 验收
- 65 项测试；对拍值差 0 / 偏移差 0；交付包解压后自测通过。

## [0.2.2] — 2026-11-27

### 新增
- 连接代际识别（ISN）、simultaneous open 处理、严格重复 ACK 与快重传判定（RFC 5681）、多点关联收紧（纯 ACK 指纹不足不合并）、最多 8 份抓包、语言切换保留已选场景。

### 验收
- 50 项测试。

## [0.2.0] — 2026-11

### 新增
- 双语术语层（78 字段 / 51 诊断 / 8 场景）、`field_id` 接入、`requirements.txt` 补 `httpx`、术语库 Python 与 CSV 评审表。

### 验收
- 34 项测试；样例 450 字段 0 漏翻。

## [0.1.0] — 2026-11

### 新增
- 首个可运行原型：TCP 固定头与选项字段模型（byte/bit offset、原始 HEX、字段↔字节高亮）、会话分析、运维场景筛选、报告结构、经典 PCAP 与基础 PCAPNG 读取。

### 验收
- 27 项自动化测试。
