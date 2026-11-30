# Changelog

## Unreleased — 2026-11-30

### Added
- Versioned IANA TCP Option Kind registry snapshot (last updated 2026-11-12), covering all 256 Kind values with names, length rules and registration classes.
- Central TCP Option registry classification and exhaustive 65,024 Kind × Length boundary cases, representative truncation cases for every length-coded Kind, and EOL/NOP padding checks.
- Per-option IANA deployment notes for experimental, unauthorized-reserved and incompatible-assignment codepoints.

### Verification
- Local active workspace: 99 passed / 1 skipped; compileall passed.
- TShark 4.6.6 committed Golden: 10 frames; 0 value mismatch / 0 byte-position mismatch / 0 frame mismatch; 22 engine-only coverage fields.
- No product version bump or release tag. GitHub Actions remains blocked before readable job steps/logs; CI is not green.

# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 风格与 SemVer 预发布约定。
`0.X.Y Preview`：`0.X` = 能力批次，`Y` = 该批次内修正级别。

## [Unreleased] — NP-M1-01 TCP 字段与 Option 完善（2026-11-30）

### 新增
- 增加历史资料与制品追溯索引，明确已归档版本、缺失二进制制品、研究登记工作簿与原始对话导出的状态。
- 增加需求讨论追溯与长期研发总控台，冻结 TCP 优先策略及 M1 → M3 → M4 → M5 → M6 的执行顺序。
- 增加 389 条研究登记工作簿与 308 条早期报告的可搜索文本提取；原始 XLSX/DOCX 和历史预览图仍列为二进制补档项。
- 增加 docs/README.md 作为新接手者与持续交接的统一文档入口。
- 新建 PROJECT_STATE.json 机器可读基线和 work/NetParse-Ops-Lab 唯一活动工作树；原 src/v0.3.1 发布快照保持不变。
- 增加 docs/12–16：开发架构、每会话强制 GitHub 同步、成熟项目研究、新会话启动语句、安全与语料治理。
- 增加项目状态校验脚本、GitHub Actions CI 工作流、PR 模板、EditorConfig、敏感数据忽略规则和 UTF-8 根 README。
- 补充对话纪要、ADR 与路线图，明确 M2 流重组阶段一已交付但完整状态机仍未完成。

### 说明
- 本次为文档/归档提交，不改变已发布源码与版本包，不新增产品能力，不变更历史制品摘要。
- 原始对话全文与两项缺失二进制归档仍列为待补档，不将摘要或目录伪装成完整原始记录。


### 新增
- 活动工作树为 TCP AccECN Kind 172/174 增加 24-bit counter 解析、顺序映射、缩短形式/填充处理与初始 SYN 诊断。
- 增加 TCP Fast Open Length=2 空 Cookie 请求及偶数长度 6–18 Cookie 校验，并提示非法长度和非 SYN 场景。
- 畸形/截断 Option 的 Kind、Length、Value 与 EOL 后 padding 均保留在字段树。
- 活动工作树 test extra 显式约束 Starlette <1.0；CI 不再额外安装 httpx2。
- 修复 active worktree 下 README、TCP 字段覆盖、实现计划及 requirements 的 UTF-8 内容；不改历史 release snapshots。

### 验收记录
- 活动工作树 89 passed / 1 skipped（未安装 TShark，跳过实时对拍）。
- TShark 4.6.6 Golden：10 frames；value/byte-position/frame mismatch 均为 0；22 个 engine-only coverage fields。
- compileall 通过；pip check 发现独立环境冲突 moviepy 2.2.1 / Pillow 12.3.0，未改无关依赖。
- NP-M1-01 仍 IN_PROGRESS；stable field-ID schema、完整 IANA Kind×Length 测试、扩展授权语料和 clean-install matrix 未完成。

### 说明
- 本次只推进未发布活动工作树；不更新产品版本号、不创建 release tag、不修改 src/ 历史快照。


### 新增
- TCP Field Schema v1.0.0：增加 54 个稳定 field-type IDs，分层定义 wire、Option 语义、raw、registry、padding、derived 和 session-derived 字段。
- FieldNode 增加可选 schema_version；单抓包与多点报告增加 field_schema_version；重复 Option/SACK 字段使用稳定类型 ID + 帧内偏移/顺序区分。
- 增加运行时 Schema、JSON 镜像一致性测试、固定头 ID 测试、重复 SACK/AccECN 字段 ID 测试及已解码 Option 覆盖测试。

### 验收记录
- 当前活动工作树：93 passed / 1 skipped（实时 TShark 不可用）；compileall 通过。
- Golden 10 帧：value/byte-position/frame mismatch 均为 0；22 个 engine-only coverage fields。
- NP-M1-01 仍 IN_PROGRESS；IANA Kind×Length 完整矩阵、扩展授权语料、live TShark 和 clean env matrix 尚未完成。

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
