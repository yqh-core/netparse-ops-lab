# KB-A1 · SCTP 承载重组与 Diameter 应用事务故障域分离（2026-12-18）

## 决议

**将原混合规则 `SCTP-DIA-001` 拆成两条职责单一的 active 规则，不改协议解析算法：**

| 规则 | 覆盖对象 | 诊断码归属 | 用户先检查什么 |
|---|---|---|---|
| `SCTP-REASS-001`（新增） | SCTP DATA 用户消息重组 | `IMS_SCTP_DATA_*` | 双向关联可见性、TSN 与 B/E 连续性、重复/冲突与 I-DATA |
| `SCTP-DIA-001`（v1 → v2） | 已重组 Diameter 用户消息的结构与 Request/Answer 事务 | `IMS_DIAMETER_*`、`IMS_DIAMETER_MESSAGE_*` | Diameter 长度/AVP 边界、事务身份/方向、Result-Code 与 HSS/AS 记录 |

规则 ID 保留 `SCTP-DIA-001`，避免历史 Finding 引用失效；版本升为 2，明确其协议归属为 Diameter。新增 `SCTP-REASS-001` v1，协议归属为 SCTP。目录从 v1.8.0 升至 v1.9.0；规则总数从 21 变为 22，active 从 13 变为 14，planned 仍为 8。**这只是把已有诊断事实正确分配到规则，不代表新增了现场验证或生产成熟度。**

## 为什么要拆

### 1. 两层触发事实不同

- SCTP 承载层判断：DATA/I-DATA chunk 是否可在同一 capture-local association generation 与方向内按 TSN、B/E 和 stream/message 上下文重组。缺片、孤立片、冲突 TSN、资源上限和当前版本未支持 I-DATA，均属于 SCTP 重组事实。
- Diameter 应用层判断：只有完整的 PPID 46 SCTP user message 才交给 Diameter parser；随后检查 Diameter header/Message-Length/AVP 结构，以及 Request/Answer 的 Application-ID、Command-Code、Hop-by-Hop、方向/peer 与 End-to-End 一致性、Result-Code。
- 因此，“SCTP 分片不完整”和“Diameter 没有 Answer / Answer 标识不匹配 / Result-Code 失败”不是同一个故障根因，也不是同一套运维动作。

### 2. 新诊断码边界

| 码族 | 产生条件 | 规则 |
|---|---|---|
| `IMS_SCTP_DATA_UNSUPPORTED_IDATA` | 捕获到 I-DATA interleaving，当前实现明确不支持 | `SCTP-REASS-001` |
| `IMS_SCTP_DATA_CONFLICTING_TSN` | 相同 TSN 对应不同 DATA/I-DATA 元数据或内容 | `SCTP-REASS-001` |
| `IMS_SCTP_DATA_INCOMPLETE_USER_MESSAGE` / `ORPHAN_FRAGMENT` | DATA B/E 分片序列不完整，或未捕获到 B(beginning) | `SCTP-REASS-001` |
| `IMS_SCTP_DATA_RESOURCE_LIMIT` | association/chunk/user-message 受资源上限保护 | `SCTP-REASS-001` |
| `IMS_DIAMETER_MESSAGE_INVALID_DIAMETER_USER_MESSAGE` | SCTP user message 已重组，但 Diameter version/header/message parse 失败 | `SCTP-DIA-001` |
| `IMS_DIAMETER_MESSAGE_INCOMPLETE_DIAMETER_STREAM` | 完整 user message 中的 Diameter message boundary 后仍有不完整尾部 | `SCTP-DIA-001` |
| `IMS_DIAMETER_MESSAGE_RESOURCE_LIMIT_OR_EMPTY` | Diameter user message 空或达到 2 MiB 消息上限 | `SCTP-DIA-001` |
| `IMS_DIAMETER_END_TO_END_MISMATCH` / `NO_ANSWER` / `INFORMATIONAL_RESULT` / `REDIRECT_INDICATION` / `RESULT_FAILURE` | Diameter 事务关联与结果分类 | `SCTP-DIA-001` |

### 3. 明确不推断

- 抓包中没有观察到 SCTP fragment，不等于对端没发，也不等于网络丢包。
- 没捕获 INIT/INIT-ACK 时，association handshake context 是 mid-capture/incomplete；不把它伪装成已确认的完整 association。
- I-DATA 当前标记 unsupported，不把 unsupported 伪装成丢包、乱序或 Diameter 故障。
- Diameter Request 没有 Answer 可能是 Answer 在捕获窗口外或其他观测点；不得直接断言 HSS/AS 超时。
- RFC 6733 的 1xxx informational 与 redirect 结果是流程语义，不作为普通终态失败。
- Technical severity / confidence / evidence completeness / business impact 继续独立；business impact 和 evidence completeness 无额外证据仍为 unknown。
- 14 条 active 规则全部仍为 `synthetic_regression_only`；field-confirmed=0、production-verified=0。

## 成熟标准与开源对照

### RFC / Wireshark

- [RFC 9260 — SCTP](https://www.rfc-editor.org/rfc/rfc9260)：DATA chunk 的 TSN 与 B/E fragment 规则定义用户消息重组边界；unordered U bit 影响 SSN 处理。RFC 9260 是当前 SCTP 基础规范，诊断文案不再把 RFC 4960 单独写成现行主标准。
- [RFC 8260 — SCTP Stream Schedulers and User Message Interleaving](https://www.rfc-editor.org/rfc/rfc8260)：I-DATA/message interleaving 是独立扩展；当前 POC 不实现该扩展时应标注 unsupported，而不是合成完整消息。
- [RFC 6733 — Diameter Base Protocol](https://www.rfc-editor.org/rfc/rfc6733)：Hop-by-Hop Identifier 用于 Request/Answer 匹配；End-to-End Identifier 用于 duplicate detection，答案必须按请求对应值回送。两者职责不可合并成一个含糊“transaction ID”。
- [Wireshark SCTP display filter reference](https://www.wireshark.org/docs/dfref/s/sctp.html)：保留 TSN、SACK acknowledgement 与 chunk 层字段作为字段级 oracle；NetParse 只做简化故障判断，不复制整个 dissector。

### 开源工具工作流

- [sngrep](https://github.com/irontec/sngrep) 是终端 SIP Call-Flow 浏览器/PCAP 查看器，适合对照 SIP 消息列表、Dialog 与时间顺序；它不是 SCTP/Diameter 事务诊断器。其 [上游 TODO](https://github.com/irontec/sngrep/blob/master/TODO) 仍记录 IP fragmentation/TCP segmentation 顺序依赖、PSH 作为 SIP message boundary 的限制，以及长时间运行内存占用问题；[Issue #408](https://github.com/irontec/sngrep/issues/408) 是 Call Flow 次序问题的一个案例。该 issue 不是故障频率统计。
- [HOMER 11](https://sipcapture.github.io/homer/) / [homer11 source](https://github.com/sipcapture/homer/tree/homer11) 是 HEP ingest、DuckLake/Parquet storage、查询/API 的电信可观测平台；适合借鉴 capture/search/observation-point 组织，不是离线 PCAP 解码库。其 AGPL-3.0 代码复用需单独许可证 ADR，本轮不复制代码。
- 工具整合策略：TShark/Wireshark 提供字段 oracle；sngrep 对照 SIP ladder 的易读性与反例；HOMER 对照多观察点采集/查询架构。NetParse 继续专注本地 PCAP → 通话/事务证据 → 常见故障边界 → 少量排查动作。

## 本轮代码与回归

- `ims_rules_v1.json`：catalog v1.9.0，22 条规则、14 active、8 planned。
- `communications.py`：仅对 SCTP 重组事实产生 `IMS_SCTP_DATA_*`；完整 user message 的 Diameter parsing errors 改为 `IMS_DIAMETER_MESSAGE_*`。
- `test_ims_protocols.py`：验证 SCTP gap 与 Diameter no-answer 同一抓包中仍映射到不同规则；验证 malformed Diameter message 不落入 SCTP reassembly 规则；验证目录版本、rule owner 和 prefix owner。
- `web/index.html`：增加“承载与重组 / Transport & reassembly”筛选项；Diameter 筛选只展示 Diameter 码族；知识规则 metadata 同时显示协议层；新诊断有中文用户文案。
- 本 PR 的完整 Parser CI / TShark 5.0.0 / Project Integrity 与 merge-main gates 仍以 Actions 实际结果为准。未声称现场/生产验证。

## 下一批顺序

1. **KB-A2**：补齐 active 规则的 `test_case_ids`、正例/反例/unknown 追溯；测试 exact-code 与 longest-prefix 只能命中一条规则。
2. **KB-A3**：按“先看什么 / 正常是什么 / 下一步去哪查”重整 1–3 项优先检查；详细字段放专家展开，不改短清单的协议依据。
3. **UX-02B**：补证据帧与诊断卡/事务/通话时间线之间的双向导航，并让筛选条件能恢复、清除且不覆盖原始报告。


## GitHub 验收与合并记录

- PR #306：https://github.com/yqh-core/netparse-ops-lab/pull/306
- 合并提交：`751f482d6a1c1b1b9f82feeee6581b2d1dd4f22f`
- Exact-head Parser CI #50249637942 SUCCESS；Project Integrity #50249637938 SUCCESS。
- Exact-head Parser CI 包含 Python 3.10–3.13、UI/JS 回归、TShark 5.0.0、10 MiB 模式对照与按需详情、100 MiB 全量/分页/导出、session-facts A/B、adversarial 和 high-cardinality 区间测试，全部 SUCCESS。
- Merge-main Project Integrity #50251046945 与 Parser CI #50251048237 均 SUCCESS。KB-A1 可正式关闭，下一工作包 KB-A2。
- 本规则拆分没有提升现场或生产成熟度：14 active 继续 synthetic_regression_only。


## 最终状态（2026-12-18）

- PR #306 merge-main Parser CI #50251048237：SUCCESS。
- PR #306 merge-main Project Integrity #50251046945：SUCCESS。
- KB-A1 CLOSED；catalog 维持 v1.9.0 / 22 rules / 14 active / 8 planned。
- 下一工作包 KB-A2：14 条 active 的正例、反例、unknown/partial/wrong-direction 与 test_case_ids/source-case traceability。
