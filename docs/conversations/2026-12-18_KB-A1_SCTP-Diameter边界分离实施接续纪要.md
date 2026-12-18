# 2026-12-18 · KB-A1 SCTP / Diameter 故障域分离实施接续

## 当前代码基线与分支
- 实施分支：`feat/kb-a1-sctp-diameter-rule-separation-2026-12-18`
- 基线 main HEAD：`5c4b718cf5161106b0fe481890eed44f8b82f6b4`（PR #305 最终状态同步）。
- 上一阶段 UX-02A 已 CLOSED；当前工作包 KB-A1。
- 本次没有使用 WSL；全部修改在 GitHub 分支上进行。

## KB-A1 决议
原 `SCTP-DIA-001` 同时承载 SCTP DATA reassembly 与 Diameter message/transaction，证据和动作混杂。现拆分：
- 新增 `SCTP-REASS-001` v1：只接收 `IMS_SCTP_DATA_*`，protocols=[SCTP]，检查 association/direction、TSN、B/E、重复/冲突、I-DATA 与 capture completeness。
- `SCTP-DIA-001` v1→v2：只接收 Diameter exact codes 与 `IMS_DIAMETER_MESSAGE_*`，protocols=[Diameter]，检查完整 PPID 46 user message、Diameter header/message/AVP framing、Application-ID/Command-Code/Hop-by-Hop/End-to-End/peer direction 与 Result-Code。
- Diameter payload 结构异常不再冒充 SCTP fragment reassembly；完整 SCTP user-message 缺片不再被展示成 Diameter transaction error。
- 目录版本由 1.8.0 升为 1.9.0；22 条规则，14 active、8 planned。所有 14 条 active 仍是 synthetic_regression_only；field_confirmed=0、production_verified=0。

## 本次代码/UI/test 改动
1. `work/NetParse-Ops-Lab/netparse/knowledge/ims_rules_v1.json`：SCTP / Diameter 规则拆分、owner 收敛、版本更新和各自最多 3 项初始检查。
2. `work/NetParse-Ops-Lab/netparse/communications.py`：SCTP reassembly 状态保留 `IMS_SCTP_DATA_*`；`resource_limit_or_empty`、`invalid_diameter_user_message`、`incomplete_diameter_stream` 改用 `IMS_DIAMETER_MESSAGE_*`。
3. `work/NetParse-Ops-Lab/tests/test_ims_protocols.py`：同一 capture 同时出现 SCTP incomplete 与 Diameter no-answer 时验证 rule_id/protocols 不串层；验证 malformed Diameter user message；更新 catalog 22 rules / 14 active；验证 exact code 与 prefix owner 不冲突。
4. `work/NetParse-Ops-Lab/web/index.html`：增加“承载与重组 / Transport & reassembly”Finding filter；Diameter filter 只呈现 Diameter code family；知识规则摘要显示 protocol layer；新增 SCTP/Diameter 中文 Finding copy。
5. `work/NetParse-Ops-Lab/tests/test_operator_first_ui.mjs`：覆盖新筛选项、中英文、规则层显示和 Finding 文案。

## 标准/开源调研
- RFC 9260：SCTP DATA/TSN/B/E 等用户消息重组语义；RFC 8260：I-DATA interleaving。
- RFC 6733：Hop-by-Hop 用于 request/answer 匹配；End-to-End 用于 duplicate detection。
- Wireshark SCTP display filter reference 做字段 oracle。
- sngrep 作为 SIP ladder UX 对照；其 TODO/Issue 仅构造负向测试，不用于市场频率推断。
- HOMER 11 作为 HEP ingest + DuckLake/Parquet + query/API 参考；AGPL-3.0 代码复用需独立 ADR，本轮不复制代码。
- 详细决策：[docs/97_KB-A1_SCTP重组与Diameter事务故障域分离_2026-12-18.md](../97_KB-A1_SCTP重组与Diameter事务故障域分离_2026-12-18.md)

## 当前门禁状态
- PR #306 已合并到 main：`751f482d6a1c1b1b9f82feeee6581b2d1dd4f22f`。
- Exact-head Parser CI #50249637942 与 Project Integrity #50249637938 均 SUCCESS；Python 3.10–3.13、TShark 5.0.0、10/100 MiB、分页/导出、session-facts A/B、adversarial 和 high-cardinality 区间测试全部通过。
- Merge-main Project Integrity #50251046945 SUCCESS；merge-main Parser CI #50251048237 在此纪要更新时 IN_PROGRESS，下一会话先确认最终结论。
- 不声称现场或生产验证；不上传真实 PCAP、号码、Call-ID、SIP URI、凭证、签名/密钥。

## 下一工作包
1. 确认 merge-main Parser CI #50251048237 SUCCESS；merge-main Project Integrity #50251046945 已成功。
2. KB-A2：为 14 条 active rule 补齐 test_case_ids、synthetic source case 和正/反/unknown/partial/wrong-direction 回归；按 exact code / longest prefix 做单规则 owner 验证。
3. KB-A3：每条规则整理 1–3 项真正优先的运维检查动作，详细字段放专家展开。
4. UX-02B/UX-03：通话、Dialog、Finding、Evidence frame 之间的导航和筛选状态恢复；scope/truncation 的首屏说明。


## KB-A1 完整关闭与 KB-A2 接续（2026-12-18）

- 当前 main HEAD：`751f482d6a1c1b1b9f82feeee6581b2d1dd4f22f`（PR #306 merge）。
- 合并后 main Parser CI #50251048237 / Project Integrity #50251046945 均 SUCCESS；精确 head Parser CI #50249637942 / Project Integrity #50249637938 均 SUCCESS。
- KB-A1 已 CLOSED；目录 v1.9.0（22 rules / 14 active / 8 planned），14 active 继续 synthetic-only。
- Windows 快速指南已增加“承载重组与 Diameter 事务”的用户操作说明：先分清捕获/重组完整性，再检查 Diameter framing/transaction，不把缺片直接解释为应用超时。
- 下一 READY 工作包：KB-A2，为所有 active rule 补 test_case_ids、synthetic source-case traceability，并覆盖 positive / negative / unknown / partial / wrong-direction。
