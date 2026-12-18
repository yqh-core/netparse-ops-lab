# 2026-12-18 · KB-A2 规则追溯与 Preview 使用入口优化接续纪要

## 会话恢复基线

- 仓库：yqh-core/netparse-ops-lab
- 本次工作分支：feat/kb-a2-traceability-preview-2026-12-18
- 开始时 main：3a1984c6175b09f5c51c5ede46f6aad989ce8ab8
- 开始时 main push CI：Parser CI 50253614625 SUCCESS；Project Integrity 50253614624 SUCCESS。
- 主工作树：work/NetParse-Ops-Lab
- 本轮工作包：KB-A2 / active rule traceability + regression coverage audit
- 产品版本仍为 0.3.1 local Preview；本轮只更新知识目录元数据、回归测试、说明文档和交付入口，不擅自冒充生产发行版。

## 本轮已写入分支

1. 知识目录从 v1.9.0 升到 v1.10.0；总计 22 条规则（14 active / 8 planned）保持不变。
2. 14 条 active rule 新增 test_case_ids、synthetic_source_cases、coverage_gaps 和 traceability_status。当前建立 59 条合成 source-case 映射；每条 case 引用仓库中已存在的测试函数。
3. 新增 test_knowledge_catalog_traceability.py：
   - 通过 AST 解析测试目录，验证引用的测试文件和函数真实存在；
   - 验证 14 条 active 规则的映射、case ID 唯一、coverage gap 正确；
   - 验证 positive / negative / unknown / partial_capture / wrong_direction 五类在 active 规则集合中都有真实测试引用；
   - 验证 exact-code owner 唯一、prefix owner 唯一、exact 优先、最长 prefix 唯一，以及近似码不误命中。
4. 更新现有知识目录版本断言。
5. 更新中文 README、根 README、docs 索引与有线调度快速指南；增加 main ZIP 下载路径，说明 releases/v0.3.1 ZIP 是历史快照，不是完整集成工作树。
6. 新增 docs/98 KB-A2 实施基线。

## 覆盖缺口（保持透明）

五类覆盖是在 active 规则集合级别成立，并不等于每条规则都五类齐全。当前规则级缺口由 catalog 的 coverage_gaps 逐条保存，主要包括：
- TCP-STREAM / SIP-REG / SIP-CALL / SIP-REL：还缺独立的 wrong_direction 场景；
- SIP-PRACK：还缺专门 partial_capture 场景；
- SIP-SESSION：还缺 partial_capture 与 wrong_direction；
- SDP-MEDIA：还缺独立 wrong_direction 场景；
- RTP-FLOW：还缺专门 negative case；
- RTP-SEQ：还缺 partial_capture 与 wrong_direction；
- RTCP-RPT：还缺 negative case；
- SCTP-REASS / SCTP-DIA：还缺 wrong_direction；
- RTP-MATCH：还缺 partial_capture。

不能把集合级五类覆盖宣称为每条规则已经完全覆盖。全部 active rule 仍是 synthetic_regression_only；现场确认 0、生产验证 0。

## 产品使用入口

最新集成树在仓库 main 的 work/NetParse-Ops-Lab 目录：
- ZIP 下载：https://github.com/yqh-core/netparse-ops-lab/archive/refs/heads/main.zip
- 下载并解压后进入 netparse-ops-lab-main/work/NetParse-Ops-Lab
- Windows PowerShell 运行 .\run_demo.ps1
- 浏览器打开 http://127.0.0.1:8000
- 首次使用加载“演示样本”；不要把 Preview 绑定到 0.0.0.0 或暴露公网。

历史 releases/netparse_ops_lab_v0.3.1.zip 不含当前已集成的最新有线调度工作树，不应作为最新工具交付包。

## 验收与下一步

- 本会话未在本地执行 pytest：当前容器无法解析 github.com，未克隆仓库；不得写成“本地测试通过”。所有代码/测试修改必须由 PR exact-head GitHub Actions Parser CI 和 Project Integrity 验证。
- PR exact-head 两项门禁全绿后，合并前复核最新 head 和工作流结果；合并后再检查 main push 的 Parser CI / Project Integrity。
- KB-A2 尚未完全关闭：先按 coverage_gaps 补齐逐条规则最小反例、截断和方向场景，再补测试；随后才进入 KB-A3 的每规则 1–3 项运维首选检查。
- 继续 UX-02B/UX-03：Finding 一键回到原始证据帧、首屏展示采集范围/截断数、过滤状态恢复。
- 始终不使用 WSL；所有原始现场 PCAP 必须获得授权并脱敏，禁止提交 GitHub/CI。


## Post-merge final correction (2026-12-18)

PR #308 has now been merged as `2aae33c9ac9e1bd8ca3304d20d60b75a21d078c4`; PR head was `3eb579bfe60f6b87a7af0e8774d69a5c490d1f2b`. Exact-head Parser CI #50260010107 and Project Integrity #50260010120 both SUCCESS. Main post-merge Parser CI #50261009670 and Project Integrity #50261009642 both SUCCESS. Python 3.10–3.13 each report 740 passed / 2 skipped; TShark 5.0.0, UI regression and complete TCP performance benchmark gates are all SUCCESS.

The 100 MiB base/PR A/B preserved packet/session/Finding/TCP stream semantic parity. PR peak RSS was 830,846,976 bytes vs 831,918,080 baseline (-0.1288%); PR elapsed was 20.503610 s vs 20.703586 s baseline (-0.9659%). All performance budgets passed.

KB-A2 traceability baseline is merged, not fully closed: 59 mappings, 16 per-rule category gaps remain; all active rule validation stays synthetic-only. The next work package is to fill those gaps, then complete KB-A3 operator-first checks and UX-02B/UX-03. See the new [PostMerge handoff](KB-A2_PostMerge与下一阶段接续纪要.md).
