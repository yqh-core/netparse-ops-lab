# 2026-12-12 · 上游 GitHub 研究、架构顺序复核与会话接续

## 1. 本轮基线与边界

- Repository: yqh-core/netparse-ops-lab；default branch main；本轮开始时 main HEAD：59314e505835cd4fedbef7331241cf8550b55a67。
- 本轮代码工作包仍是 DISPATCH-IMS-D2.4.3-B1.1，不转去其他项目。
- 不使用 WSL；通过 GitHub 分支/文件/PR 与 Actions 维护长期状态。
- 不提交现场原始 PCAP、SIP Digest、真实 subscriber/Call-ID、SNMP community、音频或凭据。

## 2. 活动代码 PR 状态（只读核验）

- B1 已合并：PR #87，main merge 4dc53806b2e96400199c0e1f43d715961da9bb46；精确 PR-head Parser CI 48911735897 与 Project Integrity 48911735891 成功；main post-merge Parser CI 48912592983 与 Project Integrity 48912593036 成功。
- B1.1 代码 PR：[#89](https://github.com/yqh-core/netparse-ops-lab/pull/89)，branch feat/dispatch-d2.4.3-b1.1-scope-guard-ui-2026-12-12，当前 HEAD c3abd0b1772b335855db2764e492505ca097f86d，OPEN / mergeable。
- PR #89 范围：PCAPNG multi-Section/interface evidence scope isolation；SIP-over-TCP contributing frame provenance；weak/missing Via sent-by 与同观察点相同身份歧义拒绝；候选 edge=2,000、aggregate evidence refs=40,000、per-side preview bounds；默认关闭的双语 SIP candidate panel。
- PR #89 Parser CI run 48930827883 截止本轮读取仍 IN_PROGRESS；TShark 5.0.0 oracle、Python 3.10/3.11/3.12/3.13 均 SUCCESS；TCP benchmark/paging/export、same-run A/B、adversarial/high-cardinality 完整结束状态仍须读取。Project Integrity run 48930827904 SUCCESS。
- 不合并 PR #89，直到 exact-head 所有必需 gates 通过；合并后仍要读回 main post-merge Parser CI 与 Project Integrity。PR #88 是文档/项目状态收尾，不是 B1.1 代码 PR。

## 3. 本轮上游市场/工程研究

新增：docs/research/dispatch_github_issue_signal_refresh_2026-12-12.md。

主要已核验信号：
- Wireshark/TShark 5.0.0 固定为当前 CI oracle。
- sngrep 1.10.0：Call List/ladder/协商 codec/Media Inspector/RTP-only inspection/HEP3 TCP；GitHub nested VLAN/QinQ 问题 PR #564 作为回归测试线索。
- sngrep issue #265 → PR #585：用户明确提出 Call List CSV 导出；作为轻量后续工作台候选，不立即扩张。
- HOMER 11.0.391（2026-12-11）是安全升级门槛；原 11.0.367 只能算历史测试基线。升级前必须隔离验证 raw SQL、FlightSQL、HEP/HTTP ingest、查询行数、内存、auth/session、数据兼容与隐私。
- heplify 2.1.2 是 HEP agent/forwarder，不等于 raw-PCAP decoder；SIPp 3.8.0 用来生成重复场景，不是解析器。
- VoIPmonitor 排障材料指出单向 RTP 可能由 SPAN 单方向、SIP/RTP 不同 interface/VLAN、NAT/端口改写等引起。NetParse 首先报告每个观察点/方向的证据完整度，不凭单点缺包归因丢包。
- 所有公开 issue、论坛个案和工具功能都不代表市场份额/故障频率。知识库当前 20 条（12 active/8 planned），active 仍是 synthetic-only；field-confirmed=0、production-verified=0，本轮不升级任何规则。

## 4. 架构顺序纠偏

此前路线在少数文档中存在差异：一处将完整 SIP Dialog/SDP/RTP 关联排在 D2.5 之前，另一些文档则指出承载层先于业务协议。统一为以下分层实施：

1. B1.1 证据/资源门禁完成。
2. D2.5-A：先交付最小 UDP/TCP/SCTP transport Findings。UDP datagram、TCP connection-generation/stream、SCTP association/message 各守自己的语义；复用现有解析，不重写 TCP。UDP 无响应要结合双向观察窗口和 ICMP；TCP 重传与 capture gap 分开；SCTP 未支持的 I-DATA 必须明示 incomplete/unsupported。
3. B2：SIP Dialog/fork candidate relations，保留 Call-ID/tag、fork branch、B2BUA leg 边界。
4. B3：SDP revision/m-line 与 RTP/RTCP media-leg 证据关联；每条 m-line、每个方向独立判断。
5. B4：普通运维人员可读的 REGISTER→呼叫建立→早期媒体→应答→通话内控制→BYE/释放流程视图。
6. D2.5-B：把基础承载 Finding 与 SIP/SDP/media 业务关系汇总，进入 KB/工作台。

D2.5-A 是承载事实层，不等待完整业务图谱；D2.5-B 才依赖 B2/B3 关系成熟。不存在的协议/功能不因架构图而自动纳入，必须由现场抓包、公开问题或可复现实验支持。

已更新：
- docs/07_路线图.md
- docs/48_有线调度通信运维全局架构与协议执行计划.md
- docs/52_D2.4.3_Evidence_Bound_Cross_Observation_Correlation_Plan.md
- docs/README.md

## 5. 研究/同步分支

- Branch: docs/dispatch-github-issue-market-signals-2026-12-12
- Base main: 59314e505835cd4fedbef7331241cf8550b55a67
- 新市场研究文件 commit: ec1efadbf681327b9170053231e82e005d624123
- docs index commit: 6d52324915a5b51bfe808f536fccec1646a7df4f
- roadmap commit: 05383a57d7c6a242b063bb9b4618832814fb4155
- global architecture commit: b8141064260bed0b9eafcbd90dc29d38acd252b6
- D2.4.3 execution-order clarification commit: 7112c11cffd30e38f5644f31e4d897ae97a8ef87
- 本交接文件和 PROJECT_STATE.json 为同一 docs-only branch 的最终同步文件；PR 创建后补入编号和最终 head。

## 6. 未关闭的项目级边界

- D1-A 授权脱敏现场 PCAP 的字段/值/offset parity 仍 BLOCKED；不能把 synthetic TShark pass 写成现场证实。
- D1-C production decoder 仍 NOT_SELECTED，须完成 license/distribution/platform/privacy/resource/timeout/cancel/fallback ADR。
- HOMER 11.0.391 需安全升级验证后才能作为新的部署基线。
- KB 20 条规则（12 active）仍 synthetic-only，field-confirmed=0、production-verified=0。
- 现场 PCAP 未进入公共仓库；未启用解密、音频播放或 credential collection。

## 7. 新会话的唯一恢复动作

当用户输入“按 GitHub 的项目计划和工作方法进行推进”时：

1. 先读 PROJECT_STATE.json、docs/11_长期研发总控台.md、本交接文件和 docs/07_路线图.md。
2. 实时读取 PR #89、其当前 HEAD 和 Actions jobs；不要按本文件静态状态推断最新结果。
3. 若所有 exact-head gates 通过，先复核 PR diff、合并 B1.1 并验证 main post-merge checks；否则只修复真实失败项，不放宽门槛。
4. B1.1 通过后开启 D2.5-A clean-base code PR；冻结 Finding schema 和 UDP/TCP/SCTP 正反例，再实施。不要在一个 PR 中同时完成 B2/B3/B4。
5. 每个代码 PR 和每次会话结束，更新 PROJECT_STATE.json、docs/11、交接记录；读回 commit/PR/Actions 验证后再报告完成。

**状态词必须精确：** planned ≠ implemented；PR open ≠ merged；unit tests green ≠ full performance acceptance；synthetic validated ≠ field confirmed；candidate ≠ confirmed.
