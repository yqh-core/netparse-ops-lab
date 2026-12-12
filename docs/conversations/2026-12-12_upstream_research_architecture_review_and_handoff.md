# 2026-12-12 · 上游 GitHub 研究、架构顺序复核与会话接续

## 1. 本轮基线与边界

- Repository: yqh-core/netparse-ops-lab；default branch main；本轮最终 main HEAD：7456c7f7cc57e6292f94d969dd87572eb2709afc。
- 本轮代码工作包 DISPATCH-IMS-D2.4.3-B1.1 已完成并合并；主分支 post-merge Parser CI 的最后 benchmark 仍待关闭。下一代码工作包为 D2.5-A。
- 不使用 WSL；通过 GitHub 分支/文件/PR 与 Actions 维护长期状态。
- 不提交现场原始 PCAP、SIP Digest、真实 subscriber/Call-ID、SNMP community、音频或凭据。

## 2. B1.1 合并与 main post-merge 状态



- B1 已合并：PR #87，main merge `4dc53806b2e96400199c0e1f43d715961da9bb46`；精确与 main post-merge Parser CI / Project Integrity 均成功。

- B1.1 已合并：PR [#89](https://github.com/yqh-core/netparse-ops-lab/pull/89)，HEAD `c3abd0b1772b335855db2764e492505ca097f86d`，merge commit `7456c7f7cc57e6292f94d969dd87572eb2709afc`，main 当前 HEAD 同此 SHA。

- PR #89 exact-head Parser CI `48930827883` SUCCESS；Project Integrity `48930827904` SUCCESS。Python 3.10–3.13、TShark 5.0.0 oracle、TCP 10 MiB benchmark 均通过。

- Main post-merge Project Integrity `48931585834` 与 Parser CI `48931585818` 均 SUCCESS；Python 3.10–3.13、TShark 5.0.0 oracle、TCP 10/100 MiB 与分页导出门禁全部通过。B1.1 已完全关闭。

- B1.1 功能范围：PCAPNG multi-Section/interface evidence scope isolation；SIP-over-TCP contributing frame provenance；weak/missing Via sent-by 与 same-observation ambiguity rejection；候选 edge / evidence refs resource bounds 和 truncation metadata；默认关闭的双语 candidate panel。

- B1.1 关系仍为 candidate、clock 保持 `NOT_COMPARABLE`。不据此计算跨点 delay/jitter/loss，不提升为 confirmed。

- 旧 docs branch `docs/dispatch-github-issue-market-signals-2026-12-12` 在 PR #89 合并后落后 main 且 mergeability false。旧 PR #90 已关闭未合并。当前文档和研究已在 `docs/dispatch-session-sync-main-2026-12-12` clean branch 重新基于 merge SHA 创建，已在 [PR #91](https://github.com/yqh-core/netparse-ops-lab/pull/91) 提交；当前 mergeable_state=clean，Project Integrity run `48931859077` 排队/执行中。旧 PR #90 因落后 main 且不可合并已关闭未合并。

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

- Branch: docs/dispatch-session-sync-main-2026-12-12
- Base main: 7456c7f7cc57e6292f94d969dd87572eb2709afc
- 本轮 clean-base branch commits：研究文件 `7c7cb37b8879b47d5985ab6491e15c950fa9b2d9`；handoff 初始文件 `40e0ad943c0fe1f23dd0dc06ccc98cca85c50461`；文档索引 `f61b93a50dc738f2d25a23fd7908da9b14c5e5c5`；路线图 `f17943f767119294fbbc746964d6fb52ea3831d6`；全局架构 `7e3a2fead14a268244636100b891b75acb275c75`；D2.4.3 计划 `a6a00e300660274474eb830e411efaf02702286e`；总控台 `3f629cebe557acda6cf6964a7c475a2b25b521ae`；PROJECT_STATE `9e4de15252ab092c0cce5df4eb70e10557407735`。最终文件读取后已创建 PR #91（当前文档-only PR，等待 Project Integrity）。

## 6. 未关闭的项目级边界

- D1-A 授权脱敏现场 PCAP 的字段/值/offset parity 仍 BLOCKED；不能把 synthetic TShark pass 写成现场证实。
- D1-C production decoder 仍 NOT_SELECTED，须完成 license/distribution/platform/privacy/resource/timeout/cancel/fallback ADR。
- HOMER 11.0.391 需安全升级验证后才能作为新的部署基线。
- KB 20 条规则（12 active）仍 synthetic-only，field-confirmed=0、production-verified=0。
- 现场 PCAP 未进入公共仓库；未启用解密、音频播放或 credential collection。

## 7. 新会话的唯一恢复动作

当用户输入“按 GitHub 的项目计划和工作方法进行推进”时：

1. 先读 PROJECT_STATE.json、docs/11_长期研发总控台.md、本交接文件和 docs/07_路线图.md。
2. 实时读取 main post-merge Parser CI `48931585818`，确认 B1.1 main acceptance fully green。
3. 完成 docs PR #91 最新 HEAD 的 Project Integrity，并在绿色后合并、验证 main post-merge Project Integrity。
4. D2.5-A 设计已完成，按 `docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md` 启动 A1 clean-base code PR（通用 Finding 合同 + 现有 TCP adapter）；A2 再实现 UDP/SCTP adapters。不要在一个 PR 中同时完成 B2/B3/B4。
5. 每个代码 PR 和每次会话结束更新 PROJECT_STATE、docs/11、交接记录；读回 commit/PR/Actions 后再报告完成。

**状态词必须精确：** planned ≠ implemented；PR open ≠ merged；unit tests green ≠ full performance acceptance；synthetic validated ≠ field confirmed；candidate ≠ confirmed.

## 9. D2.5-A 现有代码审计与实现基线（本轮新增）

新增文档：`docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md`（commit `fec74233b85e91660a8a723a1b115fa85796eba0`）。本轮实际逐文件读取 main 代码后确认：

- `decoder.py` 已有 TCP/UDP/SCTP L4 分派。UDP 解析 8-byte header、ports、Length、raw Checksum 和 payload length；目前无 checksum verification、通用 UDP response matcher；碎片不重组，上层 SIP/RTP 解析在 IP fragment incomplete 时被抑制。
- `tcp.py` 和 `sessions.py` 已有深度 TCP fields + connection-generation、SYN handshake、retransmission、duplicate ACK/fast retransmit candidate、window/zero-window、RST/FIN、sequence gap/overlap、stream reassembly；`triage.py` 已有双语规则解释与下一步建议。A1 只需归一化 adapter，不重写状态机。
- `sctp.py` 已解析 common header、INIT/INIT ACK、SACK、classic DATA、I-DATA 识别字段及 malformed boundaries；I-DATA reassembly unsupported，checksum status not_verified。
- `communications.py` 已对 classic DATA 做 bounded TSN reassembly（out-of-order/wrap/gap/duplicate/conflict）并支持 Diameter PPID 46；association identity 是 capture-local candidate，资源预算已有限制；不复制 DATA payload 到 public report。
- `capture_observation.py` 已统计 PCAPNG Section/interface、方向、截断、timestamp、dropcount；D2.5-A 必须引用这些 metadata 计算 completeness。
- Synthetic test 已有完整 UDP SIP/SDP/RTP/RTCP 注册到 BYE 流程、SCTP/Diameter DATA/reassembly/TSN tests、TCP connection generation 和 TShark parity/性能测试。

### D2.5-A 分两包执行

- **A1**：版本化 Finding contract + 现有 TCP finding adapter；不变更旧 report 字段，不重写 TCP engine。
- **A2**：UDP datagram/capture completeness findings + 当前 SCTP transport facts adapter；不做任意 UDP no-response、不做 SCTP I-DATA 重组、不做 IP fragment reassembly。
- 共用 Finding 必须分离 severity、confidence、completeness；带 capture/Section/interface/direction、原始 evidence_frames、reason codes、observed/derived/hypothesis、candidate/confirmed status、limitations 和最多 1–3 项 next checks。
- D2.5-A 接受正例、反例、未知、malformed、truncated fixtures；保留 Python 3.10–3.13、TShark 5.0.0、TCP 10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 门禁。

**当前状态：** 文档合同与代码审计已完成；D2.5-A 代码尚未开始。下一代码 PR 只实施 A1。
