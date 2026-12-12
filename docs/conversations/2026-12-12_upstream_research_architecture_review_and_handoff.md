# 2026-12-12 · 上游工具研究、B1.1 收尾与 B2/D2.5-A 架构接续

## 1. 本轮基线

- Repository: `yqh-core/netparse-ops-lab`
- 本轮检查到的 main HEAD：`ce7bdb91d6083e8400314ed1710d940c8f9fa9cf`（PR #92 已将 B1.1 closeout 与 B2 handoff 合并）。
- 当前唯一代码工作包：`DISPATCH-IMS-D2.4.3-B2`。机器可读项目状态以 main 的 `PROJECT_STATE.json` 为准；下一工作指令由 `docs/11_长期研发总控台.md` 和 `docs/52` §19 共同定义。
- 不使用 WSL；不向公共仓库上传原始 PCAP、真实 subscriber/Call-ID、SIP Digest、SNMP community、音频、口令或凭据。

## 2. B1.1 完整收尾

- B1 已由 PR #87 合并，merge `4dc53806b2e96400199c0e1f43d715961da9bb46`。
- B1.1 已由 PR [#89](https://github.com/yqh-core/netparse-ops-lab/pull/89) 合并，exact head `c3abd0b1772b335855db2764e492505ca097f86d`，merge commit `7456c7f7cc57e6292f94d969dd87572eb2709afc`。
- Exact-head Parser CI `48930827883`、Project Integrity `48930827904` SUCCESS；main post-merge Parser CI `48931585818)、Project Integrity `48931585834` SUCCESS。
- 覆盖 Python 3.10–3.13、TShark 5.0.0、TCP 10/100 MiB、inline/on-demand、paging/export、same-run A/B、adversarial/high-cardinality。
- B1.1交付：PCAPNG Section/interface scope isolation；SIP-over-TCP contributing frame provenance；weak/missing Via sent-by 与 same-observation ambiguity rejection；candidate/evidence resource bounds 和 truncation metadata；default-off bilingual candidate panel。
- 关联仍是 candidate；无充分 ClockEvidence 时保持 `NOT_COMPARABLE`，不计算跨点 delay/jitter/loss，不将候选升级为 confirmed。

## 3. 本轮上游工具与 GitHub 问题研究

研究文件：`docs/research/dispatch_github_issue_signal_refresh_2026-12-12.md`。

已核验的工程信号：
- Wireshark/TShark 5.0.0 作为当前 CI oracle。
- sngrep 1.10.0 的 Call List/ladder/codec/Media Inspector/RTP-only/HEP3 TCP；PR #564 nested VLAN/QinQ parser report 作为回归语料线索。
- sngrep issue #265 → PR #585 的 Call List CSV 导出请求，作为未来轻量运维交付功能线索。
- HOMER 11.0.391（2026-12-11）security release：上线/部署前需隔离验证权限、FlightSQL/raw SQL、HEP ingest、查询限制、内存、auth/session 和数据兼容性。
- heplify 2.1.2 是 HEP agent/forwarder，不是 raw-PCAP decoder；SIPp 3.8.0 用于可重复场景生成，不是解析器。
- VoIPmonitor 对单向 RTP 的排障资料指出 SPAN 单方向、不同接口/VLAN、NAT/媒体端口重写等都是需要先核查的采集/路径因素。
- 这些 issue、PR 和产品文档是定性工程需求线索，不代表市场份额或故障频率。本轮不因此升级任何 KB 规则。

## 4. 优先级最终裁定：B2 先行，D2.5-A 保留为后续基线

本轮曾基于传输层是底层依赖，提出把通用 UDP/TCP/SCTP Finding 放在 Dialog 关联之前。但在最终合并前读取了最新 main 的 PR #92 / `docs/52` §19 / `PROJECT_STATE.json`，重新核验代码依赖后，修正如下：

- **当前立即做 B2。** 现有 SIP-over-UDP/TCP 解码、CaptureObservation/ClockEvidence、原始帧 locator，以及 `calls.groups[].dialogs[]` 本地 Dialog 模型已经提供 B2 所需的数据。B2 不需要先有通用 transport Finding contract。
- B2 canonical identity 采用完整 Call-ID + initiating tag + responding tag，且角色来源必须由本地 initial-INVITE Dialog model 高置信度建立。不同 responding To-tag 是不同 fork branch；B2BUA rewrite legs 不按 Call-ID/tuple/time 猜测合并；同观察点相同 owner 歧义、缺少标签、低置信度角色应拒绝 candidate。两侧必须保留 capture/PCAPNG Section/interface/frame evidence；没有 ClockEvidence 保持 `NOT_COMPARABLE`。
- **B3** 在 B2 Dialog/fork 语义稳定后，才做 SDP revision/m-line 与 RTP/RTCP media-leg 候选关联。
- **B4** 再做 REGISTER→呼叫建立→早期媒体→应答→通话中控制→BYE/释放的普通运维视图。
- **D2.5-A** 是后续传输层 Finding 统一化设计，不应为了抽象先行打断 D2.4.3 业务关联主线。B2 已足以复用现有传输解码事实；D2.5-A 应在 D2.4.3 Dialog/SDP/media 业务对象与证据合同稳定后实施。
- **D2.5-B/KB/workbench** 在 transport 与业务 Finding 成熟后做跨协议汇总、知识库验证和工作台产品化。

D2.5-A 的详细设计仍保留在 `docs/53_D2.5-A_Transport_Findings_Contract_and_Test_Plan.md`，状态明确为 future design baseline，不代表已实现或当前优先工作包。

## 5. D2.5-A 代码审计结论（未来实现时复用）

- `decoder.py` 已有 TCP/UDP/SCTP L4 分派。UDP 解析 8-byte header、ports、Length、raw Checksum 和 payload length；目前无 checksum verification、通用 UDP response matcher；IP fragment 不重组，上层 SIP/RTP 解析在 fragment incomplete 时受抑制。
- `tcp.py`、`sessions.py`、`stream.py` 已有 TCP header/options、connection-generation、handshake、retransmission、duplicate ACK/fast-retransmit candidate、window/zero-window、RST/FIN、sequence gap/overlap、stream reassembly；`triage.py` 已有双语规则解释与建议。未来 D2.5-A 仅归一化适配，不重写状态机。
- `sctp.py` 已解析 common header、INIT/INIT ACK、SACK、classic DATA、I-DATA 识别字段和 malformed boundaries；I-DATA reassembly unsupported、checksum status not_verified。
- `communications.py` 已做 bounded classic DATA TSN reassembly（out-of-order/wrap/gap/duplicate/conflict）和 Diameter PPID 46；association 身份是 capture-local candidate，资源上限已存在；public report 不复制 DATA payload。
- `capture_observation.py` 已记录 Section/interface、方向、截断、timestamp quality 和 dropcount；未来共用 Finding 必须复用这些 evidence metadata。

D2.5-A 后续分两个小 PR：A1 shared Finding contract + existing TCP adapter；A2 UDP/SCTP transport adapters。不能做任意 UDP no-response、SCTP I-DATA 完整重组或 IP fragment reassembly。

## 6. 仍未关闭的项目边界

- D1-A 授权脱敏现场 PCAP 的 Field/Value/Offset parity 仍 BLOCKED；synthetic TShark PASS 不能代替现场验证。
- D1-C production decoder 仍 NOT_SELECTED，须完成 license/distribution/platform/privacy/resource/timeout/cancel/fallback ADR。
- HOMER 11.0.391 需隔离验证后才可成为部署基线。
- KB 当前 20 条（12 active/8 planned）；active 仍 synthetic-only，field-confirmed=0、production-verified=0。
- 现场 PCAP 未上传公共仓库；不启用解密、音频播放或 credential collection。

## 7. 当前文档同步分支

- Clean branch: `docs/dispatch-research-and-transport-plan-main-2026-12-12`
- Base: `ce7bdb91d6083e8400314ed1710d940c8f9fa9cf`
- 旧 PR #90（基于旧 main）关闭未合并；旧 PR #91 在 PR #92 前进 main 后产生冲突，已关闭未合并。研究与 D2.5-A 设计已重新基于最新 main 转移到本 branch。
- 新文档 PR 编号以创建后实际 GitHub 返回值为准。

## 8. 新会话的唯一恢复动作

当用户输入“按 GitHub 的项目计划和工作方法进行推进”时：

1. 首先读取最新 main 的 `PROJECT_STATE.json`、`docs/11_长期研发总控台.md`、`docs/52` 和最新 B1.1/B2 handoff，不依赖旧聊天状态。
2. 当前唯一代码工作包为 `DISPATCH-IMS-D2.4.3-B2`。审计 `calls.groups[].dialogs[]` 的 initiating/responding tag role provenance、timeline frame 与 UDP/TCP message evidence locators。
3. 实现纯 Dialog candidate builder；按 `docs/52` §19 做 positive/negative/unknown fixtures。保持 fork、B2BUA、同观察点 owner ambiguity、PCAPNG scope、ClockEvidence 和资源上限边界。
4. B2 exact-head 所有 Parser/TShark/performance/Project Integrity gates 通过后才合并，再验证 main post-merge；之后再推进 B3。
5. D2.5-A 设计不丢弃，但只有 D2.4.3 业务对象/关联合同稳定后才启用；实现遵循文档 A1/A2 拆分。
6. 每次会话结束同步 PROJECT_STATE、docs README、docs/11、路线图和 dated handoff；读回 PR/commit/Actions 后才报告完成。

**状态词必须精确：** planned ≠ implemented；PR open ≠ merged；exact-head green ≠ main post-merge green；synthetic validated ≠ field confirmed；candidate ≠ confirmed。
