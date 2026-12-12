# 2026-12-12 · B3-1 BUNDLE MediaSection 与 PR #110 最新验证交接

## 当前权威状态

- Repository: `yqh-core/netparse-ops-lab`
- 本次文档同步前 main HEAD：`4537356ac796f74ba10384afb3edbf70ad5bfea5`
- 当前工作包：`DISPATCH-IMS-D2.4.3-B3-1`
- PR #108 已合并：`f906be3fe06696fc1ae0eab27488350cad98cba1`；main post-merge Parser CI `48977630382`、Project Integrity `48977630412` SUCCESS。
- PR #110：[fix(dispatch): preserve BUNDLE MediaSection identity in RTP/RTCP matching](https://github.com/yqh-core/netparse-ops-lab/pull/110)，draft/open，最新 HEAD `347391312ec41c42ef769fe7ffc5ee8ea76f5ab0`。
- 最新 Parser CI run：`48978631410`；Project Integrity run：`48978631439`；TCP benchmark job：`150646056095`。

## PR #110 已实现和已通过内容

- 根因：同一 SDP negotiation 中多条 BUNDLE media section 可以共享传输 endpoint 和 PT/codec。旧 matcher 仅用 negotiation_id 做 unique key，把不同 m-line 折叠，可能错误确认缺少 RTP MID element 的媒体流。
- 修复 RTP/RTCP unique identity：`call_id + negotiation_id + media_index + MID`。
- RTCP report-target → RTP flow lookup 限定 call、negotiation、media_index、MID 和 target SSRC。
- 确定性 fixture：BUNDLE shared endpoint/PT、不同 MID、RTP 无 MID extension element → RTP/RTCP 必须保持 ambiguous/unconfirmed。
- 新增 RTCP 正例：两个非 BUNDLE m-line 使用相同 SSRC 但不同 endpoint；RR 只应统计指定 section 的 RTP flow，避免同 SSRC 跨 section 串线。
- PR #110 production fix commit 是 `9c21da36cba4727851f806f082775c05d1795d12`，后续提交对 wire fixture separator 等测试细节进行了修复；所有验收以最新 head `347391312ec41c42ef769fe7ffc5ee8ea76f5ab0` 为准。

## 最新 exact-head gate

| 检查 | 状态 |
|---|---|
| Python 3.10 / 3.11 / 3.12 / 3.13 | SUCCESS |
| TShark / Wireshark 5.0.0 oracle | SUCCESS |
| Project State | SUCCESS |
| Project Integrity `48978631439` | SUCCESS |
| 10 MiB full vs diagnostics-only | SUCCESS |
| inline fields vs selected-frame on-demand | SUCCESS |
| 100 MiB full TCP analysis | SUCCESS |
| 100 MiB server-side paging + full export | SUCCESS |
| same-run base-vs-PR on-demand TCP A/B | IN_PROGRESS |
| adversarial TCP interval complexity | PENDING |
| high-cardinality reverse/shuffled intervals | PENDING |
| Parser CI `48978631410` | IN_PROGRESS |

**决策：** PR 继续保持 Draft。same-run A/B、adversarial 和 high-cardinality 的最新 exact-head 结果全部 SUCCESS 后，才可 Ready/merge；合并后再检查 main post-merge Parser CI 和 Project Integrity。不能把早期 SHA 的通过结果搬到新 head。

## 下一片 B3-1 源码缺口（已定位，尚未实现）

main 的 `protocols/sdp.py`:
- 重复 `a=mid` 是覆盖赋值，未报告冲突；
- 空/缺失 MID 没有完整 section 诊断；
- MID 超过 128 字符被截断但未显式报告；
- `a=group:BUNDLE` 仅以有界原始字符串保存，没有验证 token 与 MID 的成员/唯一性关系；
- 完整 m-line 事实与 active RTP contract 是不同投影，port=0、inactive、non-RTP 和 missing connection section 必须保留。

PR #110 合并后，创建独立 test-first 工作包，先增加 valid/invalid/unknown fixtures：重复/空/缺失/超长 MID；BUNDLE unknown/dangling/duplicate token；重复 MID across sections；port=0/inactive/non-RTP/missing connection；truncated SDP 与 evidence-cap。测试和现有 JSON/API compatibility contract 通过后才做最小实现。**不要在该 PR 里提前实现 RFC 8285 RTP MID extension decoder。**

## 全局产品和诊断路线

分层：L0 Capture/Observation Quality → L1 Link/Network → L2 Transport → L3 Protocol Facts → L4 Registration/Transaction/Dialog/SDP revision/MediaLeg/RTCP reporter-target → L5 Findings/KB → L6 Operator Workbench。

完整业务视图：注册（含 challenge/retry/refresh）→ INVITE/100/180/183/PRACK/2xx/ACK/fork/CANCEL 竞态 → SDP offer/answer/re-INVITE/UPDATE/hold → RTP 双向媒体与 RTCP 报告 → BYE/释放。只展示抓包中实际出现的阶段，不将缺失阶段自动判故障。

下一阶段顺序：PR #110 收口 → B3-1 MID/BUNDLE/member/section 边界 → B3-2 RTP MediaLeg → B3-3 RTCP reporter/target → B3-4 跨观察点媒体 candidate（ClockEvidence 缺失时不算 delay/jitter/loss）→ B4 呼叫生命周期 → D2.5-A UDP/TCP/SCTP 独立 Findings → D2.5-B 跨协议诊断与 KB。

## 不可突破的证据边界

- D1-A 授权脱敏现场 PCAP field/value/offset parity 仍 BLOCKED。
- D1-C production decoder NOT_SELECTED；许可证、分发、部署、隐私、性能、timeout/cancel/cleanup/fallback 决策未完结。
- KB 20 条（12 active / 8 planned）；active 仍 synthetic-only，field-confirmed=0、production-verified=0。
- RTP parser 尚未解码 RFC 8285 MID extension element；无唯一 MID/SSRC/PT evidence 时保留 ambiguous。
- Severity、Confidence、Completeness 分开；结论标 OBSERVED / DERIVED / HYPOTHESIS，并显示 evidence/counter-evidence 与 1–3 next checks。
- 不上传原始现场 PCAP、SIP Digest、真实号码、私有地址、SNMP community、凭据、密钥或音频；不使用 WSL。

## 下一会话

只需说“按 GitHub 的项目计划和工作方法进行推进。”先实时读取 PR #110 最新 head 和 Actions，完成当前 TCP benchmark；通过后按上述顺序推进。以 PROJECT_STATE、docs/README、docs/11 和本交接为接续入口。
