# 2026-12-12 · B3-1 BUNDLE MediaSection 歧义复现、section-aware 修复与 PR #110 验证交接

## 本轮目标

继续推进 `yqh-core/netparse-ops-lab` 有线调度通信运维主线。按照 GitHub 最新计划先收口 B3-1，不扩展协议清单，不重写 SIP/SDP/RTP/RTCP parser，不使用 WSL。重点核实 RFC 3264 answer m-line count/order，以及同一 SDP negotiation 多条 MediaSection 共用 endpoint/PT 时 RTP/RTCP matcher 是否误把 section ambiguity 折叠。

## Main 基线与已合并事项

- Main HEAD：`f906be3fe06696fc1ae0eab27488350cad98cba1`。
- PR #105（Dialog/Fork UI positive rendering regression）已合并，修正了测试断言容器选择错误；未改变生产 UI 行为。
- PR #108（[fix(dispatch): validate SDP answer media section count](https://github.com/yqh-core/netparse-ops-lab/pull/108)）已合并到 main，merge SHA `f906be3fe06696fc1ae0eab27488350cad98cba1`。
- PR #108 变更：检查 answer m-line 数量是否与 offer 完全一致；额外 answer section 显式标记 `answer_media_section_unoffered`；offer/answer 数量不匹配时不激活媒体合同；输出 `IMS_SDP_MEDIA_SECTION_MISMATCH` warning 和 answer SDP frame evidence。
- PR #108 main post-merge Parser CI run `48977630382` 和 Project Integrity run `48977630412` 均 SUCCESS。Python 3.10–3.13、TShark 5.0.0 oracle 和完整 TCP 性能/资源回归通过。

## BUNDLE section ambiguity 缺陷复现

新建代码分支：

- Branch：`test/dispatch-b3-1-bundle-shared-tuple-ambiguity-2026-12-12`
- PR：[ #110 test(dispatch): guard ambiguous BUNDLE media section matching ](https://github.com/yqh-core/netparse-ops-lab/pull/110)
- 当前 head：`9c21da36cba4727851f806f082775c05d1795d12`

新增确定性回归：

`test_bundle_shared_tuple_and_reused_payload_type_stays_ambiguous_without_mid_extension`

夹具包含：

1. 一个有效 SIP INVITE offer / 200 answer；
2. 同一 SDP negotiation 内两条合法 BUNDLE audio m-lines，两个 section 具有不同 MID；
3. 两条 section 使用相同 RTP/RTCP endpoint 和相同 PT/codec；
4. SDP 声明 MID header-extension mapping，但 RTP packet 未携带 MID extension element；
5. RTP packet 与 RTCP RR 使用共享传输端点，RTCP report block target SSRC 指向 RTP SSRC。

**复现结果：** 有效媒体合同为两条，但旧 matcher 的 `unique_matches` 以 `negotiation_id` 作 dictionary key，两个不同的 MediaSection 会被折叠成一个。结果是缺少 MID element 的共享 BUNDLE RTP packet 被错误地标记为已由单一 SDP section 确认。此为合成回归中已复现的代码缺陷，不是关于现场故障发生率或根因的主张。

早期测试执行中也纠正了两处夹具问题：SDP CRLF 最初使用了双重转义，导致没有生成有效 media contracts；另一个候选计数断言把 RTP/RTCP 候选类型重叠误当成单一 RTP 计数。最终 fixture 使用实际 CRLF，并只针对 RTP 是否误确认、RTCP 是否误确认、report block 是否被错误确认做断言。

## PR #110 最小修复

在 `work/NetParse-Ops-Lab/netparse/communications.py`：

- 新增 `media_section_identity(contract)`，由 `call_id + negotiation_id + media_index + mid` 组成；
- RTP matcher 改用 section identity 判定唯一性；
- RTCP matcher 同样改用 section identity；
- RTCP report-target 到 RTP flow 的查找增加 `call_id`、`media_index`、`MID` 约束，并保留 `negotiation_id` 与 target SSRC 检查。

在 `work/NetParse-Ops-Lab/tests/test_ims_protocols.py`：

- 保留两个 BUNDLE media sections 的确定性 positive fixture；
- 当多个 section 同时匹配且 packet 没有 MID extension 时，RTP 与 RTCP 均必须保持未确认 / ambiguous；
- 不扩大生产解析器范围，不宣称当前已实现 RFC 8285 MID element decoding。

PR #110 当前只修改两个文件：`communications.py` 与 `tests/test_ims_protocols.py`。

## PR #110 exact-head 自动化验证

Exact head：`9c21da36cba4727851f806f082775c05d1795d12`

| 门禁 | 状态 |
|---|---|
| Python 3.10 parser-tests | SUCCESS |
| Python 3.11 parser-tests | SUCCESS |
| Python 3.12 parser-tests | SUCCESS |
| Python 3.13 parser-tests | SUCCESS |
| TShark / Wireshark 5.0.0 IMS + D1-B + LinkType/PCAPNG + IPv4/IPv6 fragment oracle | SUCCESS |
| Project State | SUCCESS |
| Project Integrity / plaintext guard | SUCCESS |
| TCP 10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality benchmark | IN_PROGRESS at last read |

- Parser CI run：`48978018117`
- Project Integrity run：`48978018082`
- Python jobs、oracle 和 integrity 已通过；TCP benchmark 仍运行。
- PR #110 仍为 draft，未合并。不得因为单元测试通过就绕过 TCP 性能/资源门禁。

## RFC / 证据边界

- RFC 3264 §6：answer m-line count 与 offer 必须相同并按顺序对应；不能用 MID 重排非法 answer。
- RFC 8843 BUNDLE：共享传输的 section 需要唯一媒体归属依据；共享 endpoint/PT 本身不表示 packet 属于哪条 m-line。
- 当前 RTP parser 读取 extension profile/length/bounds，但还没有解析 RFC 8285 RTP extension element 中的 MID 值。因此没有可用 MID element 时应保留 ambiguous，不能从同一 negotiation 的多个 section 中任意选一条。
- 单个 RTCP report block 是一次测量样本，不能直接升格为长期 MOS 或听感；reporter SSRC 与 report target SSRC 不能颠倒。
- PCAP 只证明某观察点看到的报文；未见报文不等于远端未发送或链路丢包；看到 RTP 不等于终端应用已解码/播放。

## 开源工具研究补充

本轮补充核验 sngrep issue #589 和 PR #591/#592：

- Issue #589：SIP payload 恰好填满固定长度 buffer 时发生缺少 NUL terminator 的越界读取风险；另有 NFLOG TLV 长度小于最小 header 时解析循环不能前进。
- PR #591：将 SIP buffer 扩大 1 byte，针对边界长度用 AddressSanitizer 验证。
- PR #592：拒绝长度过短或越过 caplen 的 NFLOG TLV，避免 infinite loop 与越界。
- 工程落点：NetParse 需要覆盖最大长度边界、超长拒绝、协议 TLV progress invariant、overflow-safe offset/caplen 检查和有界资源行为。此类上游安全问题是 parser robustness 证据，不是市场需求规模统计。

仍需保留既有工具职责：TShark 为固定字段 oracle；sngrep 借鉴呼叫清单/信令 ladder/媒体检查；SIPp 生成可重复场景；VoIPmonitor 参考媒体质量与单向 RTP 排障；HOMER/heplify 用于 HEP 集中观测，HOMER 11.0.391 在隔离安全/兼容测试通过前不作为已批准生产基线。

## 未关闭边界

- D1-A authorized field-PCAP parity：BLOCKED；没有经授权脱敏的完整现场输入时，不提升 synthetic results 为现场确认。
- D1-C production decoder：NOT_SELECTED；生产依赖仍需完成许可证、分发、平台、隐私、性能、超时/取消/清理/fallback ADR。
- Knowledge Base：12 active 规则仍 synthetic-only，field-confirmed=0、production-verified=0。
- HOMER 11.0.391：隔离兼容/安全验证待完成。
- 不上传带有 SIP Digest、号码、私有地址、SNMP community、凭据、音频或其他敏感数据的原始抓包到公开仓库或 CI。

## 下一会话唯一接续动作

1. 先读取 PR #110 当前 head 和完整 Actions，确认 TCP 10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 全部 PASS。
2. 全部通过后将 PR #110 标记 ready 并 merge；随后核对 main post-merge Parser CI 与 Project Integrity。
3. 继续 B3-1：MID duplicate/missing/truncated、BUNDLE group membership/顺序与 MID tag、answer order mismatch、port=0/inactive/non-RTP section、RTP/RTCP evidence cap。
4. B3-1 收口后进入 B3-2 RTP MediaLeg、B3-3 RTCP reporter-target、B3-4 cross-observation media candidate、B3-5/B4 lifecycle view。
5. 只有在上述业务对象稳定后，再进入 D2.5-A UDP/TCP/SCTP transport Findings 和 D2.5-B 跨协议知识库；不要提前扩协议。

新会话仍使用唯一触发语句：**“按 GitHub 的项目计划和工作方法进行推进。”**


## 12. Latest exact-head update: RTCP section-scope positive regression

- PR #110 current exact head: `347391312ec41c42ef769fe7ffc5ee8ea76f5ab0`.
- New positive test: `test_rtcp_report_target_is_scoped_to_media_section_when_ssrc_repeats`.
  - Two non-BUNDLE audio m-lines in one SDP negotiation use different RTP/RTCP endpoints, same SSRC and same PT/codec.
  - An RR packet is captured at section 0's RTCP endpoint and reports the shared SSRC.
  - Expected result: RR target resolution returns only the section 0 RTP flow; section 1 is not counted merely because SSRC and negotiation match.
- First run failed because this new fixture's SDP CRLF and RTP zero-byte payload literals were double-escaped, producing 0 effective RTP matches. Corrected the fixture to actual CRLF and byte literal; not a product failure.
- Corrected exact-head results: Python 3.10/3.11/3.12/3.13 SUCCESS; TShark 5.0.0 oracle SUCCESS; Project State and Project Integrity SUCCESS.
- Latest Parser CI run: `48978631410`; latest Project Integrity run: `48978631439`.
- Latest TCP benchmark job: `150646056095`. Completed: 10 MiB full-vs-diagnostics; inline/on-demand details. In progress: 100 MiB full analysis. Pending: 100 MiB paging/export; same-run base-vs-PR A/B; adversarial interval insertion; high-cardinality reverse/shuffled.
- PR #110 title and body updated to describe production fix + tests; remains draft and unmerged.
- Follow-up source audit: `protocols/sdp.py` overwrites repeated `a=mid` values, does not diagnose empty/missing/duplicate/truncated MID; `a=group:BUNDLE` remains bounded raw text without member-MID validation. These are the next B3-1 test-first slice, after PR #110 is closed.

## 13. Exact next action

1. Complete all PR #110 exact-head TCP benchmark steps. Do not substitute the earlier 9c21da36 head's full benchmark pass for current head 347391312.
2. If every gate passes, mark PR #110 ready and merge with expected head `347391312ec41c42ef769fe7ffc5ee8ea76f5ab0`.
3. Verify main post-merge Parser CI and Project Integrity.
4. Update PROJECT_STATE, roadmap, docs index, B3 contract and this handoff with merge commit + exact run IDs.
5. Continue B3-1 MID/BUNDLE group validation, then B3-2 RTP MediaLeg, B3-3 RTCP reporter-target, B3-4 cross-observation media candidates and B4 lifecycle view.

