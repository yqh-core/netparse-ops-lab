# 75 · B4-3 per-Dialog SDP revision / effective-media lifecycle join 实施合同（2026-12-14）

## 1. 工作包定义

**唯一目标：** 把当前通信分析报告中已经存在的 SDP negotiation 和 per-m-line `effective_media_contracts`，以有边界的身份和帧证据关联到 B4-2 的 `communication_lifecycle.v1` Dialog，形成独立的 `per_dialog_media_lifecycle.v1` 只读投影。

**不是：** 新建 SDP parser、重写 `communications.py`、重建 RTP/RTCP 关联、按时间/IP/端口猜测 Dialog、把一个 fork 的媒体状态传播给另一个 fork，或声称终端实际播放/听感正常。

前置条件：main `a7c283425a057de7c8973b5410b2d41f2e69c9e2` 的 B4-2 merge 后 Parser CI 与 Project Integrity 必须先全部 SUCCESS。当前 main Parser CI run `49243292046` 在本合同编写时仍运行中；未经新会话重新核对，不得依赖它的完成状态。

## 2. Live code inventory（基于 main SHA a7c2834）

| 现有文件 / 数据 | 已有能力 | B4-3 如何复用 |
|---|---|---|
| `netparse/protocols/sdp.py` | 有界 SDP 解析；o= session id/version；m-line、port/port-count、PT、c=、方向、rtpmap/fmtp、ptime、RTCP、rtcp-mux、MID/BUNDLE；敏感属性剔除；重复/非法 MID 诊断 | 不改 parser；读取现有归一化 facts |
| `netparse/communications.py` → `sdp.negotiations` | Call-ID、Dialog tags、CSeq/method、offer/answer 类型与帧、early-media、RSeq/PRACK 上下文、offer/answer SDP origin version、duplicate 状态 | 提供协商来源、成功应答帧与版本身份 |
| `netparse/communications.py` → `sdp.effective_media_contracts` | 每 m-line 的 media_index/MID、协商状态、方向、PT、RTP/RTCP endpoint facts、effective_from/effective_until、成功 BYE release_frame/release_response_code | 这是 B4-3 的主要输入；不得在新模块重算端点或方向合同 |
| `netparse/communication_lifecycle.py` | `communication_lifecycle.v1`：匿名 call/dialog/event/transaction refs、Dialog/fork、阶段、帧证据、observation scope、capture completeness、bounded events | B4-3 只增加并列的媒体 lifecycle 投影，保持 v1 消费者兼容 |
| `netparse/service.py` | 当前分析报告由 service 层组织；已有 `communication_lifecycle` 投影挂载点 | 在既有生命周期构造边界后接入新投影，不把媒体逻辑塞入 UI |

### 关键现状判断

- SDP negotiation 已包含 early media、delayed offer/answer、INVITE / UPDATE / re-INVITE / PRACK answer 等上下文；只对已证明的 answer frame 激活 effective contract。
- effective media contract 已按 `(Call-ID, Dialog tag set, media_index, MID, media)` 建立不重叠有效区间，并要求匹配的 BYE 2xx 才设置 Dialog release boundary。
- 每个 Dialog 已具有 `local_or_remote_tags`、initiating/responding tag、role confidence、timeline 和独立 fork。
- 因此真实缺口是**统一、匿名、事件化、可供普通 NOC 阅读的 Dialog 媒体生命周期视图**，不是底层 SDP 或 RTP 解码能力不足。

## 3. 身份关联合同（P0，不能放宽）

### 可关联条件

1. 处于同一份分析报告和同一 observation scope；capture_id、PCAPNG Section、interface 不可跨域混用。
2. 内部先按相同 Call-ID 限定候选，再比较 negotiation 的 `dialog_tags` 与 Dialog 的 `local_or_remote_tags`。要求归一化后的 tag set 完全一致，且该 scope 内只命中一个 Dialog。
3. 如果两侧同时有 initiating/responding role 与 offerer/answerer role，可用它们做一致性校验；角色证据不足不能凭顺序补造。
4. negotiation 必须有实际 offer_frame / answer_frame 与有效的 negotiation 记录；media contract 必须引用该 negotiation_id。
5. Answer frame 必须能回到 Dialog timeline 或其已知关联帧；无法唯一落到事件时可单独输出 media event，但关联状态必须是 candidate/unknown。

### 一律禁止

- 只用 Call-ID 作为 Dialog 身份（fork 共享 Call-ID）。
- 只用帧时间、IP、端口、SSRC、PT、codec 或报文相邻关系关联。
- 以一个 fork 的 SDP、RTP、BYE 或失败状态补齐另一个 fork。
- 把没有 answer 的 offer、未匹配 PRACK、rejected/port=0 media 当作活动媒体。
- 把缺少 timestamp 的 frame order 伪装成真实 wall-clock duration。

无法唯一关联时保留候选，不自动挑选“最接近”的 Dialog。

## 4. 输出合同

新增独立对象 `communication_lifecycle.media_lifecycle`，子对象 schema 为 `per_dialog_media_lifecycle.v1`；不删改 `communication_lifecycle.v1` 既有字段。

建议最小对象：

- 根：`schema_version`、`status`、`observation_scope`、`dialog_count`、`media_event_count`、`truncated_count`、`dialogs[]`。
- Dialog：复用现有 opaque `call_ref/dialog_ref`；带 `association_status`、`media_contract_refs[]`、`events[]`、`limitations[]`。
- Media event：`event_ref`、`dialog_ref`、可选 `lifecycle_event_ref`、`contract_ref`、`event_type`、`media_index`、opaque `media_section_ref`、`exchange_type`、`answer_frame`、`offer_frame_ref`、`answer_frame_ref`、`effective_from` / `effective_until`（缺失保持 null）、`release_frame`、`contract_state`、`direction_state`、`evidence_status`、`correlation_status`。
- 允许的摘要状态：`negotiated_active`、`held_or_inactive`、`rejected_or_disabled`、`non_rtp_media`、`unresolved`、`incomplete`、`duplicate_version`。
- 事件类型：`media_contract_activated`、`media_contract_changed`、`media_contract_held`、`media_contract_resumed`、`media_contract_rejected`、`media_contract_released`、`media_contract_unresolved`。

### 隐私和下钻

- 生命周期摘要只输出 opaque refs、media type/index、经确认的简短状态和 evidence frame refs。
- 不复制原始 Call-ID、From/To tag、原始 SDP、完整 IP/端口、ICE/crypto/fingerprint/key material、Contact 或 RTP payload。
- 专家可通过 ref 回到现有 SDP negotiation / effective media contract / RTP/RTCP 详情，不复制第二份大对象。
- event/ref 必须在 capture/section/interface scope 内稳定；hash 仅作匿名关联标识，不宣称其为用户身份。
- 采用现有最大 2000 Dialog、2000 events/Dialog、总 event ceiling 的风格；媒体事件另设确定性上限，截断时明确计数与状态，不静默丢弃。

## 5. 状态转换规则

| 已有事实 | B4-3 事件/状态 | 规则边界 |
|---|---|---|
| offer/answer complete，media contract `negotiated` 且允许 RTP 方向 | `media_contract_activated` / negotiated_active | 只表示 SDP 协商合同成立，不表示 RTP 一定到达或终端播放 |
| 新的有效 re-INVITE / UPDATE answer 变更同一 m-line contract | `media_contract_changed` | 只从既有 effective_from 开始切换；上一合同 effective_until 保留 |
| 新合同 direction 为 inactive，或协商方向不允许 RTP | `media_contract_held` / held_or_inactive | 不把 hold 说成故障；保留双方方向 |
| 后续合同重新允许 RTP | `media_contract_resumed` | 以新合同 answer 生效帧为证据 |
| answer 中 m-line port=0 / 拒绝媒体 | `media_contract_rejected` / rejected_or_disabled | 不能关联为活动 RTP endpoint |
| 非 RTP media / 不支持的多端口或语义 | non_rtp_media / unresolved | 保留原 facts，不猜 endpoint/codec |
| 同 SDP origin session/version 和相同内容的重复 negotiation | duplicate_version | 可链接原 contract，但不创建虚假新有效期 |
| 相同时间或缺失时间戳，无法可靠排序 | unknown/incomplete | 仅用 frame order 展示，不输出伪造 duration |
| 对应 Dialog 中观察到 BYE + matching 2xx，contract 有 release_frame | `media_contract_released` | 只结束该 Dialog 的合同；BYE request alone 不释放 |
| offer 无匹配 answer、SDP malformed/truncated、tag set 冲突、scope 不同 | unresolved/incomplete | 不从旧版本继承参数、不强行合并 |

特别处理：

- 183/PRACK early media 和 delayed offer/answer：依赖现有 negotiation 的 `early_media`、offer/answer frame、RSeq/PRACK 事实；只在实际 answer frame 对应的协商合同上激活。
- Fork：各 Dialog 单独输出合同；同一 Call-ID 下不同 To-tag 必须得到不同 dialog_ref / media refs。
- BUNDLE / MID：复用 SDP parser 当前 MID/BUNDLE validity；duplicate/missing/invalid MID 影响关联时只能 unknown，不能退回 media_index 或端口猜测。
- Multi-m-line：每个 m-line 独立 contract；m-line 数量不匹配、port count/multi-port unsupported、rtcp-mux 信息不完整时保留 unresolved。
- RTP/RTCP：沿用既有 MediaLeg/Reporter/ReportTarget 事实和引用，不在本工作包重新建媒体流算法；没有接收端 RR/XR 不生成 receiver loss/jitter/MOS。
- 时间：wall-clock interval 仅在有效 timestamp source/completeness 支持时展示；否则只按 frame/evidence order 展示。

## 6. 测试矩阵（先测试、后实现）

### 正例

1. INVITE offer + 200 answer，双向 sendrecv，单 m-line。
2. 183 reliable offer + RSeq / matching PRACK answer，early media。
3. Delayed offer：200 INVITE offer + matching ACK answer。
4. re-INVITE 改 codec/PT/endpoint，前后有效区间不重叠。
5. UPDATE 改方向；sendonly/inactive hold 后 sendrecv resume。
6. 两个 m-line / MID 各自有独立 contract；BUNDLE 合法且身份唯一。
7. 一个 Dialog BYE/200，媒体合同只在该 Dialog 关闭。

### 负例 / ambiguous / 边界

1. 相同 Call-ID 的两个 fork 使用不同 SDP；一条 fork 释放、另一条继续。
2. tag set 缺失、单 tag、重复 tag、未知角色、匹配到两个 Dialog。
3. media_index 相同但 MID 不同/重复/缺失/非法。
4. offer 无 answer、未匹配 PRACK、重复 SDP origin version、491 glare。
5. m-line 数量不匹配、port=0、inactive、非 RTP media、multi-port 语义不支持、rtcp-mux 不完整。
6. capture timestamp missing / out-of-order / equal timestamp；PCAPNG Section/interface 不同。
7. 截断 SDP、畸形 attribute、过长 MID、超限 negotiations/contracts/events。
8. BYE request 无 2xx、BYE 失败响应、BYE 2xx 只关闭一个 fork。
9. 对外 lifecycle 不出现原始 Call-ID/tags、完整 endpoint、SDP body、ICE/crypto/fingerprint/key 或媒体 payload。
10. 无 RTP / 单向 RTP / 无 RTCP report 时，只描述观察事实，不输出“无声”“单向通话”或 MOS 根因结论。

## 7. 交付顺序与门禁

1. **B4-3-A characterization tests**：从现有合成 corpus 取样，确认每个 dialog 与 negotiation/contract 的当前 scope、tag identity、answer frame 和 effective interval 语义；先冻结失败案例。
2. **B4-3-B minimal projector**：增加独立模块或清晰函数，不复制大 parser；仅做 exact identity join 和 bounded safe projection。
3. **B4-3-C report integration**：将新对象挂到现有 `communication_lifecycle`；保持现有 `communication_lifecycle.v1` 消费者兼容。
4. **B4-3-D UI/NOC summary**：只在数据合同与回归通过后做短摘要；不提前堆叠 UI 字段。
5. **B4-3-E regressions and gates**：Python 3.10–3.13；TShark 5.0.0 oracle（若原字段不变仍需回归）；Project Integrity；SIP/SDP positive/negative/unknown/wrong-scope/truncated；100 MiB 和有界输出性能；必要时 same-run A/B。
6. main post-merge Parser CI + Project Integrity 成功后，才关闭 B4-3 并启动依赖它的 NOC lifecycle summary。

## 8. 完成定义

- 每个 media contract 只能唯一落到一个 Dialog，或显式标为 candidate/unknown。
- fork、m-line/MID、SDP revision、effective interval、BYE release 不串线。
- 现有 SDP parser / media association / RTP-RTCP 结果不改变；只增加投影字段。
- 没有伪造 timestamp duration、端点播放结论、接收质量数值或物理网络丢包结论。
- privacy/scope/resource limits 均有正反回归。
- 普通 NOC 视图可以一句话说明媒体合同状态，并提供 1–3 个 evidence-linked 下一步检查；专家仍能下钻原始事实。

## 10. 2026-12-14 B4-3-A 完成与 B4-3-B 接续

- B4-3-A characterization PR [#213](https://github.com/yqh-core/netparse-ops-lab/pull/213) 已合并，merge SHA `33d80732e18b2f0456fa6b4f2c5506ddb227dd48`。
- Exact-head Parser CI `49245062402` 和 Project Integrity `49245062452` 均 SUCCESS；四个 Python 版本每版 592 passed / 2 skipped；TShark 5.0.0、10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 均通过。
- 100 MiB A/B：baseline median RSS 831,270,912 B → PR 830,396,416 B；耗时 30.628986 s → 30.224454 s。
- B4-3-A 仅增加 characterization tests，没有改 SDP parser / media associations / runtime behavior。
- 下一项 B4-3-B 是独立 `per_dialog_media_lifecycle.v1` 投影；实现前先验证 main post-merge Parser CI `49255214906` 和 Project Integrity `49255214945`。不得按时间/IP/端口猜测 Dialog，不复制原 Call-ID/tag，不重写 parser。
- 产品竞争力、未收尾事项和开源工具复核见 [docs/76](76_产品竞争力未收尾事项与B4-3-B执行路线_2026-12-14.md)。

## 9. 新会话接续

1. 先验证 main SHA 与 B4-2 merge 后 Parser CI `49243292046` / Project Integrity `49243292037` 的终态。
2. 读取 `PROJECT_STATE.json` 顶层 `current_work_package` 和 `session_state_sync_2026_12_14_b4_3`。
3. 回读 main 的 `communications.py`、`communication_lifecycle.py`、`protocols/sdp.py` 和本合同；如果 SHA 已变化，重新盘点。
4. 从 B4-3-A characterization tests 开始；不得直接开始 UI 或全量重构。

**下一会话触发语：** “按 GitHub 的项目计划和工作方法进行推进。”
