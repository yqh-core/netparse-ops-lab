# 2026-12-12 · B3-2 RTP MediaLeg 首片实现与主干验收

**工作包：** `DISPATCH-IMS-D2.4.3-B3-2`  
**PR：** [#122 feat(ims): add observation-scoped RTP MediaLeg projection](https://github.com/yqh-core/netparse-ops-lab/pull/122)  
**产品代码 merge：** `ff627eee49a2696065078944d73672efb96132af`  
**产品版本：** v0.3.1 Preview（不是生产发布版）。

## 1. 实际交付

在 B3-1 的 SDP offer/answer、MediaSection、方向和 section-aware RTP 匹配基础上，完成首个 MediaLeg 投影切片。没有重写 RTP parser，也没有新增 RFC 8285 MID extension element 解码或跨 observation 合并。

变更文件：
- `work/NetParse-Ops-Lab/netparse/service.py`：新增 `_opaque_media_reference` 和 `_attach_rtp_media_legs`。将现有已由本地 SDP 合同确认的 RTP flows 投影为 observation-scoped MediaLeg；以 capture ID、PCAPNG Section/interface、negotiation、MediaSection、方向、端点、SSRC、PT、codec 等生成稳定 opaque reference；向旧 `rtp_flows` 添加 `media_leg_id`、`media_epoch_id`、证据总数/截断状态；新建有界 `media_legs`（最多 1000 条）。
- `work/NetParse-Ops-Lab/netparse/communications.py`：扩充 `_sequence_stats`，记录 `rtp_datagram_byte_count` 和 `rtp_payload_byte_count`。它们分别是捕获到的 RTP datagram bytes（UDP payload 中的完整 RTP 包）和 RTP media payload bytes，不等同于 IP/UDP 线上总字节。
- `work/NetParse-Ops-Lab/tests/test_ims_protocols.py`：新增首片回归测试并扩展既有场景。

MediaLeg 的主要字段：
- scope：capture ID / section / interface；
- section / negotiation：media index、MID、offer/answer frame、有效时间区间；
- 流向：RTP negotiated direction、观察到的 source→destination、发送/接收端点；
- media epoch：SSRC、PT、codec、clock rate；
- 质量事实：packet count、RTP datagram/payload byte counts、sequence gap/duplicate/reorder candidates、timestamp completeness 和当前可用 interarrival 信息；
- evidence：frame count、最多 32 个 preview frame references、truncated 标记；
- relation state：当前只对有效唯一 SDP 匹配的 flow 创建 `matched_local_sdp` MediaLeg；unlinked/ambiguous flow 保留原 candidate 输出，不伪装成已确认的 MediaLeg。

## 2. 新增/扩展测试覆盖

- 同一 SDP negotiation 的双向 RTP 生成两条方向不同、共享同一 epoch 的 MediaLeg。
- MediaLeg ID 不直接包含 Call-ID、dialog tags 或 IP 字面值；同样抓包字节仅修改文件名时，ID 保持确定。
- 34 包的 stream 保留总数和字节数，preview 上限为 32，明确标记 truncated。
- re-INVITE 的前后两个有效协商生成不同 MediaEpoch / MediaLeg，旧有效窗口在新协商起点关闭。
- 没有 SDP 的 RTP candidate 不生成 MediaLeg。
- BUNDLE 多 m-line 共用 tuple/PT 且没有 RTP MID extension element 时，保持 ambiguous，MediaLeg 列表为空。
- 旧 API/report 的 `rtp_flows` 继续保留，变化为 additive fields。

说明：经典 PCAP 中没有 PCAPNG interface ID；SLL2 的 ifindex 是链路层 metadata，不能误写成 PCAPNG `interface_id`。测试依照数据模型保留未知 interface ID。

## 3. CI / 性能验证

### PR #122 exact head
- PR head：`43246c453545a6ac5d3a1d46fe0f14222a58026c`。
- Parser CI #839 / run `48993871494`：SUCCESS。
- Python 3.10 / 3.11 / 3.12 / 3.13：全部 SUCCESS。
- Wireshark/TShark 5.0.0 IMS / D1-B 对照：SUCCESS。
- Project Integrity / run `48993871435`：SUCCESS。
- TCP benchmark：10 MiB full/diagnostics、inline/on-demand、100 MiB 完整分析、100 MiB paging/export、same-run base/PR A/B、adversarial interval、high-cardinality reverse/shuffled：全部 SUCCESS。

### 合并后 main
- PR #122 merge commit / main head：`ff627eee49a2696065078944d73672efb96132af`。
- Main post-merge Project Integrity / run `48994483216`：SUCCESS。
- Main Parser CI #840 / run `48994483188`：合并时仍在运行；当时 Python 3.10–3.13、TShark 5.0.0 已成功，TCP benchmark 后半段仍进行。最终状态须以该 run 的结论为准；PR exact-head #839 已完整成功。

## 4. 保留边界

- 这是单个 observation 内、Section/interface-scoped 的媒体流投影；没有跨 sensor/跨 PCAP observation 关联。
- BUNDLE 共用 tuple 且没有可解码 MID 时继续 ambiguous；不推测 m-line。
- MediaLeg 只来自已唯一确认的 SDP flow；candidate/unmatched/ambiguous 仍使用现有 candidate 分支表达。
- RTP sequence gap 是 candidate，不直接证明网络丢包；RTP 报文存在不证明终端已播放，也不推导 MOS。
- 没有有效时间戳时保持 timestamp unavailable，不造 0.0 参加有效时间窗计算。
- D1-A 授权脱敏现场 PCAP parity 仍 BLOCKED；D1-C production decoder 仍 NOT_SELECTED；知识库仍需独立工具对拍/现场证据，不能因本轮 CI 全绿而提升为 field-confirmed 或 production-verified。
- 没有现场 PCAP、账号、号码、认证数据、私有身份、密钥或音频写入公开仓库。

## 5. 下一步

B3-2 仍然是 IN_PROGRESS，不标记整个工作包完成。下一切片：
1. 完成 MediaLeg 对时间戳缺失、Section/interface 多作用域、epoch/SSRC/PT/codec 变化、preview 与输出容量边界的明确完整度表达。
2. 为 RTP 常见故障补充可解释 Findings：单向可见、协商允许方向无流、错误 endpoint/PT、无 SDP 关联、stream 停止/sequence gap candidate、SSRC/PT/codec epoch 变化；每条规则分开 severity、confidence、capture completeness，并区分 observed/derived/hypothesis。
3. 将建议限制为 1–3 项运维下一步检查，并能回溯原始 frame/filter/字段证据。
4. B3-2 收口后进入 B3-3 RTCP reporter/target；再 B3-4 cross-observation media candidate（必须有 ClockEvidence）；之后 B4 REGISTER-to-release 完整呼叫工作台；再做 UDP/TCP/SCTP Findings 与跨协议 KB。

恢复触发语：**按 GitHub 的项目计划和工作方法进行推进。**
