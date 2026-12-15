# 2026-12-15 · 02B.6 RTP-stop Finding 投影实施与 CI 接续纪要

## 1. 当前 GitHub 状态
- main 基线：`489275ff6af0b82228affdc5f29463cf1ff309b6`。
- 02B.5 PR #242 已合并于 `42d4ed1036378e3011af3fceab0048d8a0cab103`。
- 02B.6 代码 PR [#244](https://github.com/yqh-core/netparse-ops-lab/pull/244)，branch `feat/dispatch-02b6-rtp-stop-finding-2026-12-15`，exact head `f838e5437e3b6e655c7ab48475a056ac68bdc2d8`，状态 open。
- PR Project Integrity [49543814833](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49543814833) SUCCESS。
- PR Parser CI [49543814851](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49543814851) IN_PROGRESS；Python 3.10–3.13 和 TShark 5.0.0 oracle 已成功；TCP benchmark 尚未跑完。不要提前合并。

## 2. 本轮实施内容
- `transport_findings.py` 增加 `project_rtp_stop_findings`，复用 transport-finding.v1。
- `communication_media_lifecycle.py` 的 per-Dialog assessment row 增加 opaque `contract_ref` / `media_section_ref`。
- `service.py` 在可信 runtime 后更新 media lifecycle，再投影候选 Finding 到 `media_lifecycle.transport_findings`。
- 新增测试：candidate 正例、固定 LOW/UNKNOWN/DERIVED/candidate 语义、稳定 ID、opaque/privacy、unknown/not_assessed/not_triggered 非候选、scope/ref/frame fail-closed，以及 lifecycle public opaque refs。

## 3. 设计约束
只在 status=candidate、candidate=True、evidence_kind=DERIVED、Dialog association=DERIVED、capture scope 合法、opaque refs 有效、last RTP frame 正确时创建 Finding。没有真实 providers 时默认仍 not_assessed；unknown/未达到阈值/歧义/缺证据均不创建 Finding；不推断网络丢包、端点播放失败、声学静音或 MOS；不发送外部 NOC 告警。

Finding 固定 L5/RTP/media_activity、warning、LOW confidence、UNKNOWN business severity、DERIVED/candidate，稳定 ID 只使用 capture scope 和 opaque refs，证据只引用 last RTP frame。

## 4. 新会话接续
- 首先核验 PR #244 exact HEAD 和 Actions jobs；不要用新 SHA 取代正在跑的性能门禁。
- Parser CI 全绿后才合并；合并后核验 main post-merge Parser CI / Project Integrity。
- 记录最终 main SHA、PR merge commit、run IDs 到 PROJECT_STATE、README、路线图、总控台和纪要。
- 下一步 02B.7 全链路集成验收；Stage 02B 关闭前不扩协议。
