# 2026-12-15 · 02B.4 Trusted Capture Clock 实施与 CI 接续纪要

## 当前基线

- Repo：`yqh-core/netparse-ops-lab`
- 本轮工作起点 main：`94b0455fcd9cf4ba8c69bf9c3fa83882818a34e5`
- 已完成前置：02B.3 collector identity registry，代码 PR #237 merge `f3eecc177aaaca978bc82df629de2e4f2c63c6cb`；PR #237 exact-head Parser CI 49344280746 / Project Integrity 49344280728 SUCCESS；main Parser CI 49346014222 / Project Integrity 49346968365 SUCCESS；docs PR #239 merge `ac5a750ca2a9a761301b13bb1cdacb536b799799`。
- 当前唯一代码包：`DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.4`。
- Feature branch：`feat/dispatch-02b4-trusted-capture-clock-2026-12-15`。
- Code PR：[ #240 · feat: add trusted capture clock provenance (02B.4) ](https://github.com/yqh-core/netparse-ops-lab/pull/240)，状态 OPEN / Draft。
- 本纪要创建前最近代码修复 commit：`9376cdddcea5e2112ab836769f464642465430c0`。后续文档和状态同步会继续更新 PR head；新会话必须实时重新读取 PR head。

## 02B.4 已交付的代码切片

### 新增模块

`work/NetParse-Ops-Lab/netparse/capture_clock_trust.py`

- `TrustedUtcReading` + host-injected `TrustedUtcTimeSource`。
- `CaptureClockEvidenceRequest` + host-managed signed calibration provider。
- purpose-separated `capture_clock_calibration` signed record。
- 复用既有 HMAC envelope verifier、`AllowlistedRtpStopTrustKeyResolver`、bootstrap trust keyring 与 collector registry。
- 复用 `observation_context.ClockEvidence`，不新建第二套 offset/clock model。
- 仅接受 timezone-aware UTC host reading、verified UTC→UTC calibration、exact timestamp resolution、exact input SHA-256 + capture_id + PCAPNG Section/interface、registered collector/sensor/site。
- 通过 offset 将 raw observation window 转为 reference UTC，但原始 capture timestamp 不改写；calibration validity 必须覆盖窗口两端。
- host UTC uncertainty 默认上限 5 秒，可由 host caller 收紧。签名记录有效期与密钥有效期均要覆盖整个 uncertainty interval。

### 既有模块修改

- `rtp_stop_trust.py`：支持 `capture_clock_calibration` record type、30 天 envelope lifetime 与 `calibration_id` provenance reference。
- `rtp_stop_secret_source.py`：允许独立 purpose key binding，key 仍只能来自 host bootstrap allowlist。
- `rtp_stop_service.py`：现有 bootstrap keyring 接受该新 purpose；没有扩大现有 media policy / continuity 功能。

### 新增测试

`work/NetParse-Ops-Lab/tests/test_capture_clock_trust.py`

覆盖：成功精确归一化、digest/scope/sensor/site mismatch、签名后篡改、revoked collector、host UTC timezone/offset/uncertainty、missing source/provider/key/registry、PTP reference 不自动转换、unverified/out-of-window calibration、host-time uncertainty 跨越 issued/expires、raw window 倒序。

## CI 记录与失败修复

### 第一轮 exact-head（已失败，不可当作通过）

- Parser CI run [49471357567](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49471357567)。
- Python 3.10–3.13：各失败于同一个新增 test `test_signed_record_must_be_valid_for_entire_host_time_uncertainty_interval`；该轮 Python 3.11 汇总为 672 passed / 2 skipped / 1 failed。
- TShark 5.0.0 oracle job：SUCCESS。
- Project Integrity [49471357517](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49471357517)：SUCCESS。
- 根因：通用签名 verifier 在 uncertainty 上界先返回通用 `trusted_record_expired`，导致 strict uncertainty-bound reason codes 未执行。不是 production parser 或既有 TCP suite 的回归。

### 修复

- 只在 host UTC 中心点验证 HMAC 签名；
- key resolver 仍在 host uncertainty interval 的 low/high 两端分别检查，要求同一把 key 都 active；
- envelope issued/expires 再由 capture-clock helper 按 low/high 两端严格校验，禁止 generic 60 秒 skew tolerance 掩盖 uncertainty interval；
- 修改没有跳过、放宽、替换任何既有测试或性能门禁。

### 最新重跑

- PR head 在本轮最后一次检查为 `9376cdddcea5e2112ab836769f464642465430c0`。
- Parser CI [49471485100](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49471485100)：QUEUED（最后检查时尚无终态）。
- Project Integrity [49471485125](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49471485125)：SUCCESS。
- 新会话首先检查该 Parser CI 的终态与 jobs；随后检查因补充 handoff/state 提交而触发的最新 PR head 检查。不得复用旧 head 的失败结果，也不得把 queued/in-progress 写成 success。

## 开源运营案例复核

研究增补：[docs/research/dispatch_02b4_clock_provenance_and_operator_signal_addendum_2026-12-15.md](../research/dispatch_02b4_clock_provenance_and_operator_signal_addendum_2026-12-15.md)。

本轮核对的公开案例：
- HOMER #1160：12-14 closed；maintainer 12-15 表示 compaction schema fix 进入拟发 11.0.392，version bump/tag 当时仍待完成。
- HOMER #1162：12-14 closed；fix PR #1164 同日 merged，处理 settings DB DDL/WAL replay 崩溃循环。
- heplify #422：OPEN，RTCP BPF filter 退化导致大量 RTP 被送入 RTCP 用户态解析，用户报告高 CPU。
- heplify #411：旧版 UDP SIP fragment forwarding 案例，11-25 closed。
- VoIPmonitor #142：OPEN，IPFIX SIP-over-UDP length interpretation 导致截断；用户独立验证修复 patch。
- VoIPmonitor #143：OPEN，REGISTER batch write retry / transaction / duplicate-key queue issue。
- VoIPmonitor #117：2025 年旧案，不能当近期信号。
- PcapPlusPlus #1979：OPEN，FIN 后 late data / TCP reassembly 边界。
- sngrep #466：OPEN 的老案例，一个 TCP stream 多条 SIP message。

这些只是定性、可追溯的工程案例，不是 market-share、failure-rate 或目标现场根因统计。上游问题不能直接等同本项目 bug；只映射为独立回归设计和工具职责边界。

## 重要运行时和产品边界

- `service.py` 尚未接入 `resolve_rtp_stop_trust_inputs` 或此 capture-clock helper；02B.4 只是信任证据边界，不是生产 RTP-stop。
- 不因任何客户端 CaptureContext 的 `validity=verified` 而信任时钟。
- 不从 PCAP timestamp resolution、PCAPNG if_tsoffset、本地时区、单向 packet-arrival delta 猜 offset/UTC。
- 不支持 PTP/TAI→UTC scale conversion；没有转换证据即 unavailable。
- 未配置真实 host UTC source / signed clock provider / secret manager / collector data adapter 时，继续 unavailable/not_assessed。
- RTP-stop 仍 `not_assessed`。生产服务/NOC 接线在 02B.5/02B.6；Stage 02B.7 集成验收后才可讨论启用。
- 产品依然 v0.3.1 local Preview；KB v1.8.0 / 21 rules（13 active / 8 planned），active synthetic-only；field-confirmed=0、production-verified=0；D1-A BLOCKED，D1-C NOT_SELECTED。

## 新会话恢复顺序

1. 实时读取 main SHA、PR #240 最新 head、Draft 状态、exact-head Parser CI / Project Integrity 和 main post-merge 检查。
2. 阅读 `PROJECT_STATE.json` 的 `capture_clock_02b4_2026_12_15` 与 `session_state_sync_2026_12_15_02b4`。
3. 阅读本纪要、[docs/84](../84_02B.4_Trusted_Capture_Time_Provenance合同草案_2026-12-15.md) 和 [02B.4 research addendum](../research/dispatch_02b4_clock_provenance_and_operator_signal_addendum_2026-12-15.md)。
4. 若 run 49471485100 失败，按失败日志修复最新 head；不降低 Python 矩阵、TShark 5.0.0、TCP 10/100 MiB、paging/export、A/B、adversarial/high-cardinality gate。
5. exact-head 全绿后再 merge，并回读 main Parser CI / Project Integrity。
6. 02B.4 完成后才进入 02B.5 exact Dialog/Fork/SDP/MediaLeg runtime wiring；不要平行启动 D2.5-B1 或协议扩容。

GitHub Issues 在本仓库被禁用（API 410）；继续以 docs、PROJECT_STATE、PR、CI 和本纪要作为持久化记忆。
