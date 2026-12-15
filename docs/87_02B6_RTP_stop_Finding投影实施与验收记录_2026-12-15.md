# 87 · 02B.6 RTP-stop Finding 投影实施与验收记录

**日期：** 2026-12-15  
**代码 PR：** [#244](https://github.com/yqh-core/netparse-ops-lab/pull/244)  
**HEAD：** `f838e5437e3b6e655c7ab48475a056ac68bdc2d8`  
**main 基线：** `489275ff6af0b82228affdc5f29463cf1ff309b6`  
**状态：** PR #244 已合并；exact-head CI 全部成功。main post-merge Project Integrity 成功，Parser CI 查询时仍运行。本记录不代表现场/生产验证。

## 1. 实施目标

将 02B.5 已经由可信 host runtime 完整评估的 RTP-stop candidate 转换成统一 `transport-finding.v1`，让 per-Dialog media lifecycle 有规范化、可引用、可机器处理的本地 Finding。不要创建第二套告警 schema，不重新实现 SIP/SDP matcher，也不连接外部 NOC。

## 2. 本次代码改动

| 文件 | 改动 |
|---|---|
| `netparse/transport_findings.py` | 新增 `project_rtp_stop_findings`，复用现有 schema；固定 L5/RTP/media_activity、warning、LOW、UNKNOWN、DERIVED/candidate；Finding ID 由 capture scope 和 opaque refs 稳定生成；有界输出和帧证据 |
| `netparse/communication_media_lifecycle.py` | 现有已精确关联的 per-Dialog assessment 增加 `contract_ref` 与 `media_section_ref`（均为 opaque reference） |
| `netparse/service.py` | 可信 runtime 计算并重建 public media lifecycle 后，才调用 projector；有候选时挂接 `media_lifecycle.transport_findings` |
| `tests/test_transport_findings.py` | 新增 candidate 正例、固定语义、稳定 ID、opaque/privacy、非候选状态和无效 scope/ref/frame fail-closed 测试 |
| `tests/test_communication_media_lifecycle.py` | 增加 public assessment 行仅携带 opaque contract/media refs 的回归 |

## 3. Candidate 准入合同

只有全部满足以下条件才创建 Finding：
- media lifecycle schema/status 合法，scope 与 Section/interface 已明确；
- Dialog association 为 `DERIVED`，Dialog reference 格式为内部 opaque hash；
- assessment 同时满足 `status == "candidate"`、`candidate is True`、`evidence_kind == "DERIVED"`；
- `contract_ref` / `media_section_ref` 是内部 opaque ref；
- `last_rtp_frame` 是正整数，media index 在协议范围内。

映射固定：
- `schema_version=transport-finding.v1`
- `layer=L5`, `protocol=RTP`, `category=media_activity`
- `technical_alert=warning`
- `business_severity=UNKNOWN`, `confidence=LOW`
- `evidence_kind=DERIVED`, `relation_status=candidate`
- evidence 只引用最后 RTP frame，capture Section/interface scope 显式保留
- ID 仅依赖 capture scope 与 opaque Dialog/Contract/MediaSection refs

`unknown`、`not_assessed`、`not_triggered`、Dialog 非 DERIVED、evidence kind 非 DERIVED、缺失/无效 opaque refs、missing last RTP frame、scope 不完整均不生成 Finding。没有 provider 时 assessment 继续 not_assessed，默认报告不增加空的 Finding 数组。

## 4. 误报与告警边界

Candidate 语义只是“在已验证的 continuous-media policy 区间内，可信观察点未观察到匹配 RTP”。它不等于网络丢包、远端没有发送、终端扬声器无声、用户听不到、MOS 下降或物理线路故障。Finding 仅在本地报告，不调用短信、Webhook、工单或设备配置接口。

## 5. 已知 CI 状态（2026-12-15，PR exact HEAD）

- Project Integrity [49543814833](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49543814833)：SUCCESS。
- Parser CI [49543814851](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49543814851)：IN_PROGRESS。
- Python 3.10、3.11、3.12、3.13 测试矩阵：全部 SUCCESS。
- TShark 5.0.0 LinkType/field/byte-offset oracle：SUCCESS。
- TCP benchmark：10 MiB/full-vs-diagnostics 和 inline/on-demand 等工作仍在运行；100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 等后续 gate 未完成。
- 因 Parser CI 未结束，不可合并，不可宣称 PR 全绿。最终必须读取同一 HEAD 的 check runs。

## 6. 合并与下一阶段门槛

1. 继续监控同一 HEAD `f838e5437e3b6e655c7ab48475a056ac68bdc2d8` 的 Parser CI [49543814851](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49543814851)，不能通过提交新 SHA 绕过正在运行的完整性能门禁。
2. Parser CI 与 Project Integrity 全部 SUCCESS 后才合并 PR #244。
3. 合并后 main post-merge Parser CI、Project Integrity 均须 SUCCESS。
4. 更新 `PROJECT_STATE.json`、README、路线图、总控台与本次会话纪要，写入最终 main SHA 和 run IDs。
5. 下一唯一代码包 02B.7：端到端正例、trust negative/unknown、revoked/expired、clock/scope mismatch、Dialog/Fork/SDP revision/MID/BUNDLE、hold/release、capture filter/drop/truncation、batch isolation、privacy 和 resource acceptance。
6. Stage 02B 关闭后才进行 D2.5-B1 failure-domain-aware Finding/KB；不得在此期间扩协议范围。

## 7. 新会话恢复顺序

1. 读取 main HEAD、PR #244 状态、同一 HEAD check runs 和所有 Actions jobs。
2. 若 PR #244 仍 open，从该 PR 当前 HEAD 恢复；先完成 CI，处理失败项，不要重复实现。
3. 若 PR #244 已 merged，核验 main post-merge Parser CI / Project Integrity，再读取当前 `PROJECT_STATE.json`。
4. 阅读本文、docs/86、docs/85 及 `rtp_stop.py`、`rtp_stop_service.py`、`service.py`、`communication_media_lifecycle.py`、`transport_findings.py` 和相关 tests。
5. 02B.7 完成后才按路线图进入下一阶段。



## 8. 最终合并记录（2026-12-15）

- PR [#244](https://github.com/yqh-core/netparse-ops-lab/pull/244) 已合并至 main，merge commit `b9e0c2a8fdcff0cfe4de70a278bd19a67e0369d6`。
- Exact-head Parser CI [49543814851](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49543814851) SUCCESS；Exact-head Project Integrity [49543814833](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49543814833) SUCCESS。
- Python 3.10–3.13、TShark 5.0.0、10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality jobs 全部 SUCCESS。
- Main post-merge Project Integrity [49545586994](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49545586994) SUCCESS；Parser CI [49545586981](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49545586981) 查询时仍 IN_PROGRESS。
- 下一唯一工作包 02B.7：Service→Finding→bilingual UI→Evidence frame 端到端验收，合同见 docs/88。
