# 2026-12-17 · 文件选择控件键盘可访问性修复与 02B.7 接续纪要

## Git 基线与分支
- Repository: `yqh-core/netparse-ops-lab`
- Base main: `0079f4f7bf9f51a9444fa5823e6d817257ca755a`
- Branch: `fix/ux-file-input-keyboard-accessibility-2026-12-17`
- Product: `v0.3.1 local Preview`, non-production.
- Base main Parser CI `49823159736` and Project Integrity `49823159476`: SUCCESS.

## 本轮源码审查
- 主 UI 文件是 `work/NetParse-Ops-Lab/web/index.html`；`src/NetParse-Ops-Lab-v0.3.1/` 是旧版快照，不应作为本轮活动修改入口。
- `.filebtn input{display:none}` 导致原生文件输入脱离键盘焦点顺序。鼠标可点击包裹 label，但 Tab 无法到达输入，已有 focus-visible 规则不能覆盖该控件。
- 本轮不改解析、上传事件和服务端接口，只修正控件可访问性。

## 实施
1. 文件输入改为 visually-hidden（1px、clip、clip-path），保留原生 input 焦点能力。
2. 新增 `.filebtn:focus-within` 明显焦点轮廓，使键盘焦点显示在可见标签。
3. 保留 `id=file`、multiple、accept、包裹 label 和 `aria-describedby=uploadHelp`。
4. 在 `tests/test_operator_first_ui.mjs` 增加回归：禁止 display:none；验证 visually-hidden 声明、focus-within 轮廓与 label/help 关联。

## 当前验收
- Code commits:
  - UI `1064fb3a4c3564ea1beb4926a94980381b6dd54d`
  - UI regression first draft `83acda1a3f63eb27ab213309a08d455e687ff7fd`; final corrected regression commit `5a0780aca4101aee33fa22dffc75f75b334b9e3e`
- Draft PR: [#265](https://github.com/yqh-core/netparse-ops-lab/pull/265).
- Latest exact head after test-assertion correction: `5a0780aca4101aee33fa22dffc75f75b334b9e3e`.
- Parser CI / Project Integrity: pending latest-head terminal checks; older-head checks do not qualify.
- This is a scoped accessibility fix, not completion of full UX-02 and not a closure of 02B.7.

## 02B.7 remaining engineering P0
- Privacy parity across logs, tracebacks, provider records and reports/exports (API error response redaction alone is not enough).
- Integrated Finding/Evidence/report/UI/cardinality and high-cardinality resource caps; TCP reassembly caps do not bound all earlier ParsedPacket/PacketSessionFact/report/UI working sets.
- Full Service/API/export/UI unknown/ambiguity and scope parity.
- Final 02B.7 DoD and exact-head/main post-merge gates.

## Research and product boundaries
- Wireshark 5.0.0 responsive/small-screen and color-blind theme work reinforces small-screen and non-color state tests.
- Arkime #4083 is a qualitative keyboard-navigation signal; NetParse adopts native control reachability/focus first, not a global shortcut system.
- sngrep/HOMER/VoIPmonitor/Arkime comparisons remain qualitative product/workflow evidence, not market share or failure-frequency statistics.
- Keep capture quality before inferred service status; distinguish OBSERVED/DERIVED/CANDIDATE, confidence, business severity, and capture completeness.
- Batch remains not_assessed for trusted RTP-stop until a per-capture trust contract exists.
- KB: 21 rules / 13 active / 8 planned; active rules are synthetic-only; field-confirmed=0 and production-verified=0.
- No WSL. Do not store field PCAP, Call-ID, private IP, secret, keys, token or voice payload in public GitHub.

## Next action
1. Refresh exact-head Parser CI and Project Integrity for this branch; fix real test failures only.
2. Merge only after both gates pass, then verify main post-merge checks.
3. Resume 02B.7 privacy/resource/unknown parity as the sole P0; keep UX-02 full and docs/91 behind the established stage gate.
