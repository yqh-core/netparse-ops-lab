# 2026-11-30 · TCP FIN 序列关系证据驱动切片

## 本轮目标
按用户最新指令只推进 NetParse Ops Lab 的 TCP 工具，不分散到 DigDevBox 其他网站或任务。继续坚持真实用户问题 → 成熟工具源码/测试核验 → 最小整合缺口 → 真实/授权抓包验收。

## 新增证据
- MS-008：PcapPlusPlus #1979，2025-09-29，现场 FTP 被动传输 355 次中 14 次提取数据不足；TAP 双 USB 网卡、bonding 合并；FIN 帧在抓包文件顺序上提前出现，后续还有数据帧。原始完整 PCAP 无法公开。
- MS-009：同仓库 #1333（乱序/丢段导致 missing bytes 误算）、#1450（FIN 后 RST 状态处理）。同一仓库案例不能算独立市场来源。
- 成熟工具：Wireshark TCP Analysis 与 out-of-order reassembly；PcapPlusPlus TcpReassembly 源码对 FIN/RST 状态的处理；RFC 9293 §3.4/§3.6 作为序列/关闭语义依据。

## 代码变更候选
在 session 层区分抓包文件顺序与 TCP 序列空间：
- FIN 文件顺序先于其序列空间之前的数据：信息级 TCP_FIN_CAPTURE_ORDER_REVERSED。
- payload 序列区间落在 FIN 序列位置之后/重叠：低置信度 TCP_DATA_AFTER_FIN_CANDIDATE。
- FIN 携带 payload 时，FIN 序列位置在该 payload 之后。
- 增加会话级事件字段与三类单测。
不将任何候选提示直接写成端点违规或根因。

## 变更文件
- work/NetParse-Ops-Lab/netparse/sessions.py
- work/NetParse-Ops-Lab/netparse/triage.py
- work/NetParse-Ops-Lab/tests/test_tcp_connection_generation_and_dupacks.py
- docs/research/market_signal_evidence_2026-11-30.md
- work/NetParse-Ops-Lab/docs/IMPLEMENTATION_PLAN.md
- docs/11_长期研发总控台.md
- docs/21_协议工具市场驱动开发与验收SOP.md
- PROJECT_STATE.json

## 验收状态
本轮执行环境不能解析 github.com DNS，无法 clone 项目到本地运行 pytest；GitHub Actions 最近失败均为 0-step startup failures，不能当成代码测试失败或通过。因此代码将以 Draft PR 提交，等待 CI 环境恢复后执行完整测试、TShark 差分和真实 PCAP 验证。原始 MS-008 PCAP 不公开，现场复现状态 UNKNOWN。

## 下一步
1. 对照 PcapPlusPlus #1979 讨论更新，核对 FIN 与双接口合并语义。
2. 解决 Actions 0-step runner bootstrap 问题，实际执行 pytest Python 3.10–3.13 与 TShark golden。
3. 补充许可可用的公开 PCAP 或生成等价最小 PCAP，验证 FIN capture-order / sequence-space cases。
4. 完成代码验收后再合并；不发布未验证的产品版本。

## Exact-head GitHub Actions result
- Draft PR #1: https://github.com/yqh-core/netparse-ops-lab/pull/1
- Exact head: 674be2d8f29698e6bc90a50f58e99983d723e690
- Parser CI run 46350131221 and Project integrity run 46350131254 both completed FAILURE in ~2–3 seconds.
- All five jobs report runner_id=0, empty runner_name and empty steps; log downloads return 404 BlobNotFound.
- Therefore no pytest or project-state validator execution is evidenced. Root cause remains UNKNOWN; this is not classified as a code test failure or pass.
- PR #1 stays DRAFT; no merge, release or field reproduction claimed.

## Corrected exact-head state
- A literal escaped newline in the session result mapping was detected during GitHub readback and corrected in commit d540b2f8258dcaf33535db73d8a3cd8f527e9cd2.
- Latest Parser CI run 46350346735 and Project integrity run 46350346712 again failed before runner assignment: runner_id=0, runner_name empty, steps=[] for all five jobs.
- The branch is syntactically corrected by source inspection, but no Python test, compile or project-state check has executed. Keep all test status UNKNOWN/BLOCKED, not PASS.

## Final code/test slice update
- Added a fourth regression test for FIN capture-order analysis across 32-bit sequence-number wraparound.
- Latest code/test commit: e8ff0eed2391c4dffc8e063b18ab3e56b5530e0d.
- Parser CI run 46350375925 and Project integrity run 46350437293 again failed before runner assignment; every job has runner_id=0, empty runner_name and steps=[].
- Four regression tests are present in source, but none has executed. All automated verification remains BLOCKED/UNKNOWN.

## Latest exact-code CI observation
- Parser CI run 46350492614 for the four Python versions and Project integrity run 46350492675 both failed before runner assignment; all jobs have runner_id=0, empty runner_name and steps=[].
- Latest branch project-state run 46350552504 has the same 0-step failure shape.
- The four regression tests are committed, but no test process has executed. Do not treat these as code failures or PASS results.

## Competitor source review update
PcapPlusPlus maintainer reply on #1979 (2025-10-01) explicitly says current TCP reassembly does not support data arriving after FIN and that delayed cleanup is nontrivial. Source inspection confirms direction-level gotFinOrRst guard around TcpReassembly.cpp lines 2307–2327 and FIN/RST close/fragment cleanup around 2696–2736. Wireshark already offers TCP out-of-order analysis; TShark comparison is mandatory before treating our heuristic as an actual gap.

## Additional technical corroboration
A Wireshark contributor's DRAFT architecture note for Wireshark 3.2.x also documents that out-of-order FIN can lead to incorrectly reconstructed streams and links historical Bug 16289. The Bugzilla page was not accessible in this research session, so this is secondary engineering evidence only, not a verified current bug status or independent user-demand sample.
