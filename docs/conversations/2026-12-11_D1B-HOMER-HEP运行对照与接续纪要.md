# 2026-12-11 D1-B HOMER HEP 运行对照与接续纪要

**仓库：** yqh-core/netparse-ops-lab  
**主分支基线：** 0e59c7e71525062e1a651f5d1c43682e7bb2481f（PR #46 merge）  
**PR：** #48 https://github.com/yqh-core/netparse-ops-lab/pull/48  
**当前检查分支：** feat/d1b-homer-hep-runtime-2026-12-11  
**当前主工作包：** DISPATCH-IMS-D1

## 1. 本轮完成

- 核对主分支：PR #46 已合并，Connected Media 场景已进入 main。
- Connected Media 合成场景：211 帧，双向 200 个 PCMU RTP 包，4 个 RTCP datagram；VoIPmonitor 报告 1 条 connected CDR，connected_seconds=4.0。
- 对标官方 HOMER 11.0.367（2026-10-20）与 heplify 2.1.2（2026-11-25），校验官方发布资产 SHA-256。
- 添加 HOMER HEP runtime comparator、5 项计数验收测试、隔离 GitHub Actions workflow。
- PR #48 的前一精确 HEAD b33173e9 实际通过 HOMER runtime：
  * SIP call rows=7
  * INVITE 200 rows=1
  * BYE rows=2
  * REGISTER rows=4
  * RTCP rows=6
  * Homer job run 48593901284 / job 149321037985 SUCCESS。
- 同一头上 Parser Python 3.10–3.13、Project Integrity SUCCESS；TShark 与 TCP benchmark 当时仍在运行。

## 2. 实际运行观察

- 首轮 SQL 查询发生在第一批 Parquet 文件 flush 前，返回 table not exists；poll 脚本重试后所有五项门槛 PASS。
- 随后将报告字段从 poll_error 修订为 query_polling.transient_failure_count / first_transient_error / last_error，避免将可恢复的初始无表窗口误当成最终错误。
- 该修订产生最新 HEAD b01a3f7a027f64bf9051e5cdcd6304249f2dcfb4。该 exact HEAD 的完整 checks 需要重新回读；此前 PASS 属于 b33173e9，不能直接迁移。

## 3. 当前架构决策

- HOMER 是 HEP ingest/query/多观察点平台，不是 raw PCAP dissector；heplify 负责 PCAP-to-HEP 适配。
- 当前 HEP 切片只验证 SIP 与 RTCP 数据域，不宣称 HOMER 覆盖 NetParse 的 RTP packet sequence/SSRC/SDP media relation。
- HOMER/heplify 仅用于隔离 CI 参考，不分发、不复制 GPL/AGPL 代码、不加入 NetParse 默认运行依赖。
- D1-A 授权现场 PCAP parity 仍 BLOCKED；D1-C 生产 Decoder 仍 NOT_SELECTED。
- IMS KB v1.5.0：12 active / 8 planned；active 仍 synthetic-only，field-confirmed=0、production-verified=0。

## 4. 下一步

1. 读 PR #48 当前精确 HEAD（最新分支 SHA）全部 check-runs：Python 3.10–3.13、TShark 5.0.0、Project Integrity、HOMER HEP、TCP benchmark。
2. 核对最新 HEP report 的五项计数 PASS，确保 transient retry 字段按修订输出。
3. 全部 exact-head gates 通过后才合并 PR #48；随后关闭已被 PR #48 覆盖的 docs-only PR #47。
4. 下一组 deterministic corpus：VLAN/SLL2、IPv6/fragment、SCTP/Diameter、多观察点/时钟偏移/单向 SPAN/snaplen truncation。
5. 在授权脱敏现场 IMS PCAP 可用时推进 D1-A；D1-C 仍需完成许可、平台、隐私、性能、timeout/cancellation/fallback review。

## 5. 新会话恢复语

**按 GitHub 的项目计划和工作方法进行推进。**

先读取 GitHub main、PR #48 exact head/Actions、PROJECT_STATE.json、docs/39、docs/41、docs/42；不沿用旧 SHA、不把旧 HEAD PASS 当成新 HEAD PASS。


## 6. 最新精确运行结果与接续修正（2026-12-11）

PR #48 代码提交 `7db471ca4b6c08c818c8e477dd4b6ef3218e83e2` 的 HOMER job run `48594459138` / job `149323061281` 最终 SUCCESS，最终数据库计数：
- SIP Call-ID rows = 7
- INVITE + 200 = 1
- BYE = 2
- REGISTER = 4
- RTCP = 6

版本：HOMER 11.0.367 build commit 834810f，binary SHA-256 e51bf582585fe6ba7f9a1ed74cb0d97fe612282474bb26457289038d7c0834ad；heplify 2.1.2 source commit 3c4ad7c，binary SHA-256 bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564。
输入语料为 248-frame synthetic PCAP，SHA-256 9ea86ceff8576b16097a1627ec827bcc897f22f2e0c501e6b28810f9a64f6d1c。
SQL poll attempts=2，transient_failure_count=1；首轮在 Parquet flush 前未建表，第二轮全部门槛通过。

PR #48 随后把 README/PROJECT_STATE 等状态文件同步到旧 PR base；PR #47 的 docs 同步已先合入 main，因此 PR #48 当前分支报告 merge conflict。为避免冲突和丢失主线新文档，已建立 clean-base 分支 `feat/d1b-homer-hep-runtime-rebased-2026-12-11`（基于 main 5cef7c60），将 workflow、工具、测试、docs38/41/42、研究及纪要移植，并记录上述历史运行结果。该新分支的全部 checks 必须重新 PASS，旧 PR #48 不可直接强制合并。

当前阶段状态：
- Connected media: synthetic CDR connected_seconds=4.0 已通过 VoIPmonitor。
- HOMER: PR #48 代码 head 7db471c HEP runtime PASS；新 clean-base PR #49 正在重跑。
- D1-A field PCAP parity: BLOCKED，等待授权脱敏完整 IMS PCAP。
- D1-C production decoder: NOT_SELECTED。
- IMS KB：12 active 仍 synthetic-only；field-confirmed=0 / production-verified=0。
- 下一步先完成新 PR #49 exact-head Parser/Python/TShark/HOMER/TCP/Project Integrity gates；再更新 PROJECT_STATE 与主 README/console，随后扩展 VLAN/SLL2、IPv6/fragment、SCTP/Diameter、多观察点/时钟/截断语料。

新会话恢复语：**按 GitHub 的项目计划和工作方法进行推进。**
