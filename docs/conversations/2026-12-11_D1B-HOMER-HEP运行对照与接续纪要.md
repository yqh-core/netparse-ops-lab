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


## 6. 最新精确 HEAD 收口更新（2026-12-11）

PR #48 最新回读 HEAD：1fb6f8a2716b822f5df588fdd8c99a3f6ce93a02。该 HEAD 中：
- HOMER 11.0.367 + heplify 2.1.2 runtime job 48595245768 / 149325940177 SUCCESS。
- 查询计数：connected Call-ID SIP call rows 7、INVITE/200 1、BYE 2、REGISTER 4、RTCP 6，五项全部满足。
- transient startup query failure=1，query attempts=2，last_error=null。
- Python 3.10–3.13、TShark 5.0.0 oracle、Project Integrity SUCCESS。
- TCP mode benchmark run 48595245780 job 149326361008 在最后回读时仍 IN_PROGRESS；PR #48 不得在此门禁未完成前合并。
- Combined PCAP 248 frames SHA-256 9ea86ceff8576b16097a1627ec827bcc897f22f2e0c501e6b28810f9a64f6d1c；Homer binary SHA e51bf582585fe6ba7f9a1ed74cb0d97fe612282474bb26457289038d7c0834ad；heplify SHA bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564。

这轮实际运行是 writer-only DuckLake SQL 查询，不含 Coordinator/Web UI、多 node/sensor、RTP 方向/sequence 或现场 PCAP parity。下一个会话先读 PR #48 current exact head / check-runs / main base，再决定同步与合并；D1-A 与 D1-C 不因 HOMER runtime PASS 而关闭。
