# 2026-12-11 D1-B 已接通媒体验证与 HOMER HEP 计划同步

**仓库：** yqh-core/netparse-ops-lab  
**main 基线：** 5ee0188cf6c5cad0a2d41bc51519e8deed42c0aa  
**产品化基线：** docs/39（PR #44 已合并）  
**HOMER 下一步计划：** docs/41_D1B_HOMER_HEP摄取与查询实测计划.md  
**当前主工作包：** DISPATCH-IMS-D1

## 1. 本轮完成

- 验证 PR #43 exact head b36dca7829fda5d3bfed5e38338df24fa9eb4ebf 的 Python 3.10–3.13、TShark 5.0.0 synthetic oracle、VoIPmonitor 2026.11.0 offline runtime、Project Integrity 均 SUCCESS；10 MiB TCP benchmark 仍 IN_PROGRESS。
- 验证 PR #46 exact head 2c466ed51d30668ff90786bddeed23a10ee8d7c8 的 Python 3.10–3.13、TShark oracle、sngrep 1.10.0、VoIPmonitor connected CDR gate、Project Integrity 均 SUCCESS；10 MiB TCP benchmark 仍 IN_PROGRESS。
- PR #46 新增 connected-audio-media synthetic scene：INVITE / 100 / 180 / 200(INVITE) / ACK / 双向 RTP / 双向 RTCP / BYE / 200(BYE)。
- VoIPmonitor 运行输出实际为 5 CDR rows、1 connected CDR、3 RTP stream rows、2 RTCP nonzero rows；connected duration 为 4.0 秒。 workflow 强制 min_connected_calls=1。该验证仅为 synthetic runtime，不证明端点播放或现场网络质量。
- sngrep workflow 通过，并识别新增 Call-ID。
- HOMER 11 HEP runtime 对照仍未运行；完成了 docs/41 详细计划并刷新 README、文档索引、研发总控台和 PROJECT_STATE。

## 2. PR 顺序与当前状态

### PR #43
- exact head：b36dca7829fda5d3bfed5e38338df24fa9eb4ebf
- Python matrix / TShark / VoIPmonitor / Project Integrity：SUCCESS
- TCP 10 MiB benchmark：IN_PROGRESS
- 必须等 benchmark 完成后，以 merge commit + expected_head_sha 合并，保留 PR #46 stacked ancestry。

### PR #46
- exact head：2c466ed51d30668ff90786bddeed23a10ee8d7c8
- Python matrix / TShark / sngrep / VoIPmonitor / Project Integrity：SUCCESS
- TCP 10 MiB benchmark：IN_PROGRESS
- 堆叠于 PR #43，不能先于 #43 合并。#43 合并后要回读 PR #46 base、diff 和 exact-head checks，再决定合并。

## 3. HOMER HEP 调研和计划结论

- HOMER 11 是 HEP ingest + DuckLake + Node + Coordinator 的观测平台，不应当作 raw PCAP parser。
- 首选 heplify v2.0.28 作为临时 PCAP replay/HEP exporter，使用 HEP 传输把 deterministic synthetic PCAP送给 HOMER ingest。
- Homer all-in-one profile、HEP UDP 默认 9060、Coordinator REST 默认 8080；用 health 和 SIP transaction search 验证入库。
- 第一批只验证 HOMER服务启动、HEP ingest、REGISTER registration event、connected Call-ID SIP ladder，以及媒体数据域的实际输出。
- Homer官方Storage Layout与Search CLI对部分 RTP/RTCP protocol alias/type的列示需要 runtime 交叉验证；不能把不一致的文档数字直接写死。
- HOMER/heplify AGPL-3.0 代码只用于临时隔离 CI，不复制、不打包、不成为 NetParse runtime dependency。

详细的输入路径、工具版本固定、安全边界、查询出口和验收门禁见 docs/41。

## 4. 未完成与边界

- 两个 PR 的 TCP benchmark 仍运行；未合并。
- HOMER HEP ingest/query runtime 未执行。
- D1-A authorized sanitized field-PCAP parity BLOCKED；不得用合成包代替。
- D1-C production decoder NOT_SELECTED；许可证/分发/平台/隐私/资源/timeout/cancel/cleanup/fallback 门禁未完成。
- KB 12 active 仍 synthetic-only；field-confirmed=0、production-verified=0。

## 5. 下一会话执行顺序

1. 刷新 PR #43 / #46 exact head；等待 TCP 10 MiB benchmark 完成。#43 全部必需 checks 成功后用 expected_head_sha 合并；确认 main post-merge Parser CI 和 Project Integrity。
2. 对 PR #46 检查更新后的 base/head/diff 和 exact-head checks；所有门禁通过后再合并。
3. 新开 HOMER 11 runtime workflow：固定镜像 digest 与 heplify v2.0.28 source commit；构建/运行 heplify PCAP replay → HEP ingest → HOMER health/Coordinator search；只保留脱敏统计和查询行摘要。
4. HOMER runtime 结束后更新 D1-B 差异矩阵；D1-A 仍等待授权现场 PCAP；D1-C 仍 NOT_SELECTED。

**恢复触发语：** “按 GitHub 的项目计划和工作方法进行推进。”


## 7. 后续合并状态补充（2026-12-11）

在本纪要初稿之后完成：
- PR #43 merged: `b7fb5934d2c9380baca40799889a632eee9365ed`。
- PR #46 merged: `0e59c7e71525062e1a651f5d1c43682e7bb2481f`。
- PR #46 connected-call synthetic runtime: 5 CDR、1 connected CDR、4.0s connect duration、3 RTP stream rows、2 RTCP nonzero rows；所有 PR-level Parser/TShark/sngrep/VoIPmonitor/Project Integrity/TCP scale gates passed。
- Main post-merge Parser 3.10–3.13、TShark、sngrep、VoIPmonitor 和 Project Integrity 均成功；main TCP benchmark run 48593152143 在最后检查时仍 IN_PROGRESS。
- PR #47 本文档计划同步仍 OPEN，等待 Project Integrity 和 branch/main 同步后合并。

**下一步：**先完成 main TCP benchmark 与剩余 post-merge check；然后实现 docs/41 的 HOMER 11 HEP runtime workflow。D1-A 仍需授权脱敏完整现场 PCAP，D1-C production decoder 仍 NOT_SELECTED。
