# D1-B HOMER HEP ingest/query 对照计划与验收

**日期：** 2026-12-11  
**工作包：** DISPATCH-IMS-D1 / D1-B  
**主线关系：** 在 PR #46 已接通媒体场景之上，使用 HEP 适配路径验证 HOMER；本工作不引入 HOMER 作为 NetParse 运行依赖。  
**当前状态：** HOMER 11.0.367 + heplify 2.1.2 已在 PR #48 代码提交 `7db471ca4b6c08c818c8e477dd4b6ef3218e83e2` 的 GitHub Actions 上完成实际 HEP ingest/query 并 PASS；原 PR 后续文档状态提交与 PR #47 合并后的 main 存在基线冲突，现将相同代码和验收证据重新承接到基于最新 main 的 PR #49，新的精确 HEAD 门禁仍待复跑。

## 1. 为什么需要这个对照

成熟工具职责不同，不能把它们混成同一个 parser oracle：

- TShark：协议字段、值和偏移量参考。
- sngrep：SIP 呼叫列表、Dialog 和信令 ladder。
- VoIPmonitor Sniffer：离线 CDR、媒体腿、RTP/RTCP 指标。
- HOMER：HEP 多观察点采集、长期存储和查询平台。
- heplify：采集/回放 PCAP，生成 HEPv3 并转发到 HOMER；它不是 NetParse 的字段偏移 oracle。

因此 HOMER 的正确对照路径不是“把原始 PCAP 直接交给 HOMER”，而是：

同一份 D1-B PCAP → heplify 2.1.2 -rf → HEPv3/UDP → HOMER 11.0.367 ingest → DuckLake → SQL 查询

本轮运行在一个临时 GitHub Actions runner 上，不启动长期集群，不接公网，不将数据库、Parquet、PCAP 或音频作为 artifact 上传。

## 2. 固定版本与发布完整性

| 工具 | 固定版本 | 官方发布日期 | 自动化使用 |
|---|---|---|---|
| HOMER Core | 11.0.367 | 2026-10-20 | 临时本地 HEP receiver + DuckLake writer + SQL 查询 |
| heplify | 2.1.2 | 2026-11-25 | -rf PCAP replay，HEPv3/UDP 转发 |
| NetParse D1-B corpus | 2026-12-11-v2 | 本仓库版本 | 6 个 synthetic 场景，248 帧 |
| Python | 3.12 | CI 固定运行时 | comparator 和回归测试 |

CI 对官方发布资产做 SHA-256 校验：
- HOMER homer-core_11.0.367_amd64.deb：ed77dc2c8b52afb1024c9bd1b51d9afeaa5c91afa687a0b13fb81130dedfd594
- heplify heplify_linux_amd64：bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564

这些工具仅在临时 CI 环境中下载和运行，不打包进 NetParse、不复制其 GPL/AGPL 代码，也不作为产品解码依赖。

## 3. HOMER 的隔离运行结构

使用 HOMER 的 writer-only 运行形态：
- HEP UDP 只绑定 127.0.0.1:9060；
- 启用 HEPv2/HEPv3；
- SIPREC/VQRTCP 关闭；
- DuckLake 使用 runner 临时目录中的 SQLite catalog 和 Parquet data；
- Node、Coordinator、Prometheus 关闭；
- 不启用长期 retention、compaction、外部对象存储或公网监听；
- SQL 查询也使用相同的临时 HOME/extension cache；
- 结束时终止 HOMER 进程；整个工作目录留在 RUNNER_TEMP，不作为 artifact 上传。

## 4. 验收字段与判定

当前切片只验证 SIP + RTCP 的 HEP 入库/查询语义。查询以下计数：

| 查询对象 | HOMER 表/条件 | 最低要求 |
|---|---|---:|
| 已接通呼叫 SIP 消息 | hep_proto_1_call + 新场景 Call-ID | 6 |
| INVITE 最终应答 | 同一 Call-ID、cseq_method='INVITE'、response_code='200' | 1 |
| 呼叫释放 | 同一 Call-ID、cseq_method='BYE' | 1 |
| 注册阶段 | hep_proto_1_registration + REGISTER 场景 Call-ID | 4 |
| RTCP 统计/消息 | hep_proto_5_default | 1 |

全部门槛成功，才报告 PASS。只有 heplify replay 进程返回 0，或只有 SIP 数据入库，不足以通过。查询到 SIP 行但缺失 REGISTER、200(INVITE)、BYE 或 RTCP，都要保留为差异。

### 重要边界

- HOMER 存储布局把 proto_type=5 用于 RTCP JSON；本测试据此查询 RTCP 存储表。
- 不把 HOMER 的 RTP 统计当成 NetParse RTP 序列分析结果。HEP/HOMER 不承担本项目的包级 sequence、SSRC、每方向 flow、SDP revision/m-line 关联验收。
- 这项对照没有验证真实终端、SBC、NAT、网络拓扑或终端扬声器播放。
- D1-A 授权现场 PCAP parity 仍然是独立门禁，不因 HOMER synthetic runtime 通过而关闭。

## 5. 需要从 HOMER 借鉴什么

值得吸收的是它的 HEP 多观察点和查询数据组织方式，不是完整平台部署：

1. CaptureObservation：每条观察记录保留 sensor/node、接口/观察点、时间基准和源文件。
2. 协议数据域分开：SIP call / registration / other SIP 与 RTCP、DNS 等独立数据域，避免把不同语义混成一个记录。
3. 按业务键检索：以 Call-ID、时间窗、方法、响应码和 sensor 过滤，并保留 SIP ladder/查询结果。
4. 临时存储和生命周期：HOMER 适合长期、多观察点观测；NetParse 默认本地一次性 PCAP 分析，不需要先部署数据湖或采集集群。

## 6. 实现和安全约束

- 所有样本只使用 RFC 5737 TEST-NET 地址与 example.invalid 身份。
- 不使用真实终端号码、身份、认证口令、明文 SNMP community 或语音内容。
- 不上传 PCAP、数据库、Parquet、spool、配置或音频文件。
- 报告只保存工具版本、二进制 hash、输入 hash、帧数、SQL 查询语义和聚合计数。
- 不在产品中捆绑 HOMER/heplify，也不复制 AGPL/GPL 源码。
- HOMER HEP runtime 通过不等于生产 Decoder 被选定；生产 Decoder 状态仍为 NOT_SELECTED。

## 7. 来源

- HOMER 11.0.367 Release: https://github.com/sipcapture/homer/releases/tag/11.0.367
- HOMER architecture / HEP ingest / DuckLake / module layout: https://github.com/sipcapture/homer/tree/homer11
- HOMER storage layout: https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md
- HOMER SQL/search CLI: https://github.com/sipcapture/homer/blob/homer11/docs/SEARCH.md
- heplify 2.1.2 Release: https://github.com/sipcapture/heplify/releases/tag/2.1.2
- heplify PCAP replay and HEP transport: https://github.com/sipcapture/heplify/blob/2.1.2/README.md
- RFC 3261 SIP: https://www.rfc-editor.org/rfc/rfc3261
- RFC 3262 reliable provisional responses: https://www.rfc-editor.org/rfc/rfc3262
- RFC 3264 Offer/Answer: https://www.rfc-editor.org/rfc/rfc3264
- RFC 3550 RTP/RTCP: https://www.rfc-editor.org/rfc/rfc3550


## 9. 实际 HEP 运行结果（PR #48 代码提交 7db471c）

HOMER 11.0.367 + heplify 2.1.2 在 GitHub Actions run `48594459138` / job `149323061281` 完成真实 HEP ingest 与 DuckLake SQL 查询，结果 PASS：

| 数据域 | 实测行数 | 验收门槛 | 结果 |
|---|---:|---:|---|
| connected Call-ID SIP call rows | 7 | ≥6 | PASS |
| INVITE + 200 response | 1 | ≥1 | PASS |
| BYE method rows | 2 | ≥1 | PASS |
| REGISTER rows | 4 | ≥4 | PASS |
| RTCP rows | 6 | ≥1 | PASS |

工具版本与产物：
- HOMER：11.0.367，build commit `834810f`；binary SHA-256 `e51bf582585fe6ba7f9a1ed74cb0d97fe612282474bb26457289038d7c0834ad`。
- heplify：2.1.2，source commit `3c4ad7c`；binary SHA-256 `bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564`。
- 输入 corpus：`netparse-wired-dispatch-d1b-2026-12-11-v2`，248 frames；PCAP SHA-256 `9ea86ceff8576b16097a1627ec827bcc897f22f2e0c501e6b28810f9a64f6d1c`；manifest SHA-256 `91a3cf0e5380514735154bbd6173d5857d10742067fa84627164c83b679ae89a`。
- HEP replay command exit code 0；HOMER listener 仅绑定 localhost，DuckLake / Parquet / HOME / spill 均放在 runner temporary work directory；未上传 PCAP、HEP payload、数据库或 Parquet 文件。

运行时观察：
- 第一次 SQL polling 早于首批 Parquet flush，暂时出现 table-not-exists。
- 第二次 polling 得到全部五项数据；报告记录 `attempts=2`、`transient_failure_count=1`。这是可恢复的存储刷新窗口，不应被误判为最终数据丢失；同样不能因此删掉 retry telemetry。
- 此对照使用 heplify 的 `SIPRTCP` 模式，所以证明 SIP 与 RTCP 数据域的 HEP 摄取和查询，不代表 RTP packet-level sequence / SSRC / SDP m-line 关联已由 HOMER 完成；该能力仍属于 NetParse 自身的 PCAP 分析。
- 上述结果来自 synthetic regression corpus，不能替代授权现场 PCAP parity 或终端真实播放验证。

**分支接续：** PR #48 后续状态文档与 main 的 README/状态入口发生合并冲突。已把 workflow、比较器、测试和本计划移植到基于最新 main 的 `feat/d1b-homer-hep-runtime-rebased-2026-12-11`；新 PR #49 会重跑相同精确门禁，只有新 HEAD 再次通过才允许合并。

