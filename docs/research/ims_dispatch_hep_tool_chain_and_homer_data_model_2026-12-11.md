# 2026-12-11 HEP 工具链与 HOMER 数据模型研究增量

## 1. 本次官方版本核验

| 项目 | 官方 latest release | 发布时间 | 在 NetParse 项目中的角色 |
|---|---|---|---|
| HOMER Core | 11.0.367 | 2026-10-20 | HEP 接收、DuckLake/Parquet 存储、多观察点查询参考 |
| heplify | 2.1.2 | 2026-11-25 | 离线 PCAP replay → HEPv3 输出/采集代理参考 |

本轮确认 heplify 2.1.2 不等同于此前记录的 2.0.28。2.1.2 修正 static Linux amd64 发布包在旧 CPU/未暴露 x86-64-v3 的虚拟机上可能触发 Illegal Instruction 的问题；2.1.1 的 IPv4 分片修正仍包含在后续版本中。对 NetParse 的意义是：若未来把 heplify 当作可选外部集成，必须校验具体二进制版本和 CPU 平台，不能只看“Linux amd64”。

官方资产摘要（供 CI 固定依赖）：
- HOMER 11.0.367 amd64 deb SHA-256：ed77dc2c8b52afb1024c9bd1b51d9afeaa5c91afa687a0b13fb81130dedfd594
- heplify 2.1.2 linux amd64 SHA-256：bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564

## 2. HOMER 的真实数据模型

HOMER 11 的 HEP ingest 经过 Writer 写入 DuckLake，以 Parquet 文件和 SQLite catalog 组织数据；Node/Coordinator 为查询服务组件。单机验证可以使用 writer-only 形态，不需要启动 Node/Coordinator 服务。

在 11.0.367 的公开存储布局中：
- SIP call 方法消息（INVITE/ACK/PRACK/UPDATE/BYE/CANCEL 等）进入 hep_proto_1_call；
- REGISTER 进入 hep_proto_1_registration；
- 其他 SIP 方法进入 hep_proto_1_default；
- RTCP JSON 进入 hep_proto_5_default；
- RTP 有单独数据域，不能将其统计与 RTCP 混用；
- SIP 响应按 CSeq header 中的 method 路由，因此 200 OK 应结合 CSeq method 解释，而不能只按状态码分类。

SIP call 表包含 session_id（Call-ID）、timestamp、caller/callee、src/dst IP/port、method、response_code、cseq_method、protocol、node_id、cid、payload 和 data_extra 等字段。这支持按 Call-ID、阶段和观察点作检索，但不提供 NetParse 所需的 PCAP byte offset/frame 证据。

## 3. heplify 的实际 replay 能力

2.1.2 的 CLI 明确支持：
- -rf：读取 PCAP；
- -rs：忽略原始时间间隔、最大速度回放；
- -eof-exit：读到文件尾后退出；
- -hs：HEP 接收服务器地址；
- -nt：udp/tcp/tls 传输；
- -m SIPRTCP：SIP + RTCP 场景；
- 默认 HEP 传输为 UDP；
- -hi / -hn：HEP Node ID / Node Name；
- 支持 TCP SIP reassembly、IPv4/IPv6 defragmentation 和 HEP collector 等功能。

因此本轮的运行对照可以用同一份 synthetic PCAP 作为输入，通过 heplify 转换成 HEP 送入 HOMER；这验证的是 HEP 互操作/接收/存储/查询工作流，而不是两个 parser 对同一原始帧的 byte-for-byte 对拍。

## 4. 产品需求转化

借鉴 HOMER 时只保留对 NetParse 真正有用的四点：
1. CaptureObservation：每条数据记录明确 sensor/node、观察点、接口、时间基准；
2. Protocol domain separation：SIP call、REGISTER、other SIP、RTCP、DNS 等不同数据域；
3. Business-key search：按 Call-ID、CSeq method、response code、时间窗和 sensor 检索；
4. Multi-point correlation：跨观察点关系必须显式保存来源和关联置信度，不因地址相同或时间相近自动合并。

不引入 HOMER 的数据湖、长期 retention、compaction、Coordinator 或集群部署作为 NetParse 依赖。NetParse 主流程仍是本地 PCAP 导入和本地业务分析，HEP 适配作为可选的数据接入/对照方式。

## 5. 已知限制

- HOMER 的 HEP 存储表/协议类型命名只可用于各自的数据域；不能把 proto_type=5 的 RTCP 统计误称为 RTP。
- 本次自动化切片只要求 HOMER 观察到 SIP 呼叫建立/释放、REGISTER 和至少一条 RTCP 数据。RTP 包级 sequence/SSRC/方向分析仍由 NetParse 的 PCAP 解析链路负责。
- HEP replay 成功不等于现场 capture 完整；D1-A 授权现场 PCAP parity 保持独立 BLOCKED。
- 不上传原始 PCAP、HOMER catalog、Parquet、spool、配置或音频；只输出版本、binary/input hash 和聚合计数。

## 6. 来源

- HOMER 11.0.367 release: https://github.com/sipcapture/homer/releases/tag/11.0.367
- HOMER storage layout: https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md
- HOMER search CLI: https://github.com/sipcapture/homer/blob/homer11/docs/SEARCH.md
- HOMER modular architecture: https://github.com/sipcapture/homer/tree/homer11
- heplify 2.1.2 release: https://github.com/sipcapture/heplify/releases/tag/2.1.2
- heplify README / CLI flags: https://github.com/sipcapture/heplify/blob/2.1.2/README.md
- heplify changelog: https://github.com/sipcapture/heplify/blob/2.1.2/CHANGELOG.md


## 7. D1-B HOMER HEP runtime 实际执行结果（2026-12-11）

在 PR #48 前一精确 HEAD b33173e9 的 GitHub Actions 中，官方 HOMER 11.0.367 + heplify 2.1.2 runtime 成功完成：
- heplify 通过 -rf 读取 248 帧 D1-B synthetic PCAP，以 SIPRTCP 模式通过 HEPv3/UDP 发送到 localhost:9060；
- HOMER writer-only 实例成功接收 HEP 并写入本地 DuckLake/Parquet；
- HOMER SQL CLI 查询结果：7 个 connected Call-ID SIP call rows、1 个 INVITE/200、2 个 BYE method rows、4 个 REGISTER rows、6 个 RTCP rows；
- 五项门槛全部通过，HOMER HEP workflow job SUCCESS；
- 输入 combined PCAP SHA-256：9ea86ceff8576b16097a1627ec827bcc897f22f2e0c501e6b28810f9a64f6d1c；
- HOMER binary SHA-256：e51bf582585fe6ba7f9a1ed74cb0d97fe612282474bb26457289038d7c0834ad；
- heplify binary SHA-256：bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564。

注意：HOMER writer 在首次 flush 前，第一次 SQL 查询可暂时见不到 Parquet 表；运行脚本以有限重试等待全部五个门槛通过。最新报告修订 b01a3f7a 将该启动瞬态记录为 transient query retry，而不是最终故障；这个修订必须在最新 exact HEAD 重跑。

这仍然只证明合成语料的 HEP ingest/index/query；不代表现场抓包验证，不替代 NetParse frame/offset/RTP sequence 解析，也不选择生产解码依赖。


## 8. 最新精确 HEAD runtime 复验（2026-12-11）

PR #48 latest observed head 1fb6f8a2716b822f5df588fdd8c99a3f6ce93a02 的 HOMER HEP runtime job 48595245768 / 149325940177 成功：
- HOMER Core 11.0.367；official package SHA-256 ed77dc2c8b52afb1024c9bd1b51d9afeaa5c91afa687a0b13fb81130dedfd594；运行时 binary SHA-256 e51bf582585fe6ba7f9a1ed74cb0d97fe612282474bb26457289038d7c0834ad。
- heplify 2.1.2；official Linux amd64 binary SHA-256 bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564。
- Input：248-frame combined synthetic PCAP，SHA-256 9ea86ceff8576b16097a1627ec827bcc897f22f2e0c501e6b28810f9a64f6d1c；manifest SHA-256 91a3cf0e5380514735154bbd6173d5857d10742067fa84627164c83b679ae89a。
- Homer DuckLake SQL count results: SIP call rows=7, INVITE/200=1, BYE=2, REGISTER=4, RTCP=6；5 acceptance thresholds 全 PASS。
- Query polling: 2 attempts；第 1 次因首批 Parquet 文件未 flush 暂时无 hep_proto_1_call table；transient_failure_count=1；第 2 次查询成功；last_error=null。
- Homer 使用 writer-only 形态，HEP UDP listener 绑定 localhost:9060；Node/Coordinator/Prometheus disabled。此次不验证 Coordinator/REST API 或多 sensor。
- heplify 采用 SIPRTCP mode；本轮不提供 RTP stream count / packet sequence 对照。NetParse 继续负责 PCAP-level RTP/SSRC/sequence/media-leg analysis。
- Report only contains tool versions, binary/input hashes, SQL and aggregate counters；PCAP、HEP payload、catalog、Parquet、temp config 和 audio 没有上传。

同一精确 HEAD 已显示 Python 3.10–3.13、TShark 5.0.0 synthetic oracle 与 Project Integrity SUCCESS；TCP 10 MiB benchmark 仍在运行。HOMER 子工作流 SUCCESS 不代表 PR #48 所有 required checks 均已结束。

**结论：** D1-B HOMER HEP synthetic runtime slice 可标记 PASS；D1-A authorized field parity 仍 BLOCKED；D1-C production Decoder 仍 NOT_SELECTED。
