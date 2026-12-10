# D1-B HOMER 11 HEP ingest/query 实测对照计划

**日期：** 2026-12-11  
**工作包：** DISPATCH-IMS-D1 / D1-B.2  
**状态：** 市场/架构研究已完成；runtime POC 尚未运行。本文是实施门禁，不是 HOMER 已运行或字段 parity 报告。

## 1. 为什么下一项选 HOMER

sngrep 和 VoIPmonitor 分别验证了 SIP ladder/Dialog 与 CDR/RTP/RTCP 的离线工作流。HOMER 的价值不在于再做一个 PCAP parser，而是验证 HEP 摄取、多观察点/sensor 标识、SIP 注册/呼叫数据域以及协议事件的查询和检索。

HOMER 11 官方文档将产品定义为 HEP ingest、DuckLake storage、Node 和 Coordinator REST API 组成的观测平台；它接收 HEP，而不是把原始 PCAP/PCAPNG 当成自身的主要解析输入。官方 all-in-one 向导生成 ingest/storage/node/coordinator 配置；HEP UDP 默认端口为 9060，Coordinator API 默认端口为 8080。该角色与 NetParse 本地单包解析器不同，本次只在隔离 CI 运行对照。来源见第 8 节。

## 2. 成熟工具取舍

### HOMER 11

借鉴：
- HEP v2/v3 摄取和多 transport 接口；
- node_id / node_name / capture sensor 元数据；
- REGISTER 与 INVITE call transactions 独立分表；
- SIP response 按 CSeq method 归类；
- RTP、RTCP binary、RTCP JSON 和 SIP 以不同数据域储存；
- Coordinator API 和 SIP transaction search/call-flow 查询。

不照搬：
- 不把 DuckLake、Coordinator、Node、完整 UI 变成 NetParse 的强制依赖；
- 不把原始 PCAP 直接喂给 HOMER 并宣称完成 raw-PCAP parser comparison；
- 不把 HOMER 搜索结果当作逐帧/字段/offset oracle；
- 不复制 AGPL-3.0 代码或捆绑其二进制/容器进 NetParse 发布包。

### heplify 2.1.2

本次使用固定正式版 2.1.2，把它作为**临时 HEP exporter / PCAP replay agent**，不自行重造 HEP 编码器：
- 官方项目支持从 PCAP replay（-rf）、HEP destination（-hs）、最大速度 replay（-rs）和 EOF exit；
- 公开 release 页面显示 v2.1.2（2026-11-25）；该版本包含 PCAP replay EOF flushing、TCP reassembly timestamp 等修复；
- 项目 License 为 AGPL-3.0；CI 从固定 tag/commit 构建、只在临时 runner 使用，不分发产物、不保留数据库、PCAP 或 spool artifact。
- 开始实施前仍须精确固定 tag 对应的 commit、检查 source license 与构建环境，并回读 tool --version / binary SHA。

## 3. 运行对照拓扑

synthetic PCAP/PCAPNG → heplify offline replay → HEPv3 UDP/TCP → HOMER 11 Ingest → DuckLake storage → Node / Coordinator → REST API / homer search → NetParse evidence report

只使用仓库内 deterministic synthetic corpus。不得调用用户现场原始 PCAP，也不得把 SIP credentials、真实号码、SNMP community、音频、敏感 AVP 或数据库文件写入 workflow artifact。

## 4. 最小验证范围

第一批验证分开执行，防止将一个工具角色误当作全部协议覆盖：

| 检查项 | 输入/查询 | 最低成功证据 | 不宣称什么 |
|---|---|---|---|
| HOMER 服务启动 | 固定镜像/版本、all-in-one config | /health 成功，记录 Homer version、image digest 和 config hash | 不说明生产部署适配 |
| HEP ingest | heplify 对 combined synthetic PCAP replay 到 HEP UDP/TCP listener | sender exit 0，HOMER node/ingest 接收计数前后有变化；输入 SHA 与工具版本被记录 | 不等于所有 HEP 数据域完整入库 |
| REGISTER | 用测试 Call-ID 查询 event-type=registration 和 method=REGISTER | 找到 REGISTER 请求与 401/200 响应，响应按 CSeq method 归属 | 不等于 IMS subscriber binding/认证正确 |
| Call flow | 查询 d1b-connected-audio@example.invalid | 至少找到 INVITE、100、180、200(INVITE)、ACK、BYE、200(BYE)，Call-ID 一致 | 不等于根因诊断或完整业务多网元聚合 |
| RTP / RTCP | 按当前 Homer/HEP 版本的实际 field/table mapping 查询 | 报告捕获到的 RTP/RTCP 数据域、row count、SSRC/方向字段（若该路径有提供） | 无接收端 RTCP 时不推导丢包/jitter/MOS |
| sensor / 多观察点 | 同一 synthetic flow 以两个不同 node ID replay（仅在单节点验证后） | 返回行保留不同 node identity，NetParse 报告不将其错误去重成单一 sensor | 不等于跨现场时钟已校准 |

## 5. HEP sender / capture 纪律

推荐先使用 heplify 已有 PCAP replay 功能，不自行实现 HEP packet format。验证前记录：
- heplify tag/commit、--version 输出、binary SHA-256；
- HOMER image tag + immutable digest + Homer version；
- PCAP input SHA-256、manifest SHA-256、frame count 和 corpus ID；
- node ID/name、HEP transport、filter、capture timestamp；
- sender stdout/stderr 的脱敏摘要、replay exit code 和 elapsed time。

不得启用 heplify log_payload 或 debug payload/hex 日志；不得把完整 HEP payload、PCAP、音频、认证信息、临时配置、管理员凭据、DB 或 DuckLake 数据文件作为 artifact。只上传最小化的非敏感统计 JSON 与测试摘要。临时数据库/存储在 job 结束时销毁。

## 6. 实际字段映射校验与文档陷阱

HOMER 官方 Storage Layout 把 SIP 事务分到 call / registration / default 等表，并指出 SIP responses 按 CSeq method 路由；也单独列出 RTP、RTCP binary 和 RTCP JSON 数据域。这一点必须作为 NetParse 的交叉验证对象。

但官方文档对部分 RTP/RTCP proto type / CLI 名称的描述存在需要实际核验的差异：
- Storage Layout 页面将 hep_proto_34_default 描述为 RTCP binary、hep_proto_35_default 描述为 RTP；
- Search CLI 页面将 rtp CLI 别名标为 proto 34，同时将 rtcp 标为 proto 5（RTCP JSON）。

不能在未运行的情况下自行猜测哪个层面的名称是最终数据合同。runtime POC 必须保存真实查询字段/表名、node 输出和 sample counts；如 schema / CLI alias 语义不一致，分类为 documented-mapping discrepancy，暂不把该数字硬编码到 NetParse。

## 7. 验收门禁与退出条件

### Gate H1：工具可复现

- HOMER 使用经过核验的固定版本；Docker image 必须记录不可变 digest，不允许只留下 latest 标签；
- heplify source tag/commit 固定，build version / binary SHA 固定；
- Config、扩展初始化、HEP listener、Coordinator API 全部在 isolated runner 可复现。

### Gate H2：SIP 摄取和查询

- REGISTER request/response 可按 registration 域查询；
- 呼叫 Call-ID 可回查指定 SIP message 集合；
- CSeq method 的响应归类正确；
- 查询结果的 field/column names、单位、时间基准和 row counts 写入非敏感 JSON；
- NetParse/sngrep/HOMER 对同一 scenario 的差异逐项归类。

### Gate H3：媒体和采集点范围

- 在 Homer 当前版本的实际 mapping 确认 RTP/RTCP data domains；
- 如果 heplify 当前 replay mode 未发出 RTP 或 RTCP 数据，则标明 sender coverage limitation，不将空结果解释为 Homer 丢包；
- 两 node ID 样本单独验证 sensor identity；不得以同一个 node ID 模拟多个观察点；
- 不以单点 PCAP 统计推导终端播放、主机 socket 收包或网络链路根因。

### Gate H4：安全和资源

- no raw PCAP / payload / credentials / audio / DB artifact；
- sender、HOMER 和数据库进程都有 timeout/stop/cleanup；
- Docker 容器和临时卷结束时销毁；
- workflow 不上传完整日志，只留脱敏摘要；
- CI 依赖与 License 仅用于隔离工具验证，不进入产品运行依赖。

只有 H1–H4 全部通过，才能把 D1-B HOMER runtime 标记为 synthetic runtime PASS。不能据此关闭 D1-A field parity，也不能批准 D1-C production decoder。

## 8. 官方来源（2026-12-11 复核）

- HOMER 11 官方文档与组件职责：https://sipcapture.github.io/homer/
- HOMER 配置向导、profile、默认 listener 和生成配置：https://sipcapture.github.io/homer/WIZARD/
- HOMER Coordinator API（auth、transaction search、health/status）：https://github.com/sipcapture/homer/blob/homer11/docs/COORDINATOR.md
- HOMER Search CLI（Call-ID、REGISTER、format、filters）：https://sipcapture.github.io/homer/SEARCH/
- HOMER Storage Layout（SIP method 分表、RTP/RTCP data domains）：https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md
- heplify source/replay options、PCAP replay flags、AGPL-3.0：https://github.com/sipcapture/heplify
- heplify v2.1.2 changelog（2026-11-25）：https://github.com/sipcapture/heplify/blob/master/CHANGELOG.md

## 9. 下一步执行顺序

1. 先完成 PR #43 精确 HEAD 的 TCP benchmark 并合并；再合并已通过 connected-call 媒体检查的 PR #46。
2. 用本计划新建独立 HOMER runtime workflow，先验证固定镜像、health 和 HEP SIP REGISTER/Call-ID search；不要一次实现所有数据域。
3. 按 runtime 输出修正协议/字段映射，补 RTP/RTCP 和多 node 视图；任何差异都要保留 tool output 证据。
4. HOMER runtime 通过后修订 D1-B 研究状态；D1-A 授权现场 parity 继续独立等待；D1-C production decoder 继续 NOT_SELECTED。


## 10. 2026-12-11 合并后状态增量

本节覆盖本文最初编写时 PR #43/#46 尚未合并的历史状态；后续冲突以本节和 GitHub 实时 main/Actions 为准。

- PR #43 已合并到 main，merge commit：`b7fb5934d2c9380baca40799889a632eee9365ed`。
- PR #46 已合并到 main，merge commit：`0e59c7e71525062e1a651f5d1c43682e7bb2481f`。
- PR #46 connected-audio-media synthetic run 中，VoIPmonitor Sniffer 2026.11.0 产出 5 条 CDR、1 条 connected CDR、4.0 秒 connected duration、3 条 RTP stream rows、2 条 RTCP nonzero rows；NetParse Parser、TShark 5.0.0、sngrep 1.10.0、VoIPmonitor、Project Integrity 与 TCP/scale PR checks 已通过。
- 合并后 main HEAD 是 `0e59c7e71525062e1a651f5d1c43682e7bb2481f`。当前 main Parser Python 3.10–3.13、TShark 5.0.0、sngrep 1.10.0、VoIPmonitor 2026.11.0 和 Project Integrity 已 SUCCESS；main TCP mode benchmark run `48593152143` 在本次最后回读时仍 IN_PROGRESS。不得将旧 PR HEAD 结果当作 main 全部检查完成。
- 下一项实际开发为 HOMER HEP ingest/query runtime slice。保持本文 H1–H4 门禁，先做最小 REGISTER/Call-ID 搜索；不一次扩展所有数据域。
- D1-A 授权现场 PCAP parity 仍 BLOCKED；D1-C production decoder 仍 NOT_SELECTED。

### 10.1 新的执行顺序

1. 完成 main TCP benchmark run 48593152143 并确认 main check-runs 全部成功。
2. 固定 Homer image tag/digest、Homer version、heplify v2.1.2 tag/commit 和 binary SHA。
3. 在隔离 workflow 内生成 all-in-one config，启动 Homer，检查 /health。
4. 使用 heplify PCAP replay 将 combined synthetic corpus 发送至 HEP ingest；只记录脱敏统计，不保存 PCAP、HEP payload、DB、DuckLake volume 或认证材料。
5. 通过 Homer Search/Coordinator 查 REGISTER 和 connected Call-ID；验证 CSeq method、时间、sensor/node identity，并记录实际 RTP/RTCP schema/table/field mapping。
6. 若 heplify 未实际发送某数据域，则标记 sender coverage gap，不把空查询误判为 Homer 丢包或数据丢失。
7. H1–H4 全部过后，才标记 D1-B HOMER runtime synthetic PASS；这不会关闭 D1-A，也不会选定生产 decoder。


## 10. 2026-12-11 首轮 HOMER HEP runtime 实测结果

### 10.1 固定版本和执行路径

- HOMER Core 11.0.367，官方 amd64 deb SHA-256：`ed77dc2c8b52afb1024c9bd1b51d9afeaa5c91afa687a0b13fb81130dedfd594`。
- heplify 2.1.2，官方 Linux amd64 SHA-256：`bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564`。
- 版本和上游 commit：HOMER commit `834810f`；heplify commit `3c4ad7c`。
- 运行方式：248 帧 synthetic PCAP → heplify `-rf` / `-m SIPRTCP` → HEPv3/UDP localhost:9060 → HOMER writer-only ingest → local DuckLake SQL CLI。Node/Coordinator/Prometheus 均关闭，本轮验证的是 HEP 收包、存储和 SQL 数据查询，不是 HOMER UI/API 或多节点完整部署。
- Combined PCAP SHA-256：`9ea86ceff8576b16097a1627ec827bcc897f22f2e0c501e6b28810f9a64f6d1c`；manifest SHA-256：`91a3cf0e5380514735154bbd6173d5857d10742067fa84627164c83b679ae89a`。

### 10.2 五项查询计数

| HOMER 数据项 | 实测结果 | 最低要求 | 结果 |
|---|---:|---:|---|
| connected Call-ID SIP call rows | 7 | 6 | PASS |
| CSeq method=INVITE / response=200 | 1 | 1 | PASS |
| CSeq method=BYE | 2 | 1 | PASS |
| REGISTER rows | 4 | 4 | PASS |
| RTCP rows（`hep_proto_5_default`） | 6 | 1 | PASS |

<badge color="success">HOMER HEP runtime PASS</badge>

Actions run `48595245768`，job `149325940177`。实际执行中，第一轮 SQL 查询早于首次 Parquet flush，出现一次“表尚不存在”的可恢复 transient query error；第二轮查询成功，最终 `status=PASS`、`attempts=2`、`transient_failure_count=1`、`last_error=null`。这不是解析失败，也没有通过降低门槛通过。

### 10.3 产品吸收范围和限制

- 本轮通过的是 SIP call / REGISTER / RTCP JSON 数据域的 HEP ingest/index/query；HOMER 并未替代 NetParse 的 PCAP frame、byte offset、RTP sequence、SSRC、每方向媒体腿或 SDP m-line 解析。
- heplify 使用 `SIPRTCP` 模式，因此本轮 RTCP rows=6；不把这个数字称为 RTP stream count 或 RTP packet parity。
- 这次使用 HOMER writer-only + SQL CLI。尚未验证 Coordinator API、Web Search UI、多个 node/sensor 或跨观察点时钟校准。
- 所有输入均为 TEST-NET / example.invalid synthetic corpus。仅在 Actions Summary 输出版本、hash 和聚合计数；不上传 PCAP、HEP payload、DuckLake catalog、Parquet、临时配置、数据库、spool 或音频。
- D1-A 授权现场 PCAP parity 保持 BLOCKED；D1-C production decoder 保持 NOT_SELECTED。

最新 PR #48 exact HEAD 仍需等待 Python/TShark/Project Integrity/TCP benchmark 所有 required checks 完成；本节的 HOMER runtime 结果是当前 HEAD `1fb6f8a2716b822f5df588fdd8c99a3f6ce93a02` 对应的成功运行，但不等于 PR 全部质量门禁已关闭。


## 10. 2026-12-11 首轮 HOMER HEP runtime 实测结果

### 10.1 固定版本和执行路径

- HOMER Core 11.0.367，官方 amd64 deb SHA-256：ed77dc2c8b52afb1024c9bd1b51d9afeaa5c91afa687a0b13fb81130dedfd594。
- heplify 2.1.2，官方 Linux amd64 SHA-256：bfb2898781d271b453a34560da0cd54305bf5fda6ee0d1da8e64df518b7be564。
- 运行时版本/commit：HOMER commit 834810f；heplify commit 3c4ad7c。
- 运行方式：248 帧 synthetic PCAP → heplify -rf / -m SIPRTCP → HEPv3/UDP localhost:9060 → HOMER writer-only ingest → local DuckLake SQL CLI。Node/Coordinator/Prometheus 均关闭，本轮验证的是 HEP 收包、存储和 SQL 数据查询，不是 HOMER UI/API 或多节点完整部署。
- Combined PCAP SHA-256：9ea86ceff8576b16097a1627ec827bcc897f22f2e0c501e6b28810f9a64f6d1c；manifest SHA-256：91a3cf0e5380514735154bbd6173d5857d10742067fa84627164c83b679ae89a。

### 10.2 五项查询计数

| HOMER 数据项 | 实测结果 | 最低要求 | 结果 |
|---|---:|---:|---|
| connected Call-ID SIP call rows | 7 | 6 | PASS |
| CSeq method=INVITE / response=200 | 1 | 1 | PASS |
| CSeq method=BYE | 2 | 1 | PASS |
| REGISTER rows | 4 | 4 | PASS |
| RTCP rows（hep_proto_5_default） | 6 | 1 | PASS |

**HOMER HEP runtime 结果：PASS**

Actions run 48595245768，job 149325940177。实际执行中，第一轮 SQL 查询早于首次 Parquet flush，出现一次“表尚不存在”的可恢复 transient query error；第二轮查询成功，最终 status=PASS、attempts=2、transient_failure_count=1、last_error=null。这不是解析失败，也没有通过降低门槛通过。

### 10.3 产品吸收范围和限制

- 本轮通过的是 SIP call / REGISTER / RTCP JSON 数据域的 HEP ingest/index/query；HOMER 并未替代 NetParse 的 PCAP frame、byte offset、RTP sequence、SSRC、每方向媒体腿或 SDP m-line 解析。
- heplify 使用 SIPRTCP 模式，因此本轮 RTCP rows=6；不把这个数字称为 RTP stream count 或 RTP packet parity。
- 这次使用 HOMER writer-only + SQL CLI。尚未验证 Coordinator API、Web Search UI、多个 node/sensor 或跨观察点时钟校准。
- 所有输入均为 TEST-NET / example.invalid synthetic corpus。仅在 Actions Summary 输出版本、hash 和聚合计数；不上传 PCAP、HEP payload、DuckLake catalog、Parquet、临时配置、数据库、spool 或音频。
- D1-A 授权现场 PCAP parity 保持 BLOCKED；D1-C production decoder 保持 NOT_SELECTED。

最新 PR #48 exact HEAD 仍需等待 Python/TShark/Project Integrity/TCP benchmark 所有 required checks 完成；本节的 HOMER runtime 结果对应当前 HEAD 1fb6f8a2716b822f5df588fdd8c99a3f6ce93a02，但不等于 PR 全部质量门禁已关闭。
