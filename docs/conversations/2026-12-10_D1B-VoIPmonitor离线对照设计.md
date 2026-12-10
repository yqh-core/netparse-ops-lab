# 2026-12-10 D1-B VoIPmonitor 离线 CDR/媒体质量对照：执行记录与接续

**仓库：** yqh-core/netparse-ops-lab  
**当前 PR：** [#43](https://github.com/yqh-core/netparse-ops-lab/pull/43)  
**分支：** feat/d1b-voipmonitor-runtime-evidence-2026-12-10  
**当前 head：** 3d821d4ceab8b4cddc99c8d6bebc31ecaee85cb0  
**基线 main：** 0bc1495e3231c937ce4a949bf676bbc5b62350b0

## 1. 已经通过的成熟工具对照

sngrep 1.10.0 使用官方固定 source commit `3b5a62b27b1851784a9bd8d358828164f46d1793`，在 GitHub Actions 临时构建并离线运行 D1-B 合成 PCAP：

- PR #42 exact-head runtime run 48582884629 SUCCESS；
- PR #42 main post-merge runtime run 48584269584 SUCCESS；
- main post-merge Parser CI run 48584269349 SUCCESS；
- 对 37 帧输入，五组 synthetic Call-ID 和 required SIP markers 全部 matched；观测到 REGISTER/INVITE/PRACK/CANCEL/ACK/BYE 与 100/180/183/200/401/487。
- 运行时间约 0.50 秒；输入输出 SHA-256 和工具版本记录在 workflow log。
- 仅证明 SIP 呼叫/Dialog/message-flow 视角，不等于 frame/offset 或媒体质量 parity。

## 2. VoIPmonitor 真实运行尝试（尚未 PASS）

工具：官方 VoIPmonitor Sniffer 2026.11.0 static 64-bit；不包含商业 Web GUI。

### 首轮 head 48b5f11
- Project Integrity 48584554654 SUCCESS。
- Parser CI 48584554741 失败：测试导入了未定义的 `parse_single_count`，随后已补函数。
- VoIPmonitor runtime 48584555296 失败：MariaDB CLI 默认要求 TLS，但测试 MariaDB 服务没有启用 TLS。失败发生在创建数据库用户，Sniffer 没有启动。

### 第二轮 head 59fb40b
- MariaDB 客户端安装和创建用户成功；
- 官方 2026.11.0 静态 Sniffer 下载及 `--version` 检查成功；
- 同一 D1-B synthetic PCAP 生成成功；
- Sniffer 离线 `-r` 返回 exit code 0；
- 但随后查询目标数据库发现 `voipmonitor_d1b.cdr` 不存在。没有 CDR/RTP rows，因此**未完成工具运行对照**。

### 当前 head 3d821d4 的修正
1. 保留 `--skip-ssl`。
2. 不再预建空数据库；用临时 MariaDB 中的 root 账户，由 Sniffer 按官方 `mysqldb` auto-create 路径创建目标库与 schema。
3. 在执行 SQL 查询前保留 Sniffer stdout/stderr、exit code、elapsed time、以及 `SHOW TABLES`，便于区分 DB/schema、抓包解析和 CDR 关闭/写入问题。
4. 仍以至少 2 条 CDR 和至少 1 条 RTP stream 为最低 PASS 门槛。

PR #43 当前保持 OPEN；最新 head 精确检查和 VoIPmonitor workflow 重跑尚未完成。不要把 exit code 0 当作 CDR 生成成功。

## 3. 隐私限制

- 临时 MariaDB 容器/数据库仅用于该 CI job，不保存 artifact。
- 配置：`savesip=no`、`savertp=header`、`saveaudio=no`、`savegraph=no`。
- 不上传 PCAP、数据库、spool、临时配置或音频；报告仅保留非敏感统计与工具/输入 hash。
- 该数据均为 synthetic regression，不代表授权现场抓包验证。

## 4. 接续顺序

1. 以 PR #43 最新 head `3d821d4` 重新跑 Parser CI、Project Integrity 和 VoIPmonitor workflow。
2. 若 CDR/RTP 表产生，读取实际 CDR 行数、RTP stream 行数、RTCP 质量字段，并记录 archive/binary/input hash。
3. 若仍无 CDR 表，先看保留的 stdout/stderr 与 SHOW TABLES；必要时对照官方 schema 初始化过程，明确阻塞，不猜测。
4. VoIPmonitor 证据完成后，推进 HOMER HEP ingest/query；D1-A 仍等待授权脱敏 IMS field PCAP。
5. Decoder production selection 保持 NOT_SELECTED，直到许可证/分发/部署/隐私/性能/取消/回退门禁均通过。

新会话启动语：**按 GitHub 的项目计划和工作方法进行推进。**


## 5. 最新源码结论与修正

最新运行 head `6d468cd` 的实际证据：
- 官方 Sniffer 2026.11.0 退出码 0，耗时 73.217684 秒；
- stdout 显示完整读完 37 帧并识别 4 个新呼叫；
- SQL 错误反复指出 sensors、cdr_sip_response、cdr、cdr_stat_values 不存在；
- `SHOW TABLES` 仅有 ssl_sessions；
- 所以 0 CDR rows / no RTP metric result，不能判 PASS。

上游源码已确认：
- CLI 表定义了 `--update-schema`，映射到 `_param_update_schema`；
- 解析参数后进入专门分支，执行 `SqlInitSchema()`；
- `SqlInitSchema()` 调用 `createSchema(connectId)` 与 `checkSchema(connectId)`。
- 正常离线流程当前没有执行这一显式初始化步骤。

PR #43 最新代码增加：先用同一临时配置运行 `--update-schema`，将 schema 命令 stdout/stderr 与 `SHOW TABLES` 记录进报告，确认存在 cdr 后才运行 `-r`。最新 head `1565ea6` 的 exact-head Actions 结果待验证。


## 6. 首次 VoIPmonitor 运行结果

PR #43 head `213484f` 的 runtime run `48587978823` 已 SUCCESS：
- tool: 2026.11.0(b771)
- archive SHA: `bb637f0f030939b59380f65b8023175f0995d23f1db8e740c92a0af52d3dada9`
- binary SHA: `7655ab13be76784ba8aeae43bf4d23e2f3a35bd6d6ec810ec69071ec84b76f0d`
- input: 37-frame synthetic PCAP SHA `91a2d43139c2a923cbb585d5dc7cd9b8a4cbd31aa9e6cb96b463d6f4d7b05f25`
- `--update-schema` exit 0; `-k -r` exit 0, elapsed ~2.22s
- DB evidence: 4 CDR; 0 connected; 1 RTP stream; 1 RTCP nonzero row.
- no SIP/full RTP payload/audio persistence.

结论：同语料 VoIPmonitor 的 CDR/RTP/RTCP 基础输出链路已实测通过；本 corpus 不含 VoIPmonitor 识别为 connected 的呼叫，不能以此验证 connected-duration 语义。后续需要新增一个真正建立的 deterministic media scenario。

### Parser CI
head `213484f` Parser CI `48587978838` 因新增测试文件的 import 行把换行写成字面 `\\n` 而失败。已修复多行 import，当前 head `81882ee493d66dc6488fe521d5d868b30a7c61a8`，等待新的精确 head 检查。


## 7. PR #43 当前最新 head 精确状态（2026-12-10）

最新 PR #43 head：`2d51fd451a40c3fb0b82d3d48f43b3585ee9c930`。

- Project Integrity：run `48588883009` SUCCESS。
- VoIPmonitor Sniffer 2026.11.0 runtime：run `48588882962` SUCCESS。
- Parser CI：run `48588882988`；Python 3.10/3.11/3.12/3.13 测试套件均 SUCCESS，TShark 5.0.0 oracle SUCCESS；TCP 10 MiB benchmark 在本次交接时仍处于运行状态，必须等最终 conclusion。
- VoIPmonitor 专项再次复现：`--update-schema` exit 0（约 0.325s），表结构包含 `cdr` 和 `cdr_rtp`；随后 `-k -r` exit 0（约 2.203s）。同一 37 帧 synthetic PCAP 得到 4 CDR、0 connected calls、1 RTP stream、1 条有非零 RTCP loss 的 CDR。
- 固定工具与输入 hash 与上一节一致；不上传 PCAP、数据库、spool、配置或音频。

**验收边界：** D1-B 的 VoIPmonitor CDR/RTP 元数据离线链路通过；不能说已验证接通媒体质量，因为 connected_calls=0。下一项先补一个独立的 INVITE 200/ACK + 双向 RTP + BYE 场景。PR #43 仍 OPEN，尚未合并。
