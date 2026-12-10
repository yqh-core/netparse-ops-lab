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
