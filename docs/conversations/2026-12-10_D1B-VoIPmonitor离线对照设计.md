# 2026-12-10 D1-B VoIPmonitor 离线 CDR/媒体质量对照第一切片

**工具版本：** VoIPmonitor Sniffer 2026.11.0（官方 GNU/GPL Sniffer；不使用商业 Web GUI）  
**固定输入：** PR #39 deterministic D1-B synthetic corpus  
**执行：** GitHub Actions 临时 runner + 一次性 MariaDB + 官方静态 Sniffer 二进制  
**隐私边界：** 独立临时数据库；savesip=no、savertp=header、saveaudio=no、savegraph=no

## 工具职责

比较 CDR、RTP stream 行与 RTCP 报告质量语义；不把它当成逐帧 field/value/offset oracle。商业 Web GUI 不纳入。

## 官方运行依据

- 官方下载页将稳定 Sniffer 列为 2026.11.0，2026-11-06 发布；Sniffer GNU/GPL，GUI 是独立许可产品。https://www.voipmonitor.org/download
- 官方重处理文档明确 `voipmonitor --config-file ... -r capture.pcap` 生成 CDR，并要求使用独立数据库，不应重处理到生产 DB。https://www.voipmonitor.org/doc/Reprocess_Historical_Calls
- 官方配置说明 `savertp=header` 保存 RTP header metadata，不保存音频 payload；CDR 质量指标不依赖完整 RTP 内容，`saveaudio=no` 禁用音频生成。https://www.voipmonitor.org/doc/Sniffer_configuration
- 官方数据库结构把 duration/connect_duration/bye、RTCP loss、RTP stream rows 分开保存，Call-ID basename 在 cdr_next.fbasename。https://www.voipmonitor.org/doc/Database_structure

## 自动化门禁

1. 官方 stable 64-bit Sniffer，运行时用 `--version` 精确要求 2026.11.0，并记录 archive/binary SHA-256。
2. 仅使用 D1-B synthetic PCAP，先核验 manifest SHA-256。
3. 用临时 MariaDB 数据库和非生产帐号，离线 `-r` 处理。
4. 禁用 SIP persistence 和 full RTP/audio payload persistence；仅保存 RTP headers。
5. JSON 证据记录版本、hash、输入、CDR 记录、RTP stream 行数、RTCP 非零报告数、耗时和限制；不上传 PCAP、database、spool 或临时配置。

当前实现与 workflow 已提交，精确 head Actions 成功之前，VoIPmonitor runtime 仍是 PENDING。
