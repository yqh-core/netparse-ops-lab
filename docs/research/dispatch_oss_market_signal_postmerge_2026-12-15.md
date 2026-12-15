# 开源社区与成熟工具状态复核增补（2026-12-15）

本文件记录本次 live GitHub Releases/Issues 复核。Issue 是定性线索，不代表市场份额、故障率，也不证明 NetParse 有相同缺陷。

| 项目 | 本次确认 | 取舍 |
|---|---|---|
| HOMER | 11.0.392 于 2026-12-15 发布；[#1160](https://github.com/sipcapture/homer/issues/1160)、[#1162](https://github.com/sipcapture/homer/issues/1162) 已关闭。Release notes 列 mixed-writer Parquet schema unify 与 settings DB WAL recovery | 11.0.391 的旧问题不再标为当前 OPEN；NetParse 保留 storage_or_query 归因和 restart/migration 测试，不复制 DuckLake |
| heplify | 2.1.2 于 2026-11-25 发布；[#422](https://github.com/sipcapture/heplify/issues/422) 仍 OPEN；[#411](https://github.com/sipcapture/heplify/issues/411) 已 CLOSED | #422 报告 SIPRTCP BPF header predicate 未应用、宽 UDP range 进入 user space；#411 是 2.0.27 UDP SIP fragment 报告。形成 filter over-selection 与 fragment 回归候选 |
| sngrep | 1.10.0 于 2026-11-25 发布；[#275](https://github.com/irontec/sngrep/issues/275) 仍 OPEN | 新版包括 codec column、F6 Media Inspector、SIP-free RTP inspection、RTPengine NG sessions、HEP TCP；#275 是历史 QinQ 双 VLAN 可见性问题，借鉴媒体视图并增加 QinQ 回归候选 |
| PcapPlusPlus | v26.07 于 2026-07-23 发布；[#2444](https://github.com/seladb/PcapPlusPlus/issues/2444) 于 2026-12-15 新建且 OPEN | crafted PCAPNG unknown LinkType 据报可导致未捕获异常/进程退出。未知 LinkType 必须安全拒绝/标记，不得崩溃或假装 Ethernet |
| VoIPmonitor | 官方 troubleshooting 文档说明 one-way audio 可由 SPAN/TAP 单方向镜像造成；Scaling 区分 capture CPU、disk I/O、SQL queue | 单侧 RTP 不能直接指定线路根因；捕获/存储/query 分层诊断 |
| HOMER ingest benchmark | 特定 loopback 环境显示 UDP socket buffer、burst/worker scheduling 和 TCP backpressure 表现不同 | 不把 benchmark 数字当现场容量承诺；不复制 HEP 数据湖 |

## 来源
- HOMER [11.0.392 release](https://github.com/sipcapture/homer/releases/tag/11.0.392)、[#1160](https://github.com/sipcapture/homer/issues/1160)、[#1162](https://github.com/sipcapture/homer/issues/1162)
- heplify [2.1.2 release](https://github.com/sipcapture/heplify/releases/tag/2.1.2)、[#422](https://github.com/sipcapture/heplify/issues/422)、[#411](https://github.com/sipcapture/heplify/issues/411)
- sngrep [1.10.0 release](https://github.com/irontec/sngrep/releases/tag/v1.10.0)、[#275](https://github.com/irontec/sngrep/issues/275)
- PcapPlusPlus [26.07 release](https://github.com/seladb/PcapPlusPlus/releases/tag/v26.07)、[#2444](https://github.com/seladb/PcapPlusPlus/issues/2444)
- VoIPmonitor [Sniffer troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting)、[Scaling](https://www.voipmonitor.org/doc/Scaling)
- HOMER [HEP ingest benchmark](https://sipcapture.github.io/homer/HEP_INGEST_MPPS/)

## 回归优先级
1. 当前 P0：02B.7 Service → Finding → bilingual UI → evidence frame。
2. D2.5-B1：PCAPNG unknown LinkType、QinQ、UDP fragments、RTCP filter over-selection、IPFIX length、TCP late FIN/RST、SIP stream framing。
3. 后续：queue/WAL/schema migration 作为 storage_or_query 诊断输入；不开发新的存储平台。
