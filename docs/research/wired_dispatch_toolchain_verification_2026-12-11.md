# 有线调度工具链与采集诊断研究补充（2026-12-11）

## 目的与边界

本记录补充核验 sngrep 与 heplify 的官方 release、代码库和许可证，以及 VoIPmonitor 的采集诊断建议。它是工具能力和技术缺口研究，不是市场份额、用户数量或故障频率统计。

## 官方项目核验

| 项目 | 2026-12-11 核验 | 借鉴点 | 集成边界 |
|---|---|---|---|
| sngrep | GitHub Releases API /repos/irontec/sngrep/releases/latest 返回 v1.10.0，published 2026-11-25；tag commit 3b5a62b27b1851784a9bd8d358828164f46d1793；repo license GPL-3.0 | SIP call list/ladder、Dialog、RTP media view；作为 SIP 可视化与语义对照 | 不作为无缺陷 oracle；GPL-3.0 分发需单独审查；不拷贝实现代码 |
| heplify | GitHub repo API 核验默认分支 master，pushed 2026-12-08，license AGPL-3.0 | 采集 agent、HEP forwarding、TCP SIP reassembly、VLAN/ERSPAN、IP defrag、dedup、PCAP replay、Prometheus stats、多平台 capture | 更接近 collector/forwarder，不等价于 raw-PCAP 逐帧 field/offset parser；AGPL-3.0 对分发/修改有影响，当前只借鉴工作流 |
| HOMER / HEP | 现有仓库已完成 HOMER 11.0.367 + heplify 2.1.2 的 synthetic HEP ingest/query runtime | 多 sensor、事件存储和查询、注册/SIP/RTCP 数据域 | HEP ingestion 不替代 raw-PCAP frame provenance；不能把重型平台作为单文件分析依赖 |
| VoIPmonitor | 官方 troubleshooting 指南强调先确认包抵达正确 interface，再查看 RX errors/drops、SPAN ingress+egress、VLAN、snaplen、bond/bridge 和 offload | 将 capture quality 作为所有 SIP/RTP 根因诊断前置条件 | 设备/网卡 counters 仅在明确采集并带 source 时显示，不从 pcap 缺包推算接口 drops |
| Wireshark/TShark | 固定 5.0.0 用于项目的 synthetic field/value/offset oracle | 统一 dissector 字段与偏移校验 | oracle success 不等于完整字段 parity 或生产根因正确 |
| SIPp | 官方 v3.8.0 release 作为 deterministic scenario generator | 产生 REGISTER/auth retry、180/183、PRACK、fork、re-INVITE、BYE 和错误应答场景 | traffic generator，不是 parser，也不是现场需求证据 |

## 来源与核验链接

- sngrep latest release API: https://api.github.com/repos/irontec/sngrep/releases/latest
- sngrep release v1.10.0: https://github.com/irontec/sngrep/releases/tag/v1.10.0
- sngrep license/repository: https://github.com/irontec/sngrep
- heplify repository and license: https://github.com/sipcapture/heplify
- heplify changelog: https://github.com/sipcapture/heplify/blob/master/CHANGELOG.md
- VoIPmonitor capture troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
- HEP overview: https://github.com/sipcapture/hep
- sngrep TODO: https://github.com/irontec/sngrep/blob/master/TODO

## 产品结论

1. 第一阶段应把采集点、方向、Section/interface、VLAN、snaplen、timestamp、drop metadata 质量做清楚。否则 SIP“无响应”、RTP“单向”、中继“未发包”等报告容易误判。
2. SIP 仍以事务与 Dialog 为单位；180/183/200 结合 CSeq method、Dialog/fork 和 SDP，不做孤立状态码规则。
3. RTP/RTCP 分方向、每 m-line、SSRC/PT epoch；区分接口可见、主机 socket、应用解码和终端播放。
4. NetParse 的差异点是把 raw PCAP evidence、跨协议生命周期和易读的 next checks 串起来，而不是复制 sngrep/HOMER/VoIPmonitor 的工具界面/后端。
5. 未来要接入/分发第三方代码时，先做 license、security、platform、privacy、performance、cancellation/cleanup 和 fallback ADR。