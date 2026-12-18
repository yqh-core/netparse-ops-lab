# 通信运维开源工具与用户工作流证据增补（2026-12-18）

## 目的与证据边界

本次增补用于校准 NetParse 的用户工作流，不把竞品功能数量当成需求，也不把搜索结果当成事故频率统计。已有 2026-11-27 九表 389 条研究登记、12 月 10–15 日 IMS/运营商研究仍是更广泛的历史研究基线。本文件只补充核验到的公开官方工作流。

## 公开来源与可复用能力

| 来源 | 已核验的能力/工作流 | NetParse 取舍 |
|---|---|---|
| [Wireshark User Guide](https://www.wireshark.org/docs/wsug_html/) | TCP 会话状态分析；SEQ/ACK analysis；stream following；TCP reassembly；过滤 | 作为字段/值/offset oracle 与专业下钻参照；不重复实现成熟的通用显示过滤器生态 |
| [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) | CLI 读取 PCAP/PCAPNG、协议字段解码、过滤和统计 | 固定版本用于自动化差分；生产 decoder 仍须独立 ADR，不因 oracle 通过就默认捆绑 |
| [sngrep upstream](https://github.com/irontec/sngrep) | 按 SIP Call-ID 聚合消息、展示 ladder、支持离线 PCAP 和 live capture | 作为 SIP call-flow / Dialog 语义参照；NetParse 的差异化应是完整业务生命周期、采集质量、证据与排障建议的组合 |
| [SIPCAPTURE / HOMER](https://sipcapture.org/) | HEP capture、SIP/RTP/RTCP、Call-Flow、搜索、统计、REST API、packet drill-down | 借鉴多点摄取、检索和 call-centric 工作流；不把 HOMER 的 ingest/data lake 误当成离线 PCAP parser |
| [Yeastar HOMER 操作指南](https://help.yeastar.com/en/ycm-byoi/topics/view-and-analyze-sip-traffic-with-homer.html) | 通过时间范围和检索条件定位会话；检查呼叫建立、RTP 流和 QoS | 默认先定位目标通话，再看信令和媒体；避免在一个页面平铺所有原始字段 |

## 对产品的具体要求

1. **普通运维入口以业务为中心**：先选症状/通话，再显示 REGISTER → INVITE/响应 → SDP offer/answer → RTP/RTCP → release。
2. **证据必须可回跳**：每个判断可定位到 PCAP 文件、观察点、Section/interface、帧号、字段/偏移；不支持的证据必须明确说明。
3. **采集质量先于根因**：方向、snaplen、filter、drop、时间戳和接口覆盖不充分时，禁止从单点缺包直接推断链路丢包。
4. **状态不可混淆**：OBSERVED、DERIVED、CANDIDATE、UNKNOWN、not_assessed、ambiguous、scope mismatch 保持不同语义。
5. **默认简洁**：一条主结论、少量关键证据、限制说明和 1–3 个下一步检查；完整 SIP/TCP/SDP/RTP 字段放入按需下钻。
6. **成熟工具复用**：TShark 做字段差分；sngrep 做信令流程对照；HOMER 做 HEP/检索/多点工作流参照；VoIPmonitor 做采集和媒体质量语义参照。任何代码/二进制整合仍需版本、许可证、部署、隐私和性能 ADR。

## 不应做的事

- 不以 stars、issue 数或搜索量直接推导市场份额/故障频率。
- 不从单观察点 packet absence 推断线路或设备丢包。
- 不把 SIP 2xx 等同于媒体正常。
- 不用地址/端口/时间接近度替代严格的 Dialog/SDP/MediaLeg 关联。
- 不将 synthetic oracle 通过写成 field-confirmed 或 production-verified。

## 结论

NetParse 的竞争力不是替代 Wireshark、sngrep 或 HOMER 的全部能力，而是把离线抓包分析、跨层/跨观察点证据、通话生命周期和面向普通运维的简洁建议串成一个可解释、可复核的流程。
