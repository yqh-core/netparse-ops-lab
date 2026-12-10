# 有线调度 IMS 运维工具：市场、成熟工具与现场排障证据增量核验

**研究日期：2026-12-11**  
**用途：** 为 NetParse 产品差异、D1-B 运行对照、知识库和下一阶段语料提供证据；不是市场份额或故障频率统计。

## 1. 本轮研究结论

NetParse 应定位为“跨协议业务流程还原 + 证据导航 + 普通运维可执行的故障提示”，不应尝试复制已有 SIP 呼叫分析器或大型 VoIP 观测平台。

公开项目和用户问题支持以下工作流需求：
- 首先确认抓包是否覆盖正确接口、方向和 VLAN；否则会把观测缺失误判成设备故障。
- SIP 必须按事务、Dialog、CSeq method、fork 和 early media 解释；只看状态码无法正确判断通话。
- SDP 每个 m-line/MID 独立关联；一条媒体流正常不能证明其它媒体流正常。
- RTP 可见性、接收端统计、应用 socket 消费和实际扬声器播放是不同证据层。
- NAT/SBC/media relay 可能改写 endpoint/tuple；没有相邻观察点或设备映射时只能输出根因候选。
- RTCP 必须保留 reporter SSRC 与 report target/source SSRC；不能混淆发送端和接收端指标。

## 2. 本轮工具对照证据与产品取舍

| 工具 | 最新核验/运行证据 | 适合借鉴 | 不适合做什么 |
|---|---|---|---|
| Wireshark/TShark | 固定 TShark 5.0.0 synthetic IMS oracle，在 PR #43 精确 HEAD 成功 | 字段、值、frame/offset 对照与成熟 dissector 行为 | 不等于全协议 parity、现场 parity 或生产 Decoder 已选 |
| sngrep | v1.10.0 official GitHub Release，2026-11-25；离线 synthetic corpus workflow 已合入主线 | SIP call list、ladder、Dialog、Media Inspector、RTP-only 检查 | 不负责 NetParse 全链路 IMS 聚合；不复制 GPL 代码 |
| VoIPmonitor Sniffer | 2026.11.0 official static binary，在 PR #43 临时 runner + MariaDB 离线运行成功 | CDR、RTP stream、RTCP report/媒体质量字段语义 | 不捆绑 Web GUI；不上传原始 PCAP/DB/spool/音频；当前样本 0 connected call，不证明接通时长 |
| HOMER | 定位为 HEP 多观察点 ingest/query 和长期观测平台；本轮尚未实际跑 HEP | sensor/observation point、SIP/REGISTER、RTP/RTCP 数据域和查询工作流 | 不是 raw PCAP dissector，不把整个重型平台作为单文件本地分析依赖 |
| SIPp | v3.8.0 official latest release，2026-10-13 | 生成可重复 SIP 注册、认证、呼叫、early media、fork 和 DTMF 场景 | 发生器不是解析器，也不是现场需求证据 |
| Asterisk/Kamailio/RTPengine | 公开 issue、源码和实现可复现互操作边界 | 故障案例、状态机、SDP/NAT/media relay 机制 | 参考实现，不引入为解析运行依赖 |

### 2.1 版本核验纠偏

- sngrep 官方 GitHub Releases latest endpoint 返回 v1.10.0，发布时间 2026-11-25。
- SIPp 官方 GitHub Releases latest 返回 v3.8.0，发布时间 2026-10-13。
- HOMER 仓库的 GitHub /releases/latest endpoint 本轮返回 11.0.367，发布时间 2026-10-20。旧文档中提到的 11.0.369 “workflow published” 和 PROJECT_STATE 中的 11.0.390，本轮没有通过 latest official GitHub Release 端点复核；不要将 11.0.390 写成已确认稳定 release。若有 release workflow artifact/tag，应另附证据。
- VoIPmonitor Sniffer 官方稳定版本页和本次实际下载/--version 核验均指向 2026.11.0（2026-11-06）。
- 固定 TShark oracle 版本为 Wireshark/TShark 5.0.0；此版本用于测试字段语义，不代表生产依赖已批准。

## 3. 公开用户/工程案例与产品启示

以下案例是具体公开问题或维护资料，作为规则和语料输入；它们不构成统计意义上的高频故障结论。

### 3.1 采集链路优先于协议归因

VoIPmonitor 官方排障说明建议先确认包是否抵达正确接口，再检查接口 RX errors/drops、SPAN 是否同时镜像 ingress/egress、VLAN tag 是否保留、SIP/RTP 是否来自不同接口/VLAN，以及 snaplen 是否截断。单方向镜像是 one-way audio 的重要排查分支。

**产品启示：** NetParse 首个报告页必须说明 capture observation 覆盖范围，再进入 SIP/RTP 根因分析。

来源：https://www.voipmonitor.org/doc/Sniffer_troubleshooting

### 3.2 NAT 导致 SDP endpoint 与实际 RTP tuple 不一致

Asterisk issue #1847（2026-03-31）记录 PJSIP transport 自动选择、RTP wildcard bind 和 NAT 源端口改写相关的一向音频问题。

**产品启示：** 同时呈现 SDP 宣告地址/端口和实际观察 RTP tuple；无设备配置、NAT translation 或双点证据时，只输出 NAT/media relay 候选，不归责设备。

来源：https://github.com/asterisk/asterisk/issues/1847

### 3.3 多 m-line 必须分开分析

Asterisk issue #1940（2026-05-20，后续有修复活动）暴露多个 SDP media section 中，一条 media section 无流而另一条有包时，按整个 Dialog 汇总会误报/漏报。

**产品启示：** 每个 m-line/MID 独立建立媒体合同和 RTP presence，不能用单个“RTP 正常”字段覆盖整个通话。

来源：https://github.com/asterisk/asterisk/issues/1940

### 3.4 PCAP 看见 RTP 不等于应用已消费

Asterisk issue #2065（2026-08-05）描述主机抓包看到 RTP，但应用层 RTP engine 没有读取数据。

**产品启示：** 报告区分“网络接口可见”“内核/socket 接收”“应用读取/解码”“终端播放”；PCAP 只证明其观察点可见的包。

来源：https://github.com/asterisk/asterisk/issues/2065

### 3.5 VoIPmonitor 更新印证注册、RTP 和 RTCP 语义边界

VoIPmonitor Sniffer 2026.11.0 changelog 提及：可根据 2xx response text 识别 REGISTER failure；可忽略接通前 RTP；RTCP 数据增加 cumulative lost、extended highest sequence 和 reporter SSRC 等字段。

**产品启示：** 不能见 REGISTER 2xx 就绝对判成功；接通前 RTP 要独立分类；RTCP 必须保留 reporter 与被报告 SSRC 的方向关系。

来源：https://www.voipmonitor.org/changelog-sniffer.php

## 4. 推荐需求转化流程

每个外部案例先写成“问题证据”，再映射到工具和产品差距：

1. 用户问题：现象、网元/版本/拓扑、复现步骤。
2. 成熟工具能力：现有 Wireshark/sngrep/HOMER/VoIPmonitor 是否能展示、需要什么输入。
3. 手工缺口：运维人员仍需复制哪些字段、计算哪些时序/流、跨多少窗口才能得出结论。
4. NetParse 最小增量：统一到 facts、states、correlation edges、findings 的哪一层。
5. 验证：正例/反例/边界 PCAP、工具版本、输入 hash、输出字段/值/单位。
6. 置信度/边界：synthetic、上游 issue、授权现场确认或 production verified 分开记录。

没有明确手工缺口的竞品功能不直接实施；只有一条孤立案例的阈值不直接成为通用规则；无法由 PCAP 证明的设备/应用状态，应提示额外检查证据来源。

## 5. D1-B 工具对照状态与未完成项

### 已完成/有运行证据

- TShark 5.0.0 synthetic selected-field oracle 在 PR #43 exact HEAD 成功。
- sngrep 1.10.0 offline call-flow comparison 已在主线完成。
- VoIPmonitor 2026.11.0 offline run 已在 PR #43 临时 runner 成功，结果为 4 CDR rows、0 connected calls、1 RTP stream、1 RTCP nonzero row。

### 未完成

- HOMER HEP ingest/query runtime test 尚未运行；正确输入路径是 HEP，而不是 raw PCAP。
- Connected-call media scenario 尚未生成；当前 VoIPmonitor 对照样本未产生 connected CDR。
- D1-A authorized field-PCAP parity 仍 BLOCKED。原始现场 PCAP 含认证材料和明文 SNMP community，不可直接复制到 CI/GitHub。
- D1-C production Decoder Adapter decision 仍 NOT_SELECTED；需完成许可、分发、Windows/Linux、隐私、资源、timeout/cancellation/cleanup、fallback 审查。

PR #43 修正 HEAD 为 2d51fd451a40c3fb0b82d3d48f43b3585ee9c930。Python 3.10–3.13、Project Integrity、TShark synthetic oracle、VoIPmonitor runtime checks 已成功；本轮检查时 10 MiB TCP benchmark 仍进行中。故 PR 状态应保持 OPEN，直到所有必需 exact-head gates 结束且成功。

## 6. 证据边界

- GitHub issue 是单一项目/版本/部署案例，不代表普遍频率。
- Release notes 表明上游做了什么，不代表全部部署默认启用。
- sngrep/HOMER/VoIPmonitor/SIPp 职责不同，不能按字段数直接比较。
- 公开数据不能替代用户授权现场样本；现场样本隐私边界优先于市场研究便利。
