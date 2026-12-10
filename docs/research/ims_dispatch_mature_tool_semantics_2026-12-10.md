# 有线调度 IMS 成熟工具语义对照（D1-B）

**审计日期：2026-12-10**  
**状态：** 已核验公开版本、职责和许可线索；不是完整的逐包运行对照，也不代表现场 PCAP parity。

## 1. 结论

不同工具解决的是不同层次的问题，不能按协议覆盖数排列优劣：

- **Wireshark/TShark 5.0.0**：成熟 dissector、逐帧字段/值/offset、过滤和多种机器输出。适合作为独立 oracle 与未来可选 Decoder Adapter 候选；当前验证仅覆盖选定合成字段集。
- **sngrep 1.10.0**：轻量 SIP 呼叫列表、消息 ladder、Dialog 浏览、媒体检查与 RTP-only inspection。适合作为 SIP 运维交互参考，不负责完整跨协议 IMS 业务图谱。
- **HOMER 11.0.367**：HEP 多采集点、SIP/注册/媒体数据域、查询和长期观测。它是完整观测平台，不适合被复制为本地 PCAP Preview 的运行时依赖。
- **VoIPmonitor Sniffer 2026.11.0**：专注 SIP/RTP/RTCP/RTCP-XR 采集和质量语义；sniffer 源码为 GPL 系列，Web GUI 是商业软件。
- **SIPp 3.8.0**：SIP 场景发生器，可生成注册/呼叫/媒体正反例；它不是 PCAP 解析器，不能替代真实现场需求。

产品差异化仍应是：利用成熟解码结果和现有 TCP/PCAP 底座，把注册、信令、媒体、辅助核心网和观察点证据关联成一次 DispatchCall，并输出普通运维人员能执行的少量下一步检查。

## 2. 版本、职责与许可核验

| 工具 | 本轮核实版本 | 主要职责 | 许可证据 | 本项目定位 |
|---|---|---|---|---|
| Wireshark/TShark | TShark 5.0.0 固定 CI oracle | 多协议 dissector、逐帧协议树、字段/值/offset；fields、PDML、JSON/EK 输出 | Wireshark 主体 GPLv2，部分组件许可不同 | 固定测试 oracle；可研究外部进程 Adapter；生产未选 |
| sngrep | v1.10.0，2026-11-25 | SIP 呼叫列表、ladder、协商 codec、Media Inspector、SIP-free RTP inspection | GPL-3.0，LICENSE 为 GPLv3 | UI/工作流参考，不复制代码 |
| HOMER | 11.0.367，2026-10-20 | HEP ingest、Writer/Storage/Node/Coordinator、DuckLake/Parquet、查询、多节点 | AGPL-3.0 | 多观察点和数据域模型参考，不复制平台 |
| VoIPmonitor Sniffer | 2026.11.0，2026-11-06 | SIP/RTP/RTCP/RTCP-XR、媒体腿和质量分析 | GPL-2 / GPL-2.0-or-later；WEB GUI 商业授权 | 媒体质量语义参考，不捆绑 GUI |
| SIPp | v3.8.0，2026-10-13 | 可编排注册、认证重试、INVITE/100/180/183/200、PRACK、ACK、BYE、媒体场景 | LICENSE.txt 声明主体 GPLv2-or-later；少数字节发送文件有独立许可 | 合成测试发生器，不进入生产解码链 |

**版本核验说明：**
- sngrep 通过官方 GitHub Releases API 核实 v1.10.0，读取其发行说明与 GPLv3 LICENSE。
- HOMER 官方 GitHub Releases API 的 latest 为 11.0.367；此前资料里的 11.0.390 没有可复核依据，继续标记未核实。
- VoIPmonitor 官方 Download 页面标注 Sniffer stable 2026.11.0；Web GUI 版本与许可不同。
- SIPp 仓库 license API 元数据返回 NOASSERTION，但 LICENSE.txt 明确声明主体 GPLv2-or-later；对外分发前仍需逐文件核验例外许可和 NOTICE。
- Wireshark COPYING/README 声明主体 GPLv2，但部分工具/组件许可不同；具体二进制分发需要核对构建依赖和第三方 notices。

## 3. 工具能力与本项目最小整合缺口

### Wireshark / TShark
成熟能力：大量协议 dissector；逐帧协议字段树、显示过滤、fields、PDML、JSON/EK 输出。TShark 的 fields 输出适合选定字段批量提取；PDML 可提供字段树和位置；EK 是 newline-delimited JSON，便于逐行处理；可用协议选择参数缩小输出范围。

本项目缺口不是重写 dissector，而是把输出映射到稳定的 FrameEvidence / ProtocolFact 合同，保留 frame、field occurrence、byte offset、decoder version 和 parse warnings，再关联 SIP transaction/Dialog、SDP revision、RTP media leg 和 DispatchCall。过滤、不完整、未解密数据必须显式返回 UNKNOWN/INCOMPLETE。

边界：当前只把 TShark 5.0.0 作为固定 oracle。外部命令适配器可进入后续 POC，但必须另过许可、安装、资源、隐私和进程清理门禁；不直接链接 libwireshark，不自动捆绑二进制。

### sngrep
成熟能力：Call-ID/呼叫列表、SIP Dialog ladder、协商 codec 列、Media Inspector；v1.10.0 增加 SIP-free RTP inspection。

本项目缺口：与当前有效 SDP revision、每个 m-line/MID、SBC/NAT 变换、多采集点方向建立可解释关联；把 180/183/200、RSeq/PRACK/RAck、fork、CANCEL/487、BYE 按事务语义投影到 DispatchCall；在业务摘要中连接 SIP、SDP、RTP、RTCP、SCTP/Diameter。

边界：借鉴交互和媒体入口；不把 sngrep 作为解析库或复制 GPLv3 代码。

### HOMER 11
成熟能力：HEP 多观察点摄取；当前 homer11 架构由 Ingest、Storage、Node、Coordinator 组成，使用 Parquet/DuckLake 存储、节点查询与协调器聚合。

本项目缺口：本地一次性 PCAP 分析不需要 HEP collector fleet、数据湖、长期留存、Coordinator 和多节点集群。值得借鉴的是 CaptureObservation、多 sensor identity、查询维度和证据时间线，不是完整部署拓扑。

边界：只作架构和数据域参考。AGPL-3.0 代码不复制进 NetParse。

### VoIPmonitor Sniffer
成熟能力：VoIP 专用 SIP、RTP、RTCP、RTCP-XR；按媒体腿和方向区分通话媒体；保留 RTCP reporter SSRC、report block target/source SSRC、cumulative lost、extended highest sequence number 等质量语义。官方症状手册覆盖接口是否收到包、RX errors/drops、SPAN 双向、VLAN、SDP endpoint 与 RTP tuple、NAT/媒体端口复用和 snaplen 截断。

本项目缺口：将媒体观察与当前 SDP revision/m-line 对照，允许 NAT/SBC/relay 的解释性关联；把网络可见、主机 socket 接收、应用消费、终端播放作为不同证据层；没有正确关联 RR/XR 时不生成接收端 loss/jitter/MOS。

边界：用于字段语义和测试期对照；不把商业 WEB GUI 能力误当免费源码，也不启用录音功能或照搬专用阈值。

### SIPp
成熟能力：可重复生成 REGISTER、认证、INVITE、临时响应、PRACK、ACK、CANCEL、BYE、DTMF 和媒体活动。

本项目缺口：把场景输出转化为已知状态/帧期望，并通过 NetParse 与 TShark 双边解码；覆盖 CANCEL 200 与 INVITE 487、多 To-tag fork、多个 m-line、early media、SDP revision 更新和缺包/截断。

边界：只作为测试环境可选发生器。SIPp 合成用例不能升级为 field-confirmed。

## 4. 对本项目的数据与流程的增量要求

| 数据/流程 | 应吸收的实践 | NetParse 合同 |
|---|---|---|
| 采集质量 | VoIPmonitor 的接口/RX drop/SPAN/VLAN/snaplen 症状排查 | CaptureObservation：接口、方向、LinkType、VLAN、采集点、时间窗、丢包和截断 |
| SIP 时间线 | sngrep ladder + SIPp 场景 | transaction/dialog/registration 独立，按 CSeq method、branch、tag 关联 |
| SDP | TShark 重复字段、sngrep negotiated codec | revision + 每个 m-line/MID + 动态 PT/codec/方向/endpoint |
| RTP | VoIPmonitor media legs + sngrep Media Inspector | 每条腿、每方向、tuple、SSRC、PT、序列、时间窗口 |
| RTCP | VoIPmonitor RR/XR 报告 | reporter SSRC 与 report target SSRC 分离；无 RR/XR 不推算接收端指标 |
| 多观察点 | HOMER HEP sensor/data domains | CaptureObservation + 显式关联边，不按 IP/时间自动合并 |
| 测试语料 | SIPp scenario + TShark oracle | 合成正/负/边界与现场脱敏语料分开标记 |

## 5. D1-B 退出条件

本轮源代码、发布和工作流审计是 D1-B 研究输入，不等于已完成同语料工具运行对照。D1-B 最终退出必须：
1. 选定同一份可公开 synthetic PCAP/场景集。
2. 使用固定版本 TShark、sngrep、VoIPmonitor（具备合法可用的 sniffer binary）和 SIPp 发生器做对照。
3. 对每个对象记录工具版本、观察点、过滤器、输出字段与无法覆盖项。
4. 把差异分类为字段覆盖、值语义、Dialog/业务关联、媒体方向、统计单位/时间窗或采集范围。
5. 对工具差异先读字段定义、状态机与采集路径，不能自动判定某工具错误。
6. 将确认差异转为 NetParse regression、ADR 或明确的“不支持/需外部证据”。

**当前唯一 P0 仍是 DISPATCH-IMS-D1；D1-A 授权现场 PCAP parity 未完成。** 本文件不绕过 D1-A，也不授权生产依赖选择。

## 6. 公开来源

- Wireshark README / license: https://github.com/wireshark/wireshark
- TShark manual: https://www.wireshark.org/docs/man-pages/tshark.html
- sngrep v1.10.0: https://github.com/irontec/sngrep/releases/tag/v1.10.0
- sngrep LICENSE: https://github.com/irontec/sngrep/blob/master/LICENSE
- HOMER 11.0.367: https://github.com/sipcapture/homer/releases/tag/11.0.367
- HOMER 11 README / architecture / AGPL-3.0: https://github.com/sipcapture/homer/tree/homer11
- HOMER storage layout: https://github.com/sipcapture/homer/blob/homer11/docs/STORAGE_LAYOUT.md
- VoIPmonitor Sniffer: https://www.voipmonitor.org/download ; https://github.com/voipmonitor/sniffer
- VoIPmonitor troubleshooting: https://www.voipmonitor.org/doc/Sniffer_troubleshooting
- SIPp v3.8.0: https://github.com/SIPp/sipp/releases/tag/v3.8.0
- SIPp LICENSE: https://github.com/SIPp/sipp/blob/master/LICENSE.txt
