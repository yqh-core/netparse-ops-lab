# RTCP 跨观察点关联：运维需求与标准语义补充（2026-12-13）

> 本文件是 B3-4 的定向研究增量，不是市场份额或故障频率统计。GitHub issue 是具体用户需求/缺陷线索；官方文档与 RFC 用于约束工程语义。

## 1. 本次公开证据

| 来源 | 日期/现象 | 对运维工具的含义 | 证据边界 |
|---|---|---|---|
| HOMER [#955](https://github.com/sipcapture/homer/issues/955) | 2026-08-19 用户希望在 SIP call-flow ladder 中按时间插入 RTCP 项；其描述称 HEP proto 5 已入库，QoS 查询可用，但 UI 的 call-flow 只请求 SIP proto type | SIP 信令与 RTCP 报告需要在同一业务视图中关联；不要把“已解析/已入库”误当成“已进入业务时间线” | 单个用户场景，不代表所有部署 |
| HOMER [#975](https://github.com/sipcapture/homer/issues/975) | 2026-08-25 RTCP-XR LocalAddr/RemoteAddr 字段格式与解析器预期的简单 IP PORT 不同 | 地址/端口、SSRC 等字段必须依据实际协议格式解析并保留来源；不要因格式假设丢失端点关联 | 针对 HOMER RTCP-XR receiver 的具体问题，不等于本项目 RTCP SR/RR parser 已有同类缺陷 |
| HOMER [#974](https://github.com/sipcapture/homer/issues/974) | 2026-08-25 RTCP-XR 中“报告自身 Call-ID”和“被报告呼叫 CallID”字段语义不同 | 扩展报告关联要区分报告载体自身标识与被报告会话标识 | 只作为将来 RTCP-XR 接入的字段语义线索 |
| SIPp [#838](https://github.com/SIPp/sipp/issues/838) | 2026-01-21 SDP media port 的 30000/2 格式导致 RTP stream port 参数解析失败 | 后续 SDP 精细化要保留 m= 的 port / number-of-ports 语义，不能一律把整个字段当普通单端口 | SIPp 的具体播放/地址解析场景；本项目要另建回归 fixture，不将其直接写成现场根因 |
| VoIPmonitor 官方 [Sniffer troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting) | 页面列出无流量、单向媒体、RTP 关联、接口 drop、SPAN 方向、NAT、VLAN、bond/物理口等排查顺序 | 对“单侧 RTP”先检查镜像方向、采集接口、drop 与 SDP/媒体端点映射，再判断业务链路 | 官方工具运维手册，能证明成熟排障路径，不提供本部署故障频率 |
| IETF [RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html) §§6.4.1–6.4.2 | SR/RR 包含 reporter SSRC 与针对接收源的 report blocks；字段包括 fraction lost、cumulative lost、extended highest sequence、interarrival jitter、LSR、DLSR | 关联必须保留 reporter → target 方向与完整 report-block 值；jitter 仍是 RTP timestamp clock units；LSR/DLSR 有专门语义 | 标准语义，不证明特定设备实现或链路根因 |

## 2. 对 B3-4 的架构决策

1. **先关联可回溯的报告块，不生成“端到端已确认媒体腿”。** 每侧必须保留 capture / Section / interface / frame / byte span 的 source location。
2. **身份和时间是两个独立问题。** 使用 RTCP SR/RR 类型、reporter SSRC、target SSRC 和完整报告值建立严格候选；不以 SSRC 单字段、五元组或时间接近作匹配。
3. **重复样本保持歧义。** 同一 capture observation 内出现多条完全相同 report-block 指纹时，不按最近 timestamp 或最小 frame number 选一条。
4. **相同 PCAP 内容不是两个独立观察点。** 除非 sensor_id 或 observation_id 明确不同，否则不输出跨点候选。
5. **时钟可比性单独给状态。** 缺失/失效/过期/不同 reference clock 或不同 time scale 时仍可保留身份候选，但时间状态必须 NOT_COMPARABLE。可比较时只输出归一化观察先后和合成不确定度，不输出 one-way delay。
6. **限制 RTCP 数值解释。** 不将 RR jitter 自动换算毫秒，不由单条 report 推 MOS，不由观察点缺包推网络丢包。
7. **默认 API 兼容。** 新候选投影仅通过 batch API 显式 opt-in；缺省响应结构和历史 TCP 相关输出保持不变。高基数输出设硬上限并返回 skipped/truncation 计数。

## 3. 与成熟工具的职责分工

- Wireshark/TShark：RTCP SR/RR 字段、frame/offset 与 parser oracle。
- HOMER/HEP：多观察点 SIP/RTCP 接入和检索；本产品补充本地 PCAP byte-evidence 与可解释候选关联，不复制 HOMER 存储平台。
- VoIPmonitor：采集点质量和单向媒体排障顺序；优先暴露镜像方向、接口 drop、NAT/SDP endpoint 等限制。
- SIPp / Scapy：生成可重复 SR/RR、重复 report block、不同 reporter/target、时钟失效和截断场景；合成语料必须与授权现场 PCAP 分开标记。

## 4. B3-4 实施验收

- 正例：两份独立 capture 中 reporter/target 和完整 report-block 值一致，双方 source location 可回溯。
- 反例：只匹配 SSRC、reporter/target 反向、任一报告值不同、Section/interface 不一致、位置 ID 缺失。
- 歧义：同一观察点多条相同 report block；重复上传相同文件但没有独立 sensor/observation 声明。
- 时间：无 timestamp、NaN/Inf、无 clock、过期窗口、reference clock 不同、time scale 不同、uncertainty 区间重叠和明确先后。
- 资源：候选边、证据引用必须有界，返回跳过原因；不得在高基数下执行不受控全量输出。
- 回归：Python 3.10–3.13、TShark 5.0.0、Project Integrity/plaintext guard、TCP 10/100 MiB、paging/export、same-run A/B、adversarial/high-cardinality 既有门禁全部保留。

## 5. 研究范围说明

截至 2026-12-13，本轮引用的 HOMER/SIPp issue、VoIPmonitor 手册和 RFC 只用于验证需求形态与协议语义，不用于推断故障发生率、市场规模或生产根因。任何新故障规则仍需按 DRAFT → SYNTHETIC_REGRESSION_PASS → TOOL_CORROBORATED → FIELD_CONFIRMED → PRODUCTION_VERIFIED 逐级成熟。
