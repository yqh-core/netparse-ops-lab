# 有线调度与通信运维工具：开源工作流复核（2026-12-18）

> 这份增补只记录可核验的公开产品工作流，不把功能列表、GitHub stars 或单个论坛帖当作市场份额、故障频率或客户需求统计。它用于校准 NetParse 的产品取舍；真正的规则仍须由协议规范、合成回归和经授权的现场样本分别验证。

## 本轮核验的上游资料

| 项目 / 来源 | 本轮核验到的事实 | 产品层面的可复用做法 | 不应照搬的部分 |
|---|---|---|---|
| [Wireshark VoIP Calls](https://www.wireshark.org/docs/wsug_html_chunked/ChTelVoipCalls) | VoIP Calls 从信令识别通话并显示相关 RTP streams；可打开 Flow Sequence、为选中通话准备过滤器、定位相关 RTP stream、复制 CSV/YAML 和导出 RTPDump。 | 通话先行；从一个业务对象直达信令流程和媒体流；每项统计提供到原始帧/过滤条件的下钻入口。 | 不重新实现 Wireshark 的通用显示过滤器、全协议 GUI 和媒体播放器生态。 |
| [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html/) | Telephony 菜单将信令和媒体流统计分开；RTP Stream Analysis 提供流统计与图形。 | SIP 事务、SDP 合同、RTP/RTCP 质量分层展示，避免把 SIP 应答当成媒体正常。 | RTP 统计不自动等于端点播放体验或 MOS。 |
| [sngrep upstream](https://github.com/irontec/sngrep) / [releases](https://github.com/irontec/sngrep/releases) | sngrep 以 SIP 消息流和 Call-ID 为核心，支持 live capture 与离线 PCAP；上游还在更新媒体检查与 RTPengine 会话可视化。 | 把紧凑 SIP ladder、Call-ID 检索、消息与帧定位作为交互基线。 | sngrep 不是完整业务生命周期、采集可信度和跨观察点证据管理平台；不要把 Call-ID 等同于所有 Dialog/Fork/MediaLeg 的唯一关联键。 |
| [SIPCAPTURE / HOMER 11](https://github.com/sipcapture/homer) / [上游 Homer 11 发布讨论](https://github.com/sipcapture/homer/discussions/689) | Homer 11 是 HEP 摄取、Coordinator/API、查询与数据湖工作流，采用 DuckLake / DuckDB / Arrow / Parquet；官方仓库标记 AGPL-3.0。它的定位是持续观测和检索，不是本地离线 PCAP 解码器。 | 学习 HEP 多点摄取、集中搜索、Call-Flow、查询 API、媒体质量报表与证据导出；区分一次性离线分析和持续采集平台。 | 不在本地 Preview 中引入完整 HEP 数据湖、分布式摄取或 Homer 后端；复用代码前必须完成 AGPL-3.0 兼容性评估。 |
| [VoIPmonitor Sniffer Troubleshooting](https://www.voipmonitor.org/doc/Sniffer_troubleshooting) | 排障先确认目标流量实际到达采集接口；再检查 SPAN 双向镜像、过滤器、RX errors/drops、网卡 offload 与乱序。 | 把采集接口/方向/过滤器/snaplen/drop/time 证据放到业务结论之前；在证据不足时显示“未知/未评估”，而不是推断丢包。 | 不把采集网卡丢包直接归因于网络链路，也不把单观察点不可见解释为端点未发送。 |

## 对照结论：产品工作流而不是协议字段目录

建议普通运维主路径固定为：

1. **导入与采集质量预检**：文件、采集点、Section/interface、双向覆盖、snaplen、过滤条件、drop counter、时间戳完整度。质量不足时降低结论或标成 UNKNOWN。
2. **按业务定位**：注册、单次呼叫或指定问题场景；先形成简洁通话列表和状态摘要。
3. **看信令过程**：REGISTER / INVITE / 18x / 2xx / ACK / CANCEL / BYE / fork / Dialog；每个关键事件都能回到原始帧。
4. **看协商合同**：SDP Offer/Answer、媒体地址/端口、方向、codec/PT 与修订关系；严格区分 OBSERVED、DERIVED、CANDIDATE、UNKNOWN 和 not_assessed。
5. **看媒体证据**：仅在关联条件满足时显示 RTP/RTCP；没有关联证据时保留未关联候选，不按端口或时间近似拼接。
6. **给结论和下一步**：一条主结论、少量关键证据、限制说明和 1–3 个现场检查动作；高级字段、原始字节和完整统计按需展开。
7. **安全导出**：默认提醒 SIP URI、Call-ID、内部 IP、端口和 SSRC 等敏感字段；显示报告完整性和截断状态。

## 对 NetParse 的实现取舍

- **继续复用成熟能力**：固定版本 TShark/Wireshark 做协议字段差分和 oracle；sngrep 做 SIP ladder 工作流参照；HOMER 做 HEP/多点持续观测参照；VoIPmonitor 做媒体质量与采集侧排障参照。
- **差异化放在证据闭环**：把捕获质量、业务生命周期、协议合同、媒体可见性、可信关联、证据帧和下一步动作连在一起；不追求把专业工具所有功能复制到同一页面。
- **UI 默认收敛**：主视图优先展示业务状态、结论、风险边界和少量证据；专家视图再展开字段/十六进制/序列/原始统计。列表分页和按需加载属于展示优化，不得更改事实或 Finding 语义。
- **截断必须显式**：任何 Finding、Evidence、媒体候选或导出被资源上限裁剪，都必须显示发现数、输出数、遗漏数和上游截断；“未输出”绝不能表示“未观察到”。
- **许可与组件边界**：上游产品对比不等于允许复制代码。HOMER AGPL-3.0、sngrep 与其他项目各自许可证、第三方依赖、部署模型和隐私要求均需逐项审核；优先学习交互/合同，只有确有收益才做代码或二进制集成。

## 当前不应宣称的事情

- 不能用上述资料得出市场份额、具体运营商需求比例或故障发生频率。
- 合成 PCAP / TShark oracle 通过不等于现场验证；当前 field-confirmed 与 production-verified 状态以 `PROJECT_STATE_CURRENT.json` 为准。
- SIP 200 OK 不证明 RTP 已到终端；抓包内未观察到包不证明网络丢包或端点未发送。
- 当前本机 Preview 不等于生产部署；尚未完成的 02B.7 门禁不能用 UI 改善替代。

## 供后续会话接续的决定

本轮工作顺序仍是：先完成 02B.7 的证据、隐私、状态语义和资源上限闭环；随后再进入知识库 A0–A4 和更完整的通话中心 UX。市场研究不能成为偏离当前验收门禁的理由。
