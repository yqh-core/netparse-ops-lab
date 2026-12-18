# 有线调度通话中心体验与交付门禁复核（2026-12-18）

## 目的

本记录把近期主线状态、成熟工具工作流证据和用户实际安装反馈（安装 v0.3.1 后只看到 TCP 页面）合并为下一阶段执行约束。目标不是增加一个独立 SIP 页面，而是让普通运维人员从 PCAP 进入一次通话的完整证据链，同时保留 TCP/承载层诊断。

## 本轮核对到的事实

- 用户实际安装的是 `v0.3.1` Preview 快照，页面标题为 TCP 运维问题定位；该包不能代表当前主线 IMS/SIP 功能，也不能用于宣称 SIP 工作台已交付。
- 仓库机器状态与 README 的顶部摘要存在时间/版本状态不同步；README 仍引用较早的 main/PR #267 待验收状态，而近期会话已记录 PR #267 合并。下轮应以 live main SHA、PR head 和 Actions 终态为准，修复状态单一事实源，不能复制历史状态段落。
- 当前开放 PR 检索到 #268（研究文档）与 #269（会话/UX 文档）；两者均不是 SIP 运行时代码交付。
- 项目主线仍将 02B.7 作为最高工程门禁：trusted host runtime → exact Dialog/Fork/SDP/MediaLeg → transport Finding → UI evidence navigation，并要求 fail-closed、batch isolation、privacy/resource/API/export parity。
- 成熟度声明必须保持：active KB synthetic-only；field-confirmed=0；production-verified=0；生产解码引擎尚未选定。

## 外部工具工作流核验（2026-12-18）

### Wireshark

官方用户指南说明：
- VoIP Calls 能按信令发现通话并关联 RTP streams；
- SIP Flows 面向 SIP transactions（包括注册、消息和呼叫），包含完整和进行中的事务；
- 可从通话进入 Flow Sequence、RTP Streams、RTP Player，并准备过滤器/复制数据；
- RTP 通常依赖 SDP 信令识别动态端口，缺少信令时不能仅凭 UDP 流量断言 RTP。

来源：
- https://www.wireshark.org/docs/wsug_html_chunked/ChTelVoipCalls
- https://www.wireshark.org/docs/wsug_html_chunked/ChTelSIPFlows
- https://www.wireshark.org/docs/wsug_html/

### sngrep

上游 README 与 Wiki 表明其核心价值是按 Call-ID 组织 SIP 消息、以梯形图显示流程，支持离线 PCAP、实时抓包和过滤；跨 Dialog extended callflow 需要显式关联头字段，不能默认把不同 Dialog 合并。

来源：
- https://github.com/irontec/sngrep
- https://github-wiki-see.page/m/irontec/sngrep/wiki

### VoIPmonitor

上游资料将 SIP/RTP/RTCP 关联、完整信令梯形图、包级证据、RTP 质量指标和可复核导出作为核心排障路径。其高性能传感器/服务端架构不应直接照搬到本地轻量工具；可借鉴的是每项诊断回到通话、流和 PCAP 证据。

来源：
- https://voipmonitor.github.io/sniffer/
- https://www.voipmonitor.org/feature/troubleshooting
- https://www.voipmonitor.org/doc/Sniffer_manual

### HOMER / SIPCAPTURE

HOMER 的架构重视采集、存储、查询/API 和 Call-ID 深链路；它适合成为后续可选的 HEP 数据源/外部对照，不应在未完成部署、安全、隐私和资源 ADR 前作为本地 Preview 的强制依赖。

来源：
- https://sipcapture.github.io/homer/
- https://sipcapture.org/

## 产品工作流决策

普通运维默认路径固定为：

1. **导入抓包**：显示文件数、总大小、采集时间范围、接口/Section、链路类型、可见性警告。
2. **分析概览**：先显示捕获质量和范围，再显示注册/通话/媒体数量；明确“未观察到”不等于“网络未发生”。
3. **通话列表**：每行只保留开始时间、主被叫（按隐私策略脱敏）、Dialog/分支数量、结果状态、媒体状态、证据完整性。
4. **单通话详情**：默认展示 SIP 梯形图/时间线；点击消息跳转原始帧。
5. **媒体区**：按方向展示 SDP 协商、MediaLeg、RTP/RTCP 证据与缺失项；没有 SDP 关联时标为“未关联媒体候选”，不得猜测为该通话 RTP。
6. **诊断与建议**：每条结论显示状态（confirmed/candidate/not_assessed/not_observed）、依据、反证/限制、下一步采集或设备核查建议。
7. **导出**：JSON 保留完整对象；UI 可以分页/折叠，但必须展示 total/shown/truncated；不得因 UI 上限静默丢失数据。

TCP/UDP/SCTP 承载层分析作为“深入排查”入口，不抢占通话主视图，也不将不同协议的重组语义混为一谈。

## 必须保留的证据与安全边界

- 每个通话/事务/Dialog/Fork/MediaLeg 都必须保留原始 frame/evidence 引用和 Section/interface/capture observation scope。
- Call-ID、五元组、SSRC、时间接近只能生成候选关联，不能单独证明跨采集点或跨文件是同一通话。
- SDP revision、MID/BUNDLE、hold/resume、方向变化、Fork 和早期媒体必须进入关联判定；歧义时 fail closed。
- 单向抓包、截断、丢包、过滤、时间戳不可信、接口不明等情况必须降低结论等级，不得将“没有看到 RTP”直接写成“网络丢包/设备故障/无声”。
- 日志、traceback、provider record、报告导出和 UI 均不得泄露认证材料、密钥、原始敏感身份或媒体负载。
- 单文件、批量文件、PCAPNG Section/interface 之间保持隔离；不能跨批次继承信任状态。
- 所有 UI cap 都要显式呈现总数、显示数和截断数；完整 JSON 导出不能跟随 UI 分页而被截断。

## 执行顺序（不改变工程 P0）

### P0：关闭 02B.7

按合同逐项验收：
1. 正向完整链路：host-bootstrap trust、签名 policy/continuity/clock、精确 Dialog/Fork/SDP/MediaLeg 绑定，生成且只生成符合条件的 transport Finding。
2. 负向矩阵：签名/密钥/issuer/collector、时间覆盖、clock drift、capture digest、filter/drop/truncation、interface/Section、方向、SDP revision、MID/BUNDLE、hold/release、Dialog/Fork 歧义。
3. 批次隔离：batch 不调用单文件 trusted provider；每个文件和 PCAPNG Section/interface 独立。
4. Service/API/JSON export/UI 语义一致，unknown/not_assessed/ambiguous 不升级成告警。
5. privacy/resource/XSS/exception-redaction/cardinality 上限覆盖日志、traceback、provider record、导出和界面。
6. UI 必须展示同一个 normalized Finding，并能跳转最后一帧 RTP 证据。

### P1：通话中心 UX

02B.7 完成后实施，不先做大规模视觉重构：
- SIP Call list / SIP ladder / packet evidence 三视图联动；
- call → Dialog/Fork → SDP revision → MediaLeg → RTP/RTCP 的渐进式展开；
- 常见运维摘要优先，专家字段折叠；
- 全局搜索与过滤状态可见、空结果可一键恢复；
- 大抓包分页/虚拟化，并显示总数/当前页/截断提示；
- 键盘可达、窄屏布局、双语术语一致；
- 单通话证据包导出与脱敏预览。

### P2：体验包交付

- 以当前 main 的真实代码构建独立 Preview 包，不能从 `src/NetParse-Ops-Lab-v0.3.1` 旧快照直接复制。
- Windows 10/11 安装启动验证；Python 3.10–3.13 支持矩阵。
- 用合成 SIP/SDP/RTP PCAP 覆盖 REGISTER、401/407 challenge、INVITE/18x/200/ACK、early media、CANCEL、BYE、Fork、hold/resume、单向/缺失 RTP、RTCP、截断/过滤/时间异常。
- 与固定版本 TShark、sngrep 对照；记录 field/value/frame/offset 差异分类。
- 完成双语 UI、JSON round-trip、隐私扫描、资源限制、干净环境启动。
- 只有全部发布门禁通过，才把下载包交给用户；版本说明清楚标记 Preview、已验证范围和未验证范围。

## 本轮实施限制与下一动作

本轮完成的是 live repo 状态核对、官方工具工作流研究和实施合同整理；没有读取/修改运行时代码，也没有运行 Parser CI，因此不宣称代码功能已增强或门禁已通过。

下一代码 PR 应以 live main 为 clean base，先检查 02B.7 当前代码与测试缺口，再选择一个完整的正向/负向垂直切片。不要继续叠加纯 UX 文档 PR，也不要把 UX 优化插到 02B.7 前面。

## 验收指标

- 一次通话可从列表进入完整信令、媒体、Finding 和帧证据。
- 所有可见结论可追溯到原始证据，未知/歧义状态不误报。
- UI total/shown/truncated 与 API/JSON 一致。
- 单文件/批量/PCAPNG Section/interface 不发生信任或关联串扰。
- Python 矩阵、TShark oracle、Parser CI、Project Integrity、Windows clean-install 均通过。
- 无现场样本时，field-confirmed 和 production-verified 仍为 0，不虚报成熟度。
