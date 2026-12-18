# 2026-12-17 · 有线调度 Call-centric UX 与展示完整性研究

## 目标与边界

把通信运维工具从“解析结果堆叠”调整为“以一次业务/通话为中心的可操作排障流程”。普通运维人员默认看到简明结论、业务阶段、证据入口和下一步检查；协议字段、原始报文和复杂关联放在专家下钻。保持 local-first，不自动上传 PCAP；不以 UI 截断改变分析结果或 JSON 导出。

本研究是公开工具文档与当前代码/PR 状态的定性复核，不是用户访谈、市场份额统计或故障发生率研究。

## 成熟工具可吸收的工作流

### Wireshark

官方 User's Guide 的 VoIP Calls 以呼叫为列表对象，关联 RTP streams，并提供 Flow Sequence、Prepare Filter、Play Streams、CSV/YAML copy、显示过滤器范围与相对/绝对时间切换。SIP Flows 能展示完整和进行中的事务。应吸收“业务对象 → 信令流程 → 原始帧/媒体流”的连续导航，而不是复制完整桌面分析器。

来源：
- https://www.wireshark.org/docs/wsug_html_chunked/ChTelVoipCalls
- https://www.wireshark.org/docs/wsug_html/

### Arkime

Sessions 页面以时间范围和查询表达式筛选会话，支持会话详情、字段值作为查询条件、时间线筛选及 PCAP/CSV 导出。NetParse 可借鉴搜索/分页/详情/导出一致性，但不扩展成大规模索引数据湖。

来源：
- https://arkime.com/
- https://github.com/arkime/arkime/blob/main/viewer/vueapp/src/components/help/Help.vue

### sngrep / SIP 工具生态

sngrep 的 SIP call-flow 视图适合作为信令流程呈现参照。现有社区样本也提示 TCP stream 可能承载多条 SIP message，必须按 stream framing/Content-Length 处理，不能把 packet、PSH 或 segment 当作 SIP 消息边界。SIP Flow 工具资料提醒浏览器侧分析与网络侧捕获不是一回事，PCAP 可能含号码和客户数据，数据去向必须明确。

来源：
- https://github.com/irontec/sngrep
- https://github.com/irontec/sngrep/issues/466
- https://www.sipflow.dev/docs/troubleshooting/tools

## NetParse 当前 UX 风险（源码/PR 盘点）

- PR #267 已将 TCP session cards 改为每页 50 条，只构造当前页展示描述，保留原始分析对象、Finding、Evidence、完整 JSON export。
- PR #268 研究审计了通信结果区已有 UI cap：通话组 50、单通话 SIP timeline 120、注册组 50、媒体合同 100、部分 correlation 100。需要逐个验证 total/shown/truncated 是否同时、准确、双语呈现。
- cap 是资源保护，不应为了“显示全部”而取消；UI preview 与完整 report/export 必须严格分离。
- 目前静态 UI 回归不能代替真实浏览器的 360px、resize、键盘、焦点保留和长列表交互测试。

## 推荐用户体验结构

1. **导入与可信度**：文件格式/Section/interface、时间戳、snaplen、filter、drop/truncation、采集点/方向等已知信息；未知项明确显示未知。
2. **问题入口**：注册失败、呼叫建立失败、无媒体/单通、媒体中断、释放异常、抓包与业务体验不一致。
3. **业务总览**：按通话/注册/会话分组，显示阶段状态和异常数量，不让用户先阅读全部报文。
4. **生命周期时间线**：REGISTER → INVITE/响应/ACK → SDP revision/media section → RTP/RTCP → BYE/释放；每个事件可回到原始帧。
5. **故障结论**：一条主要发现优先；区分 OBSERVED / DERIVED / CANDIDATE / UNKNOWN，给出证据引用、置信度、完整性和误判边界。
6. **下一步检查**：默认不超过 1–3 条可执行动作；复杂字段和专家术语按需展开。
7. **报告与交接**：导出完整数据，明确 UI preview 的限制；敏感字段脱敏，local-first 边界可见。

## 下一 UX 切片的验收合同（排在 02B.7 之后）

- 对 calls、registrations、media contracts、per-call timeline、correlations 等每个有 UI cap 的集合，后端提供可信 total/observed/emitted/truncated 元数据；缺少元数据时不伪造总数。
- 覆盖 0、1、limit、limit+1 边界；中英文显示 total/shown/truncated。
- 分页/筛选后保留 call/session/frame 上下文；Finding 筛选不隐藏原始时间线或底层证据。
- 证据跳转定位到确切 frame；关联不得跨 capture、PCAPNG Section、interface 或不兼容 observation scope。
- UI cap 不得裁剪 API/JSON 完整报告；导出中保留完整结果及截断元数据。
- HTML escaping/XSS、隐私字段、资源上限、键盘操作和焦点管理通过回归。
- 真实浏览器验证覆盖 360px、窄屏 resize、键盘导航、分页边界和回到原始帧。
- unknown/ambiguous/scope mismatch 必须 fail closed，不推断根因或跨点时延/丢包。

## 优先级与不做事项

当前唯一工程 P0 仍为 02B.7：logs/tracebacks/provider-record/report-export privacy parity；Finding/Evidence/report/UI cardinality 与资源上限；Service/API/export/UI unknown/ambiguity/scope parity；最终 DoD。PR #267 的分页是展示层改善，不能替代这些信任门禁。

02B.7 完成后：docs/91 KB-A0～A4 → Visible Cardinality & Drill-down → 完整 UX-02 → UX-03 故障向导 → UX-04 交接报告。协议扩展必须由真实抓包和运维问题驱动，不做无证据的协议清单式扩张。

## 成熟度口径

v0.3.1 local Preview / non-production；KB 21 条（13 active / 8 planned），active synthetic-only；field-confirmed=0、production-verified=0。开源工具的能力不等于 NetParse 已实现；合成 oracle 通过不等于现场/生产验证。
