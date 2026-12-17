# 2026-12-17 · 有线调度 Call-centric 运维工作流与结果列表可用性复核

## 1. 本轮目标

在不扩大协议范围、不改变 02B.7 信任语义的前提下，检查普通运维人员从抓包到定位一通调度呼叫的实际操作路径。重点是让用户知道：
- 当前抓包发现多少通话/注册/媒体协商；
- 当前屏幕展示的是全部还是受 UI 上限约束的预览；
- 如何从通话状态进入 Dialog、SIP 时间线、SDP 媒体合同、RTP/RTCP 与原始报文；
- 哪些结论只是候选/未知，哪些有可追溯证据。

本记录是源码审查 + 上游公开文档的定性研究，不是用户访谈或市场规模调查。

## 2. 成熟项目对标（已核验公开资料）

### Wireshark 官方 User's Guide

- VoIP Calls 不是简单协议计数：它把检测到的呼叫汇总成列表，并提供 Flow Sequence、Prepare Filter、Play Streams、Copy（CSV/YAML）等动作；支持按 display filter 限定呼叫、在相对/绝对时间之间切换。
- SIP Flows 同时列出完整和进行中的 SIP transaction。
- Flow Graph 支持从流程图行定位对应报文。
- 这说明成熟分析工具会围绕“业务对象 → 流程 → 原始报文”组织操作，而不是让用户从数千条 packet row 自行拼接呼叫。

来源：
- https://www.wireshark.org/docs/wsug_html_chunked/ChTelVoipCalls
- https://www.wireshark.org/docs/wsug_html/
- https://www.wireshark.org/docs/wsug_html/index.html

### SIP Flow（公开工具说明）

- 浏览器分析工具不能代替网络侧抓包；捕获仍来自 tcpdump/tshark/sngrep/HEP 等。
- 本地浏览器解析与 SaaS 上传在隐私边界上不同；抓包可能包含号码和客户数据，数据去向必须清楚。
- 对平台评估，文档强调按号码/Call-ID/时间搜索、跨腿关联、每方向 RTCP 质量、数据驻留和访问权限。

来源：
- https://www.sipflow.dev/docs/troubleshooting/tools

### 工程吸收原则

1. 借鉴 Wireshark 的 call/transaction 列表与 flow-to-packet drill-down，但保持 NetParse 更短、更适合普通运维。
2. 保留 local-first 明确提示；不得把 PCAP 自动上传外部 SaaS 或第三方服务。
3. 多点关联只在可信身份、时间可比和 observation scope 允许时呈现；不可比较时明确标注，不计算虚假时延/丢包。
4. 保留“抓包观察到”与“真实业务发生”之间的边界，尤其不能把 RTP 未观察到解释为用户无声或线路丢包。

以上是能力/工作流的定性对标，不推断市场份额、故障频率、产品胜负或用户偏好比例。

## 3. NetParse 当前源码观察

审查主分支 `work/NetParse-Ops-Lab/web/index.html` 的 `renderCommunication()`：

- 通话组列表通过 `calls.slice(0,50)` 展示；
- 每个通话的 SIP timeline 通过 `timeline.slice(0,120)` 展示；
- 注册组通过 `registrations.slice(0,50)` 展示；
- SDP effective media contracts 通过 `media.slice(0,100)` 展示；
- SIP transaction / Dialog / RTCP cross-point correlation 列表有 100 条 UI 展示边界；
- 部分列表已有截断说明和总数；通话组、注册组、单通话 timeline、媒体合同区域仍需逐一核对是否把“总数、当前展示数、是否截断”同时说清楚。

这类上限是必要的性能保护，但如果没有可见计数/提示，运维人员可能误以为列表已经完整，造成遗漏。不要为了展示全部而移除上限或一次性渲染所有卡片。

## 4. 下一 UI 切片：Visible Cardinality & Drill-down

建议在 PR #267 合并后实施，避免并行修改同一 HTML 文件。

### 普通运维层

- 通话组区显示“显示前 N 条 / 共 M 条”，若被截断，明确说明其余项目仍保留在完整 JSON 报告中。
- 注册组和媒体合同区域使用同一模式。
- 每通话时间线显示“当前展示 N / 共 M 条”；不把 UI 预览误称完整时间线。
- 选择某个通话后，提供一组短的业务导航：通话概览 → Dialog → SIP 时间线 → SDP 媒体合同 → RTP/RTCP → 关联报文。
- 诊断筛选必须只影响对应 Findings；不能隐藏原始呼叫时间线或底层证据。

### 专家下钻

- 精确显示 capture / PCAPNG Section / interface / observation point；
- 点击证据跳转到对应原始帧；
- 列表过滤和分页保留当前通话/帧上下文；
- 多点关联标记 DERIVED / CANDIDATE / UNKNOWN 和时间可比状态；
- 未验证、歧义或 scope 不匹配时 fail closed，不“猜”关联。

### 设计约束

- 不增加新的复杂配置项；普通用户不需要理解所有协议字段。
- 所有截断/上限信息中英文一致。
- 所有文本经过 HTML escaping；不显示原始 Call-ID、SIP tags、SDP body、RTP 私网端点、签名 envelope、key 或 secret id。
- UI cap 不得改变 API/JSON export 中的完整报告数据。
- 360px 窄屏、键盘可操作、焦点保留和返回原始帧均纳入真实浏览器回归。

## 5. 验收合同

- [ ] 对每个 UI-limited collection，验证后端提供可信 total/observed/emitted/truncated 元数据；缺少元数据时 UI 不伪造 total。
- [ ] 对通话组、注册组、媒体合同、SIP timeline、SIP/RTCP correlation 分别覆盖 0、1、limit、limit+1 条。
- [ ] UI 显示 count 与 truncated state；不能只依赖列表长度推断完整性。
- [ ] 筛选/分页切换后业务上下文和证据帧定位正确。
- [ ] JSON export 与 UI 预览的完整数据/截断元数据一致；UI 不裁剪 export。
- [ ] 中英文、键盘、360px/resize 浏览器测试通过。
- [ ] 无 XSS、隐私字段泄漏和跨 capture/Section/interface 关联。
- [ ] 02B.7 全部 DoD 仍为 P0，不能因 UX 优化而跳过。

## 6. 执行顺序

1. PR #267 50-session pagination exact-head Parser CI / Project Integrity 双通过，合并后 main post-merge 双检查。
2. 继续唯一 P0 02B.7：logs/tracebacks/provider-record/report-export privacy parity；Finding/Evidence/report/UI cardinality 与资源上限；Service/API/export/UI unknown/ambiguity/scope parity；完整 DoD。
3. 在 02B.7 收口过程中，将本文件作为后续 UI cap/截断文案的实施合同，不抢占信任边界工作。
4. 02B.7 全 DoD 后执行 docs/91 KB-A0～A4；再实施 Visible Cardinality & Drill-down、完整 UX-02、UX-03 故障向导和 UX-04 交接报告。

## 7. 成熟度口径

v0.3.1 local Preview / non-production。合成回归不等于现场验证；field-confirmed=0、production-verified=0。任何报告、README 或界面不得把 synthetic-only 规则宣传为已在生产验证。
