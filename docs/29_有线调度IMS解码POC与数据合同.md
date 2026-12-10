# 有线调度 IMS：协议解码基础 POC 与统一数据合同

**更新日期：2026-12-10**  
**工作包：DISPATCH-IMS-02**  
**状态：第一轮代码 POC 已写入独立分支；SIP/TCP 与经典 SCTP DATA 首个有界重组切片已提交，Diameter 多消息拆分与事务关联已接入；exact-head CI、I-DATA 和现场脱敏样本复核仍未完成，尚未达到生产验收。**

## 1. 本次工作定位

D0 已用用户授权的现场 PCAP 确认了实际协议：Linux SLL2、IPv4、UDP、SIP/SDP、RTP/RTCP，以及 SCTP 承载的 Diameter Cx/Sh 和基础心跳。原始 PCAP 不入库；它包含 SIP Digest 认证信息和明文 SNMP community。

本次实现是 **D1 解码适配/数据合同 POC**，不是已经完成的生产级 IMS 解析引擎，也不是 TShark 字段级 parity 验收。代码采用 Python 标准库实现可控的最小提取，以便先跑通真实的运维业务对象；成熟解码器仍作为 oracle/候选 adapter，不能因为有了初版 parser 就放弃对照。

## 2. 已加入的代码切片

| 文件 | 当前职责 | 有意保留的边界 |
|---|---|---|
| \`netparse/protocols/sip.py\` | UDP 单数据报与 TCP Content-Length framing；SIP 起始行、常用头、Call-ID、CSeq、Via branch、From/To tag、REGISTER/认证存在标志、Content-Length | TCP 只解析连续重组区间中的完整消息；缺口/冲突/超限不跨越；TLS/SIPS 不解密 |
| \`netparse/protocols/sdp.py\` | session 与每个 m-line 独立解析；连接地址族、端口、direction、PT、rtpmap、fmtp、ptime、RTCP port/mux、MID、SSRC | 不把一个 Dialog 假设为一个 media stream；不完整语法和超长 SDP 有上限 |
| \`netparse/protocols/rtp.py\` | RTP v2 固定头、CSRC、extension 边界、marker/PT/sequence/timestamp/SSRC/padding | 仅为 RTP candidate；必须由 SDP endpoint 与 PT 交叉匹配后才进入确认流统计 |
| \`netparse/protocols/rtcp.py\` | Compound packet 边界；SR/RR/SDES/BYE/APP/RTPFB/PSFB/XR 基础头；SR/RR report block；XR block length | 不做 RTCP-XR 质量块全字段解析；SDES 文本不保留；不把 SR 当作接收端 RR |
| `netparse/protocols/sctp.py` | SCTP common header、DATA/INIT/INIT-ACK/SACK/I-DATA 关键字段；DATA TSN、Stream/SSN、PPID、B/E/U flags | CRC32c 仍标记 not_verified；I-DATA 仅提取 TSN/MID/FSN 线索，不重组 user message |
| `netparse/protocols/diameter.py` | Diameter base header、Command/Application/Hop-by-Hop/End-to-End、AVP 元数据；按 24-bit Message-Length 从单一 SCTP user message 拆分多条 Diameter message | 不回显 AVP 任意值；未实现全部厂商字典与完整嵌套 Grouped AVP 解释 |
| `netparse/communications.py` | REGISTER 分组、UDP/TCP SIP transaction、Call-ID/tag Dialog、SDP revisions/m-lines、SDP→RTP/RTCP、Association-scoped Diameter request/answer 关联与诊断 | 不自动把不同 Call-ID 合成一个业务通话；不从时间/IP 相近推断用户/终端/AS 关系 |
| \`netparse/models.py\` / \`decoder.py\` / \`service.py\` | 每帧 application fact、协议栈、字段 offset、统一 communication_analysis 输出 | 继续保持旧 TCP 会话和诊断结果合同，不把 TCP 解析替换成新模块 |

## 3. 输出结构与关联原则

本次 PR #23 同时已在本地 Preview 页面代码中加入中英文通信业务面板，按注册、通话、媒体、Diameter 展示摘要和初步诊断，并提供场景筛选与点击证据帧跳转。其验收依赖 Parser CI 的 inline JS syntax 检查和 API UI contract 测试；当前尚未作为 main 版本发布。

每个报文可以保留一个受限的 \`application\` 事实对象；整个分析报告新增 \`communication_analysis\`，顶层包括：

- \`sip\`：request/response 数量、method/response code、transaction 请求帧与响应帧；每条消息标记 UDP/TCP transport 与来源帧集；
- `tcp_sip`：候选 TCP signaling connection、完整消息数、不完整流/资源限制/加密流数量和固定提取上限；原始 stream bytes 不进入报告；
- \`registration\`：REGISTER 分组、401/407 challenge、认证重发“存在”标志、最终成功响应；
- \`calls\`：Call-ID 分组、tag 组合形成的 Dialog 视图、帧序列、观测到的生命周期状态；
- \`sdp\`：每次含 SDP 的消息作为一个 revision；每个 m-line 保持独立；
- \`media\`：RTP candidate、SDP 确认后的 flow、PT/codec/clock-rate、序列号差距候选和 inter-arrival 观察；RTCP 报告类型与 RR block；
- \`sctp\` / \`diameter\`：chunk 计数、Diameter 应用/命令、Hop-by-Hop request/answer 事务和 Result-Code；
- \`diagnostics\`：初步现场提示，带 severity、confidence、证据帧、标准依据、建议和 caveat。

关键规则：

1. SIP transaction key 参考 Call-ID、Via branch、CSeq number/method；Dialog 视图保留 Call-ID 与双方 tag。
2. 不把 Call-ID 直接等同业务呼叫；不同 Call-ID 默认保持独立。GroupAS fork/parent-child 关系需要拓扑或头字段明确证据。
3. 多次 SDP offer/answer 都保留 revision；每个 m-line 单独映射媒体。
4. RTP/RTCP 先按头部识别 candidate；必须与 SDP 地址/端口、payload type 或 RTCP 端口/mux 相符才确认。重复的 offer/answer endpoint 以同一个逻辑 media section 合并。
5. RTP 序列间隙只叫 capture gap candidate；抓包点看见单向流量不等于终端真实单通；没有 RTCP RR 时不输出接收端丢包/抖动结论，更不估算 MOS。
6. Diameter 请求/应答用 application、command、Hop-by-Hop 与双向传输端点关联；不提取 User-Name、Session-Id、Origin-Host 的原始值。

### Diameter Result-Code 与 base AVP 注册表校正（D1 代码审查）

- 按 RFC 6733 §7.1 将 1xxx 识别为 informational、2xxx 识别为 success；1001 Multi-Round-Auth 不得直接报成 terminal failure，必须继续核对后续认证轮次。
- 对 3006 DIAMETER_REDIRECT_INDICATION 和 3011 DIAMETER_REALM_REDIRECT_INDICATION 单独输出 redirect 提示，检查 Redirect-Host / 后续重定向请求，不将其混同为普通终端失败。
- 其余协议错误、临时失败、永久失败及无法识别的 Result-Code 仍触发失败提示；失败提示保留帧号、结果值与推断边界。
- IETF/base AVP 名称与编号按 IANA AAA Parameters registry 校正，例如 267 Firmware-Version、287 Accounting-Sub-Session-Id、292 Redirect-Host、301 DRMP、480/483/485 accounting fields；未分配编号不再赋予臆测名称。
- 有 Vendor-ID 的 AVP 不得仅凭相同数字套用 IANA base 名称或 Result-Code 数值解释；已按 3GPP TS 29.230 / TS 29.329 核验 Vendor-ID 10415 的 Cx/Sh AVP 600–627 与 700–708 映射，其余未知厂商 AVP 显示为通用 AVP-code；丢弃任意 AVP 原始值。

依据：IANA AAA Parameters / AVP Codes（最后更新 2026-11-10）https://www.iana.org/assignments/aaa-parameters；RFC 6733 §§6.12、7.1 https://www.rfc-editor.org/rfc/rfc6733；RFC 7075（Realm Redirect）https://www.rfc-editor.org/rfc/rfc7075；3GPP TS 29.230（Vendor-ID 10415 / Cx AVP codes）与 TS 29.329（Sh AVPs）。

## 4. 安全和输入边界

- SIP Authorization、Proxy-Authorization、WWW-Authenticate 等头值不进入结构化结果；只保留认证字段是否出现的布尔标志。
- SIP/TCP 重组字节只在分析栈内短暂使用；统一报告不保存原始 stream bytes，仅保留解析后的受限字段和来源帧集。
- Diameter AVP 仅输出 code/确认过的 name/flags/vendor/length，白名单数值型 Result-Code 等除外；IANA 基础 AVP 使用其标准名称；Vendor-ID=10415 的 Cx/Sh 白名单名称按 3GPP TS 29.229/29.329 范围显式登记；其他 vendor 或未知 code 显示 AVP-N，不猜名称；任意 AVP value 不回显。
- RTCP SDES 的 CNAME/private 文本不保留。
- SDP crypto、ICE password/username 等敏感属性值不保留。
- SIP header、body、SDP lines、Diameter message、AVP count、RTCP block 都有显式边界。
- 原始报文的取证仍以用户本地 PCAP 为准；不要把未经脱敏的 frame hex/分析导出上传公开仓库。
- 当前 PCAP 分析基于离线输入，不是 live capture；不承诺从有限抓包判断线上当前注册状态。

## 5. 竞品和成熟工具核验

截至 2026-12-10 的公开资料显示：

| 工具 | 已核验能力 / 版本事实 | 本项目取舍 |
|---|---|---|
| Wireshark/TShark | 官方发布页列出稳定分支 4.6.9（2026-09-23）/4.4.19，另有 5.0.0rc1 开发版；TShark 支持 JSON、JSONRAW、EK、PDML、fields 等 structured output | 作为首要解码 oracle；正式 parity 先固定一个稳定版（当前仓库 Golden 为 4.6.6，需更新/再固定），PDML 适合核对字段 offset/raw bytes，JSON/EK 更适合批量结构化分析 |
| sngrep | 1.9.0 release；离线 PCAP / 在线 SIP call flow；release CMake 描述 UDP/TCP/TLS（消息逐个 packet 到达时）；围绕 Call-ID 组织梯形图 | 借鉴简洁 ladder/Call list，不替代跨媒体 QoS；其自身说明的 packetization 边界不能作为本项目的 TCP reassembly |
| HOMER 11 | HEP ingest、分模块 ingest/storage/node/coordinator、DuckLake 存储；VQRTCP 和 SIPREC 为可选功能；AGPL-3.0 | 借鉴跨采集点关联和长期查询思路，不把完整服务端、存储与运维栈搬进轻量 PCAP 工具 |
| VoIPmonitor Sniffer | 官网 stable 2026.11.0（2026-11-06）；SIP、RTP/RTCP、RTCP-XR、Diameter、SCTP 与 VoIP QoS 指标；Sniffer GPL-2.0，WEB GUI 商业授权 | 作为媒体质量指标对照，不复制 GUI / 商业代码，不把 GPL 源码变成本项目运行依赖 |
| SIPp | SIP scenario traffic generator | 后续生成确定性 REGISTER/INVITE/ACK/BYE 测试流量；合成流量不能替代真实现场证据 |

**当前集成结论：** 不将 Wireshark、sngrep、HOMER、VoIPmonitor 源码或二进制直接打包。先建立 adapter contract，允许使用用户/管理员本机已安装的 TShark；业务报告仍由 NetParse 的统一模型组织。仓库目前没有 LICENSE 文件，K5 是 owner 决策项；没有明确许可证前，不做第三方代码复制、链接或再分发。

## 6. 本轮测试切片

新增 \`tests/test_ims_protocols.py\` 以合成且无敏感身份的 PCAP/数据报验证：

- SIP REGISTER 请求、401/重发/200、CSeq 与 tag；
- Authorization 值不会进入结构化结果；
- SDP 多 m-line、IPv4/IPv6、direction、disabled port、codec/PT、RTCP default/mux 和 CRLF offset；
- SIP over TCP 接入既有 TCP 序列空间重组，覆盖跨段 INVITE/200/ACK、on-demand 分析与人为序列缺口不跨越；
- RTP 固定头、CSRC、extension、padding 与异常边界；
- RTCP compound SR/SDES/RR 与长度异常；
- 完整 UDP SIP/SDP/RTP/RTCP 合成通话报告；
- SCTP DATA chunk、Diameter Cx UAR/UAA request/answer 与 AVP 值隐私；
- on-demand packet compact path 保留 application facts。

该测试集是 parser 单元/集成切片，不等于 TShark 全字段/offset parity、RFC 完整一致性、真实 GroupAS fork、SIP-TLS、I-DATA、完整 Grouped AVP 语义或生产性能验收。

### D1 TShark 对拍工具

仓库新增 work/NetParse-Ops-Lab/tools/ims_tshark_oracle.py，作为独立、可选的成熟解码器 oracle，不作为运行时依赖。

Windows PowerShell（Wireshark/TShark 5.0.0 已安装并加入 PATH）：

    python tools/ims_tshark_oracle.py .\authorized-sanitized-or-synthetic.pcap --expected-version 5.0.0 --output .\ims-tshark-parity-summary.json

对 4.6 分支作兼容抽测：

    python tools/ims_tshark_oracle.py .\authorized-sanitized-or-synthetic.pcap --expected-version 4.6.10 --output .\ims-tshark-4.6-compat-summary.json

无 TShark 的开发机可运行适配器自检：

    python tools/ims_tshark_oracle.py --self-test

脚本核对 SIP/SDP/RTP/RTCP/SCTP/Diameter 的帧计数，以及一组不含身份字段的 SIP method/status/CSeq、RTP SSRC/sequence/PT、RTCP packet type、SCTP ports、Diameter command/application/hop-by-hop 字段。它不提取 SIP Call-ID、From/To URI、号码、认证头或原始 payload。差异先分类为字段缺失、TShark heuristic、NetParse candidate 分类、数据截断/分片或解析缺陷。--strict 可使所选字段差异返回非零；不能把零差异解释为完整 semantic parity。原始抓包和完整 TShark JSON/PDML 不得上传公共仓库。

## 7. TShark oracle 脚本与 D1 验收门禁（历史记录；最新状态见 §9）

### 已加入的 TShark 对照工具

当前分支新增 \`work/NetParse-Ops-Lab/tools/ims_tshark_oracle.py\`，固定默认 TShark 版本为 **5.0.0**。它在用户本机/获准分析机上做一个受限、可复现的 oracle 对比：

\`\`\`powershell
Set-Location .\netparse-ops-lab\work\NetParse-Ops-Lab
python tools\ims_tshark_oracle.py --self-test
python tools\ims_tshark_oracle.py C:\captures\authorized-redacted.pcap --expected-version 5.0.0 --strict --output .\artifacts\ims-tshark-summary.local.json
\`\`\`

向后兼容抽测可显式选择维护分支版本，例如 \`--expected-version 4.6.10\`。脚本默认拒绝版本不符；只有专门的兼容实验才允许 \`--allow-version-mismatch\`。

脚本输出：
- SIP、SDP、RTP、RTCP、SCTP、Diameter 协议在双方出现的帧数；
- 每个协议的 NetParse-only / TShark-only 帧号；
- 当前选定的非身份字段（SIP Method/Status/CSeq、RTP SSRC/seq/PT、RTCP PT、SCTP ports、Diameter command/app/hop-by-hop）逐帧值差异；
- 每个字段区分 NetParse-only、TShark-only、value mismatch；
- TShark 版本、字段名是否存在和结果限制说明。

脚本已修正 TShark \`-G fields\` 的 TAB 格式解析及 \`-T fields\` 默认 TAB 分隔；两侧帧集合取并集，不再只比较两边都出现的帧。CI 会运行脚本自测和纯字符串/合成对象的离线单元测试。

**工具边界：** 当前脚本是选定字段和值的差分工具，不是 PDML raw-byte/offset 自动对照器，也不等于完整 SIP transaction/Dialog parity。PDML offset/raw value 对照、所有 AVP、SDP 属性和全部 RTP/RTCP 字段仍需单独测试和记录。脚本对每份 PCAP 限制 100 MiB；对照摘要不写入原始文件名、完整本地路径或 PCAP SHA-256，但所选字段差异仍可能包含 SSRC/端口/事务线索，输出只应保存在受控本地目录，不应公开上传。

### D1 严格验收门禁

1. 对 PR 当前 exact head 跑 Python 3.10–3.13 全量测试、TShark Golden、Project Integrity、JS syntax、oracle self-test 和现有 TCP benchmark；所有失败必须修复。
2. 使用固定 TShark 5.0.0（另抽测 4.6.10），在合成样例和用户本地获准的脱敏 PCAP 上运行 oracle；按协议帧集、选定字段和值差异分类为 parser bug、dissector heuristic、抓包不完整、合法多版本/多 Dialog 或数据模型差异。
3. 单独使用 PDML/JSON 对照 SIP/SDP/RTP/RTCP/SCTP/Diameter 字段原始值和 offset；不能把当前 oracle 的 selected fields 结果宣传成 offset parity。
4. 与 sngrep 核对 SIP Call-ID/branch/tag/response ladder，不把其 GUI 显示排序当作原始捕获顺序。
5. 与 VoIPmonitor/HOMER 核对 RTP/RTCP 指标公式、codec clock-rate 单位、丢包统计窗口、reporter/target SSRC、跨观察点去重和 capture-point caveat。
6. 检查获准现场样本在本地运行时的结果与 D0 人工复盘一致；原始 PCAP、Digest、SNMP community 不进入 CI artifact、GitHub issue 或 commit。
7. 只有当协议/字段 parity、关联正确性、边界安全、资源上限和真实运维任务通过，才能把此 POC 升级为 D1 accepted；SIP/TCP 与经典 SCTP DATA 首个有界切片已实现，仍需 exact-head CI、I-DATA/Grouped AVP 决策、全字段对拍和现场样本复核；后续完善 SIP 状态机、RTCP-XR/媒体质量和 UI。



1. 对本 PR 跑 Python 3.10–3.13 全量测试、TShark Golden、Project Integrity 和 JS syntax；失败必须修复后再合并。
2. 固定 TShark 稳定版本与命令参数，生成/比较 SIP/SDP/RTP/RTCP/SCTP/Diameter 的结构化输出；把不一致分类为 parser bug、Wireshark heuristic、抓包不完整、合法多版本/多 dialog、字段模型差异。
3. 与 sngrep 核对 SIP Call-ID/branch/tag/response ladder，不把其显示排序当作原始捕获顺序。
4. 与 VoIPmonitor/HOMER 核对 RTP/RTCP 指标公式、codec clock-rate 单位、丢包统计窗口与 capture-point caveat。
5. 检查真实样本在本地运行时的结果与本次 D0 人工复盘一致；原始 PCAP 不进入 CI artifact、GitHub issue 或 commit。
6. 只有当 parity、边界、安全、资源上限和实际运维任务通过，才能把本 POC 升级为 D1 accepted；TCP SIP 与经典 SCTP DATA 已有首个集成切片；I-DATA、Grouped AVP 全语义、现场对拍、媒体质量和 UI 仍未完成。

## 8. D2 传输流与消息重组：当前实现和剩余约束

本节是 D2 编码前的强制设计约束。三个层次的边界必须严格区分：TCP byte stream → SIP message；SCTP Association/TSN/Stream → SCTP user message；Diameter Message-Length → Diameter message。不得把一个 TCP segment、SCTP DATA chunk 或 UDP datagram 直接等同于上层完整业务消息。

### A. SIP over TCP：复用现有 TCP 重组

- 输入来自当前 TCP session 的每个方向与 connection generation。不得另写 TCP reassembler，也不得按四元组和时间相近就拼接不同 generation。
- 当前 PR 已通过既有 stream.analyze_direction 接入受限提取：每方向 4 MiB、每连接 8 MiB；只解析完整 Content-Length message。TLS/SIP-TLS 不按明文处理，diagnostics_only 不做 payload 解析。conflicting overlap 停止该方向的 SIP 结论，gap 仍分成独立 run。
- 合成回归覆盖分段 INVITE/200/ACK、on-demand payload 生命周期和 10-byte gap 负例；exact-head Parser CI 尚待验证，不得据此宣布 D2 完成。
- 在每个连续、无 gap 的方向字节区间上使用 Content-Length（含 compact header l）拆分 SIP message；允许多条 message 粘连在同一 byte stream，也允许一条 message 跨多个 TCP segment。
- 未完成头、缺 Content-Length、负数/超上限长度、stream gap、资源限制，都必须成为 incomplete/rejected evidence；不完整 SDP 不得进入媒体关联。
- 每个 SIP message 的 byte range 必须映射回 contributing TCP frame set；当前实现使用 TCP 重组 segment offset/length 计算来源帧集，仍需对乱序/重传/冲突的 exact-head 回归作验收。
- 事务和 Dialog 继续使用 Call-ID、Via branch、CSeq method/number、From/To tag；early Dialog、forked Dialog、re-INVITE、UPDATE、183/100rel/PRACK、CANCEL、BYE 要分状态保存。

### B. SCTP：Association 与 DATA 重组

- 当前首个实现以双向 endpoint IP/port + 观察到的 INIT generation 建立 Association candidate，方向内保留 Verification Tag；只有 INIT 与 INIT-ACK 均出现才标记握手可观察。COOKIE-ECHO/ACK 验证、严谨的 association restart state machine 和多宿主迁移仍未完成；中途抓包标记 context incomplete。
- DATA chunk 解析 TSN（32-bit serial arithmetic）、Stream Identifier、Stream Sequence Number、PPID、U/B/E flags、长度与来源帧；按方向/Verification Tag 组织，绝不按抓包到达顺序直接拼接。
- 当前经典 DATA slice 使用 B(begin)/E(end) 与 32-bit serial TSN 重建 user message；覆盖乱序到达、重复 TSN 去重、冲突 TSN 拒绝、gap/orphan/incomplete 和 TSN wrap。每 Association 上限 16 MiB、每 user message 上限 2 MiB、最多 100,000 个 TSN chunk。经典 DATA 分片要求连续 TSN；另一条 user message 或 I-DATA 插入未完成分片时，当前消息作 incomplete，不尝试跨消息分片重排。
- 只有完整、连续、可确认的经典 DATA user message 才交给 Diameter decoder；缺首片/末片、TSN gap、冲突内容、无 B 的 orphan fragment、非连续分片或 resource-limit 均保留 incomplete status 和 evidence frame set。
- RFC 8260 I-DATA 当前仅提取 TSN/Stream/MID/PPID-or-FSN 线索并显式标记 unsupported；不解码 I-DATA payload，不声称支持多消息 interleaving。
- 多宿主 Association 地址迁移和心跳需要区分；在单点抓包中看见另一地址不能自动推断为新关联或故障。

### C. Diameter：在 SCTP user message 内按长度拆分

- Diameter base header 固定最小 20 bytes，验证 Version、24-bit Message-Length、flags、24-bit Command-Code、Application-ID、Hop-by-Hop 和 End-to-End；Message-Length 小于 20、超出 user message 或资源上限时安全停止。
- 一个 SCTP user message 可以包含一条或多条 Diameter message。按 Diameter Message-Length 逐条切分，余下不足 20 bytes 或长度声明不完整时记录 remainder，不吞掉、不伪造。
- Request/Answer 匹配绑定 Association generation、方向反转、Application-ID、Command-Code、Hop-by-Hop ID，并要求 Request/Answer 的 End-to-End ID 集合一致；不跨 Association 合并。
- Grouped AVP 解析必须设嵌套深度、AVP 数量、vendor dictionary 和 padding 资源上限。IANA 基础名称使用登记表；Vendor-ID=10415 的 Cx/Sh 名称使用显式 3GPP 白名单；未知 Vendor-ID/code 显示 AVP-N，不猜名称和值。
- Diameter 入口要求 SCTP DATA PPID=46；端口 3868 只作为线索，不能单凭端口认定 Diameter。

### D. D2 故障注入验收矩阵

| 子系统 | 必测输入 | 必须得到的结果 |
|---|---|---|
| SIP/TCP framing | 一条消息跨多个 TCP segment；两条 SIP 消息粘连；完整消息+半条消息；缺/重复/冲突 Content-Length | 多消息正确拆帧；remainder 被保留；冲突与不完整不下传 SDP |
| TCP provenance | out-of-order、duplicate retransmission、overlap、gap、mid-stream capture、四元组 generation reuse | 复用既有重组语义；message byte span 映射来源帧集；gap 前后不拼接 |
| SCTP DATA | B/E 两片/三片、乱序、重复、冲突、TSN wrap、缺首/尾片、gap | 只有完整 user message 交付；incomplete/conflict status 可追溯到 frames |
| SCTP Stream | 多 Stream 独立完整消息、经典 DATA 分片被其他消息打断、unordered、I-DATA | 独立完整消息可分别解析；经典 DATA 分片交错必须拒绝；I-DATA 显式标记 unsupported |
| Diameter framing | 单条/多条消息、trailing incomplete、length 小于20、length超界、未知 command/app | 按 Message-Length 提取；错误和 remainder 有明确证据 |
| 安全/资源 | 极大 Message-Length、AVP count/depth、恶意 padding、超多 chunk、巨大 TSN gap | 有界内存和 CPU；达到配额时标记 incomplete，不崩溃 |

标准依据：RFC 3261（SIP stream transports / message framing）、RFC 4960（SCTP Association/DATA/TSN/Streams）、RFC 8260（I-DATA interleaving）、RFC 6733（Diameter framing）。所有实现须结合本部署网元和 3GPP Release 固定语义，不能从标准覆盖推断现场启用全部选项。

## 8. 后续工作包

- **D1**：TShark / sngrep / VoIPmonitor / HOMER 字段与流程对照，完成 oracle 与 adapter ADR。
- **D2**：完善 SIP/TCP 多事务/粘连消息与 fork/re-INVITE/UPDATE/PRACK/100rel 状态机；补 SCTP INIT/COOKIE/Association restart 校验、I-DATA 可选实现、Grouped AVP 递归字典/深度配额与真实抓包对拍。
- **D3**：RTP 双向质量计算和 RTCP RR/XR；动态 PT 映射、RTCP mux、SSRC/clock rate、capture visibility 与一向媒体证据。
- **D4**：把通信结果做成简洁页面：总览、注册、呼叫时间线、SDP/媒体、Diameter、逐帧证据；不堆协议字段大表。
- **D5**：按现场故障场景构建回归样本和风险提示知识库；每条建议都带证据、理论依据、置信度和推断边界。
- **D6**：Windows Preview 使用路径、版本/发布包、文档与跨会话 GitHub 接续检查；再考虑更广的 DNS/SNMP/组播等分支。

## 9. 外部依据

- TShark official manual: https://www.wireshark.org/docs/man-pages/tshark.html
- Wireshark official release history: https://www.wireshark.org/news/
- sngrep releases: https://github.com/irontec/sngrep/releases
- sngrep README / offline PCAP usage: https://github.com/irontec/sngrep
- HOMER 11 docs: https://sipcapture.github.io/homer/
- HOMER source/license: https://github.com/sipcapture/homer
- VoIPmonitor current download/releases: https://www.voipmonitor.org/download
- VoIPmonitor source/license: https://github.com/voipmonitor/sniffer
- IANA Assigned AVP Codes: https://www.iana.org/assignments/aaa-parameters/aaa-parameters.xhtml
- 3GPP Cx/Dx AVP dictionary: TS 29.229 https://www.3gpp.org/dynareport/29229.htm
- 3GPP Sh AVP dictionary: TS 29.329 https://www.3gpp.org/dynareport/29329.htm
- Diameter PPID 46/47 and SCTP usage: RFC 6733 https://www.rfc-editor.org/rfc/rfc6733
- SCTP: RFC 4960 https://www.rfc-editor.org/rfc/rfc4960
- SIP: RFC 3261 https://www.rfc-editor.org/rfc/rfc3261
- SDP: RFC 8866 https://www.rfc-editor.org/rfc/rfc8866
- RTP/RTCP: RFC 3550 https://www.rfc-editor.org/rfc/rfc3550


## 7. Exact-head CI 复核与下一步（2026-12-10）

复核 PR #23 exact head 8caef26dce3e99990baa01ff854bb243cb2a3be1：Parser CI run 48472636487 失败，Python 3.10/3.11/3.12/3.13 矩阵均未通过；Python 3.10 汇总 249 passed / 7 failed / 2 skipped。Project Integrity run 48472636439 成功；TShark 5.0.0 synthetic oracle job 成功。七个失败的测试名、错误与修复顺序见 docs/27 第 9 节。

本次判断：SIP/TCP bounded integration 和 SCTP/Diameter 首个重组切片已经在活动分支，不能再按“完全未实现”描述；但仍属 POC，不能因 synthetic tests/oracle success 宣称生产可用。优先修复 diagnostics-only 结果合同、SCTP/Diameter 帧归属、Diameter 截断尾段和 SIP/TCP 连接代次输出，再做 exact-head 复验。


## 8. 帧号与前端定位合同（2026-12-10）

通信分析输出的 frame / frame_indices / request_frames / answer_frames 使用 PCAP/Wireshark 的 1-based 帧号。前端显示的 #N 直接使用该值，定位 packet array 时以 N-1 作为数组下标。SIP/UDP、SIP/TCP、SDP、RTP/RTCP、SCTP/Diameter 的所有证据引用必须一致；不得把某一协议输出改为 zero-based，否则第 1 帧无法通过当前 UI 按钮跳转。回归测试应明确验证这个合同。


## 9. 当前实现边界与下一工作包（2026-12-10）

代码审查确认：SIP/UDP、bounded SIP/TCP framing、基本事务分组、REGISTER/Dialog/Call-ID 分组、SDP m-line 基础解析、RTP/RTCP 候选与部分映射、classic SCTP DATA TSN 重组及 Diameter 基础 framing 已有代码切片；这些仍不等于完整 IMS 状态机或生产验收。

优先缺口：
- REGISTER 的 401/407 challenge、认证重试、最终成功/失败、refresh/Expires 与注销要按时序和 transaction 关联，不能仅靠组级布尔值。
- 100/180/183 是不同阶段事件；183 可含 SDP/early media；仅可靠临时响应按 100rel/RSeq/RAck 与 PRACK 配对；PRACK 自身也有 transaction response。
- Dialog 要保留 local/remote tag 角色、方向、fork；Call-ID group 不是业务 group，跨 Call-ID 只能按可验证业务/拓扑标识关联。
- SDP 每次 offer/answer 和 re-INVITE/UPDATE 必须生成时效区间；RTP 只能映射到报文时间点当时有效的 SDP revision 和独立 m-line/MID，不能一律选最新 revision。
- RTCP RR block 要明确 reporter SSRC、reported source SSRC、媒体方向和单位；无 RR/XR 不输出接收端丢包率/抖动/MOS。
- 数据库式知识规则库尚未实现，当前 findings 仍是代码中的初步规则集合。

### 证据帧号合同
所有对外 `frame` / `frame_indices` / `request_frames` / `answer_frames` 使用 Wireshark/PCAP 的 1-based frame number。界面 packet array 访问使用 frame_number - 1。当前 UI 的 `communicationFrameButtons` 会忽略小于 1 的帧号，`jumpToCommunicationFrame` 以 N-1 定位数组；所有协议必须保持一致。



## 9. 当前能力快照与最新 exact-head 验证（2026-12-10）

上一轮文档 head 为 `5acb77f29d54f4e6385448d4d67a01d64791e883`；后续文档同步 head `5445367a8352af5035998eea9a7f0dcd9e4a639a` 的 Parser CI `48475952780` 在最后回读时进行中，Project Integrity `48475952716` 的 job 已通过，最近一次 Parser CI `48475574940`：Python 3.10–3.13、UI inline JS、IMS oracle self-test、TCP Golden、TShark 5.0.0 synthetic oracle 均通过；Project Integrity `48475574995` 通过。上一轮 5ac head 的 10 MiB/100 MiB、on-demand、paging 和 adversarial TCP benchmark job `148910397267` 在最后一次读取时仍执行；新文档 head 的性能 job 需重新确认。PR #23 open/unmerged。

已实现：SIP/UDP 首轮解析；基于现有 TCP stream reconstruction 的有界 SIP/TCP 提取（连续无 gap/无冲突 run + Content-Length）；SDP revision/media section 首轮解析；按 SDP endpoint/port/PT 确认 RTP/RTCP candidate；RTP/RTCP 首轮包头/SSRC/sequence/PT 和部分报告；经典 SCTP DATA B/E + TSN 有界重组；完整 SCTP user message 内 Diameter Message-Length 分帧及首轮 Request/Answer 关联；通信报告和双语流程 UI。

未完成：I-DATA interleaving、完整 SCTP Association lifecycle、Diameter Grouped/Vendor AVP 全语义、完整 SIP 状态机和 GroupAS 通用关联、RTCP-XR 全指标、真实现场字段/byte offset parity、成熟工具 workflow 差异归类、生产 decoder ADR、可回归知识规则模块。

证据帧对外使用 PCAP/Wireshark 1-based frame number；UI 访问 packet array 使用 frame-1。D1 仍需完成 benchmark、获准现场 PCAP 与 PDML offset 对拍、sngrep/HOMER/VoIPmonitor 工作流核验及许可证/资源边界审查。当前只可称 POC。


## 10. 最新 exact-head 复核与性能边界（2026-12-10）

PR #23 当前分支 head：`b7c5fc0b60ac2b66a6cf966f875532afac39b9aa`；PR 保持 open/unmerged。

- Parser CI run `48480173378`：Python 3.10/3.11/3.12/3.13 全部成功；TShark 5.0.0 synthetic IMS oracle、UI JavaScript、TCP Golden 均成功；workflow 因 benchmark job 失败而整体失败。
- Project Integrity run `48480173334`：成功。
- TCP-only 100 MiB same-run A/B 输入为 82,578 packets，SHA-256 `f6935daff3167caf3d41614a6e19ced7b188d8ba0f1913802b572fbcec50e9c0`。核心 packet/session/finding/stream/correlation parity 均 true。
- 报告字节增加 676 B，session_json_bytes 增量为 0 B；当时的 comparator 将新增通信分析/能力说明元数据混入生命周期元数据对账，导致归因失败。
- 100 MiB median RSS：baseline 835,823,616 B；branch 849,657,856 B（增加 13,834,240 B / 1.6552%）。Elapsed 增加 1.363%，在原有 15% 上限内。**RSS 门禁仍未通过，不得接受 D1。**
- 同次 workflow 中 100 MiB server-side paging/export 完成：page query median 7.083 ms；完整 JSON 98,009,682 B、1,481 chunks、2.136270 s，JSON close 验证正确。该结果只验证本次合成语料与 runner，不推导现场极限。
- TCP scale job 中没有安装 TShark，因此不存在 100 MiB Python/TShark parity；它与单独成功的 TShark 5.0.0 synthetic IMS oracle 是两项不同检查。

### 10.1 本轮性能修正

新增两项保守快路径：
- 无常见 SIP TCP 端口、无 SIP start-line prefix 的纯 TCP 抓包，提前返回空 SIP extraction result，不构建 O(packet_count) 的全包索引；非标准端口仍通过 start-line 证据识别。
- SCTP/Diameter extraction 只筛出 SCTP packets 后排序，不再对纯 TCP/UDP 的全部报文排序。

基准现在把 `communication_analysis`、`capabilities` 和 `capture_limitations` 作为独立 `communication_surface_json_bytes` 统计；与 sessions 生命周期 metadata 一起解释新增报告大小。既有 TCP 核心组件仍要求严格 parity，RSS 仍必须通过原先改进门槛。

### 10.2 下一门禁

先让上述快路径通过 TCP-only 和 non-standard SIP TCP port 回归、Python 3.10–3.13、TShark 5.0.0 synthetic oracle、Project Integrity；再重跑 10/100 MiB、on-demand、分页/完整导出、same-run A/B 和 adversarial interval checks。只有 exact-head 所有门禁通过，才继续授权脱敏现场 PCAP field/frame/PDML-offset parity；synthetic oracle 不能替代 field parity。


## 11. SLL2 采集接口来源元数据 P0 修复（PR #30 clean integration）

### 现场问题

真实现场 PCAP 使用 Linux SLL2（LinkType 276），混合 Loopback ifindex 1（28,252 帧）和 Ethernet ifindex 4（17,573 帧）。旧实现只读取 SLL2 Protocol 后跳过剩余 18 bytes，导致无法区分本机内部流量和物理网卡观察到的路径。跨协议关联前必须保留这层来源证据。

### 当前 POC 实现

- `ParsedPacket.link_metadata` 为稀疏可选字段；普通 Ethernet/TCP 报告不增加 null 元数据。
- 解码 20-byte SLL2：Protocol、Reserved、kernel Interface Index、ARPHRD、Packet Type、Address Length、Address bytes。
- 映射 ARPHRD_ETHER / ARPHRD_LOOPBACK 和 host/broadcast/multicast/otherhost/outgoing/loopback；未知 numeric 值保留，不推断。
- 只有 ARPHRD_ETHER + 6-byte address 才投影 MAC；Loopback 不伪造 MAC。
- FieldNode offsets/bits：Protocol 0/16、Reserved 2/16、Interface Index 4/32、Hardware Type 8/16、Packet Type 10/8、Address Length 11/8、Address 12/64。
- `PacketSessionFact` 与 on-demand summary 保留 link metadata。
- PCAPNG `interface_id`（文件内 IDB 序号）与 SLL2 `interface_index`（kernel ifindex）分开保存。
- 截断 header 输出 `SLL2_HEADER_TRUNCATED`；声明的 address length 超过 8-byte slot 会 warning，不用截断 bytes 猜 MAC。
- Localization 包含 SLL2 Reserved/Interface Index/Hardware Type/Packet Type/Address Length/Address。

### Regression contract

测试覆盖 Ethernet/Loopback/outgoing、地址语义、FieldNode offsets、PCAPNG interface_id 与 kernel ifindex 区分、on-demand packet summary、19-byte 截断头、异常地址长度和中英字段名称。原始现场 PCAP 不进入 GitHub 或 CI。

**验收状态：** PR #30 当前 exact head 的 Python 3.10–3.13 与 TShark synthetic oracle 已成功；对应 SLL2 tests 已被纳入该次 Parser CI。完整 TCP scale / paging / A-B benchmark 在最近状态回读时仍运行，必须取得最终 workflow conclusion 后才能宣布 Gate 0 通过。该 synthetic oracle 不等同于现场 field parity。


## 11. SLL2 采集接口来源元数据 P0 修复（PR #30）

### 现场问题

真实现场 PCAP 使用 Linux SLL2（LinkType 276），混合 Loopback ifindex 1（28,252 帧）和 Ethernet ifindex 4（17,573 帧）。旧实现只读取 SLL2 Protocol 后跳过剩余 18 bytes，无法区分本机内部流量与物理网卡观察到的路径。跨协议关联前必须保留这层来源证据。

### 当前 POC 实现

- `ParsedPacket.link_metadata` 为稀疏可选字段；普通 Ethernet/TCP 报告不增加 null 元数据。
- 解码 20-byte SLL2：Protocol、Reserved、kernel Interface Index、ARPHRD、Packet Type、Address Length、Address bytes。
- 映射 ARPHRD_ETHER / ARPHRD_LOOPBACK 和 host/broadcast/multicast/otherhost/outgoing/loopback；未知 numeric 值保留，不推断。
- 只有 ARPHRD_ETHER + 6-byte address 才投影 MAC；Loopback 不伪造 MAC。
- FieldNode offsets/bits：Protocol 0/16、Reserved 2/16、Interface Index 4/32、Hardware Type 8/16、Packet Type 10/8、Address Length 11/8、Address 12/64。
- `PacketSessionFact` 与 on-demand summary 保留 link metadata。
- PCAPNG `interface_id`（文件内 IDB 序号）与 SLL2 `interface_index`（kernel ifindex）分开保存。
- 截断 header 输出 `SLL2_HEADER_TRUNCATED`；声明的 address length 超过 8-byte slot 会 warning，不用截断 bytes 猜 MAC。
- Localization 包含 SLL2 Reserved/Interface Index/Hardware Type/Packet Type/Address Length/Address。

### Regression contract

测试覆盖 Ethernet/Loopback/outgoing、地址语义、FieldNode offsets、PCAPNG interface_id 与 kernel ifindex 区分、on-demand packet summary、19-byte 截断头、address_length>8 告警、未知 ARPHRD/packet type numeric 保留和中英字段名称。原始现场 PCAP 不进入 GitHub 或 CI。

**验收状态：** PR #30 当前 exact head 的 Python 3.10–3.13 与 TShark 5.0.0 synthetic oracle 已成功；对应 SLL2 tests 已被纳入该次 Parser CI。完整 TCP scale / paging / A-B benchmark 在最近状态回读时仍运行，必须取得最终 workflow conclusion 后才能宣布 Gate 0 通过。该 synthetic oracle 不等同于现场 field parity。
