# ADR-36：有线调度 IMS Decoder Adapter 候选评估与集成边界

**日期：2026-12-10**  
**状态：** PROPOSED / PRODUCTION ENGINE NOT_SELECTED  
**关联工作包：** DISPATCH-IMS-D1（D1-B、D1-C）  
**关联研究：** docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md  
**本 ADR 不构成法律意见，也不代表已完成现场语义验收。**

## 1. 决策摘要

**当前不选定任何生产解码引擎。**

保留 NetParse 当前 PCAP/TCP 底座和 IMS 多协议 POC；TShark 5.0.0 继续作为固定版本、独立进程、选定字段的测试 oracle。将外部解码器接入设计成可替换 DecoderAdapter 接口，但在 D1-A 现场 parity、D1-B 同语料语义对照、D1-C 许可/部署/资源/隐私审查通过前，不把 TShark、sngrep、HOMER 或 VoIPmonitor 设为必需运行依赖。

有条件的首选研究路径是：评估用户自行安装的固定版本 TShark，通过外部 CLI 进程提供可选增强解码；不直接 link libwireshark，不自动下载/捆绑 TShark，不把外部输出直接当作故障结论。该方向仍需法律与部署审查，当前未批准实施。

## 2. 背景与约束

- NetParse 已有 PCAP/PCAPNG、TCP stream reassembly、分页/资源保护和 IMS 多协议 POC。
- PR #36 已合并，扩展 SDP 多 m-line 顺序、SIP start/header 和 SDP line value/offset 的合成 TShark 5.0.0 对照；它只证明选定合成字段集，不等于现场 parity。
- communications.py 仍是兼容 facade；须渐进拆分，不进行整文件重写。
- 产品是 local-first PCAP/PCAPNG 运维工作台，不是 HOMER 集群或商业 VoIPmonitor GUI 的克隆。
- 当前公开仓库没有 LICENSE 文件（K5），项目所有者尚未决定项目自身的许可。不能因为第三方工具开源就假定本项目可以任意复制、链接或分发它们。
- 授权现场 PCAP 曾包含 SIP Digest 与明文 SNMP community；原件不得进入公共仓库、CI artifact、普通日志或外部 SaaS。

## 3. 候选比较

| 候选 | 强项 | 主要约束 | 当前决策 |
|---|---|---|---|
| TShark CLI / Wireshark dissectors | 多协议解析成熟；字段/值/offset；fields、PDML、JSON/EK 输出 | Wireshark 主体 GPLv2，部分组件许可不同；二进制分发/依赖需审查；完整解析输出可能较大 | 固定 oracle；可选外部进程 Adapter 候选；生产未选 |
| libwireshark 直接嵌入 | 进程内 API，免外部进程启动 | GPLv2 组合/分发问题；跨平台构建、ABI、内存所有权和依赖复杂 | 当前不采用 |
| sngrep | 轻量 SIP ladder、Dialog/呼叫浏览、媒体检查 | GPL-3.0-or-later WITH cryptsetup-OpenSSL-exception（package metadata）；上游版本/tag 与 GitHub Release 状态需分别固定 | 交互参考，不作为依赖 |
| HOMER 11.0.369 | HEP 多点 ingest、查询、存储和 sensor data domains | AGPLv3；Writer/Storage/Node/Coordinator 与 DuckLake 形成较重平台 | 只借鉴模型，不复制平台 |
| VoIPmonitor Sniffer | SIP/RTP/RTCP/RTCP-XR、媒体腿和质量统计语义 | Sniffer GPL-2.0-or-later；WEB GUI 商业授权；部署涉及传感器/数据库 | 语义参照，不捆绑 GUI |
| SIPp | 确定性 SIP 场景和负例生成 | GPLv2-or-later；是发生器，不是解析器 | 测试工具候选，不进入生产运行链 |
| 纯 NetParse 协议实现 | 可控、易集成本项目统一事实和业务模型 | 不应重造成熟 dissector；需独立维护大量边界和安全适配 | 只补成熟工具未解决的关联、解释和工作流缺口 |

## 4. 许可与分发边界

本轮公开来源核验：
- Wireshark README/COPYING：主体 GPLv2；大部分代码 GPLv2-or-later，但部分工具与组件使用其他许可。Wireshark 项目说明，若把 Wireshark 的全部或部分集成进并发布组合应用，组合应用需遵守 GPLv2；其说明也指出 dissector 输出本身不被视为 Wireshark 的衍生作品。不能由此推导所有集成方式都无许可风险。
- sngrep v1.10.0 is an official GitHub Release, published 2026-11-25 at tag commit `3b5a62b27b1851784a9bd8d358828164f46d1793`; upstream tag LICENSE is GPLv3. Homebrew formula metadata separately records the cryptsetup-OpenSSL exception for its packaged build.
- HOMER 仓库 LICENSE 为 AGPL-3.0；官方 Build-n-Release workflow #137 的 11.0.369 发布成功（2026-10-25），用它替换旧的 11.0.367 基线。11.0.371 的第三方 pre-release 线索不作为稳定版本。
- VoIPmonitor Sniffer 官方项目说明与 debian/copyright 标注 GPL-2 / GPL-2.0-or-later；其 WEB GUI 为商业软件。
- SIPp LICENSE.txt 声明主体 GPLv2-or-later；send_packets.c/h 存在独立许可条款，需保留逐文件 notices。
- 本项目仓库尚无 LICENSE 文件；这属于项目所有者决策，不由本 ADR 代选。

**决策边界：**
1. 本项目不复制第三方源代码，不静态/动态链接这些工具的库，不自动下载或捆绑其二进制。
2. 若未来分发外部可执行程序，必须建立逐组件 SBOM、许可证文本和版权声明、版本固定、来源校验、更新/安全响应流程，并由项目所有者/法务审查。
3. 使用外部 CLI 不自动等于零许可风险；需检查二进制是否随包分发、依赖安装包是否包含组件、组合产品交付方式及各组件条款。
4. 本 ADR 不决定 NetParse 自身使用 MIT/Apache-2.0/专有声明；K5 保留为 owner 决策。
5. 不采用 HOMER AGPL 代码或 VoIPmonitor 商业 GUI 的复制方案。

## 5. 推荐的 Adapter 架构合同（设计，不代表本轮已实现）

### 5.1 适配器职责

DecoderAdapter 只负责运行解码器、提取协议事实并提供来源信息；不负责业务归因、风险等级或根因判断。

统一输出建议包括：
- decoder_name、decoder_version、adapter_version、execution_mode。
- capture_id、source_frame（统一 1-based）、timestamp、capture_observation_id。
- protocol、field_path、occurrence_index、raw/normalized value、byte_offset、byte_length（可用时）。
- parse_status、field_coverage、warnings、truncation、incomplete_reason。
- source_format、filter、display_filter、tool_exit_code。

ProtocolFact 不应依赖 FastAPI/UI；业务状态和关联器消费事实，而不是将 TShark JSON 树原样传播至前端。

### 5.2 可选 TShark CLI Adapter 边界

若 D1-A/B/C 全部通过，可研究固定版本 TShark 作为可选外部进程：
- 用户显式配置可执行文件路径；启动时做版本/能力探测；版本不匹配时提示，不静默替换。
- 输入只读 PCAP/PCAPNG；不提供写回原件或上传到远端的功能。
- 字段提取优先选择字段 + -T fields，明确 repeated-field occurrence 处理；需要字段树/offset 时才采用 PDML/定向详细输出；EK/JSON 只在确有结构化输出需求时使用。
- stdout 逐行/逐记录消费；大型抓包禁止使用无界 subprocess.run(capture_output=True)。
- stderr 只保留有限长度或写入受控临时日志，不记录认证头、SNMP community 或敏感 payload。
- 设置 wall-time、输出字节、行数、子进程和内存预算；支持取消、超时、kill process tree、wait/reap、文件句柄/临时文件清理。
- Windows 与 Linux 使用同一 Adapter contract；分别测试可执行路径、空格路径、权限、编码、超时和子进程终止。
- 解码错误必须保留 decoder_error / incomplete 状态；不能静默回退后声称字段完整。

## 6. 资源、隐私和安全门禁

| 领域 | 必须验证 |
|---|---|
| 大文件/性能 | 10 MiB、100 MiB 固定 PCAP；耗时、峰值 RSS、输出体积、吞吐；同 SHA A/B |
| 重复字段 | 多 Via、多个 SDP m-line、重复 RTP/RTCP 报告块；不得只取第一项 |
| offset | 选定字段的 1-based frame 与 byte offset 对照；协议版本变化可识别 |
| timeout/cancel | 软超时、硬终止、子进程树结束、wait/reap、临时文件删除；无孤儿进程 |
| 资源限额 | stdout/stderr/解析行数/字段数/总输出大小有上限；超限生成 incomplete finding |
| 隐私 | 默认本地处理；认证头、真实身份、敏感 AVP、SNMP community、媒体 payload 不进入遥测/日志/CI |
| Windows/Linux | 明确用户安装前提和版本；不使用 WSL；路径、编码、权限、子进程生命周期分别测试 |
| 回退 | adapter 不可用时保留原生 parser 能力，同时明确 coverage gap，不伪装完整分析 |
| 许可 | SBOM、逐文件许可、分发方式、项目自身 LICENSE 决策和 notices 通过审查 |

## 7. D1 退出门禁与当前状态

| 门禁 | 退出条件 | 当前状态 |
|---|---|---|
| D1-A Field parity | 授权脱敏现场 PCAP 与固定 TShark 逐协议/frame/field/value/offset 对拍，差异分类 | OPEN；本轮未访问授权原始 PCAP，未执行现场对拍 |
| D1-B Tool semantics | 同一 synthetic corpus/场景对比 TShark、sngrep、HOMER/VoIPmonitor 可观察输出 | 源码/版本/工作流审计已记录；同语料运行对照仍 OPEN |
| D1-C Adapter ADR | license/分发、Windows/Linux、性能、timeout/cancel、隐私、fallback 完成 | 本文件为 PROPOSED；生产引擎仍 NOT_SELECTED；K5 repo LICENSE 待 owner 决策 |
| D2 Contract | CaptureObservation/FrameEvidence/ProtocolFact/CorrelationEdge/DispatchCall/Finding schema 冻结 | 基于 docs/26–29 增量校验 |
| D3 Integration | 仅实现经 D1 证明的最小 adapter/关联缺口 | 未授权在本 ADR 后立即大规模改代码 |

## 8. 后续决策

- D1-A 完成前，不宣布 TShark 是生产 decoder。
- D1-B 必须比较同一语料和同一时间窗口；只读 README/feature list 不算语义对拍。
- D1-C 根据新增证据修订本 ADR；证据不足时保持 NOT_SELECTED。
- 若选择外部 TShark adapter，先做独立 POC PR，不与 SIP 状态机、知识库和 UI 大改捆绑。
- 项目 owner 需决定 NetParse 本身的 LICENSE；没有授权前，不由实现人员代选。
- 每次会话将 ADR 状态、exact-head CI 和现场验证状态同步到 PROJECT_STATE。

## 9. 参考来源
- Wireshark README / license: https://github.com/wireshark/wireshark
- TShark manual: https://www.wireshark.org/docs/man-pages/tshark.html
- sngrep v1.10.0 / GPLv3: https://github.com/irontec/sngrep/releases/tag/v1.10.0 ; https://github.com/irontec/sngrep/blob/v1.10.0/LICENSE ; https://formulae.brew.sh/formula/sngrep
- HOMER 11.0.367 / AGPLv3: https://github.com/sipcapture/homer/actions/workflows/release.yml ; https://github.com/sipcapture/homer/blob/homer11/LICENSE
- VoIPmonitor Sniffer 2026.11.0: https://www.voipmonitor.org/download ; https://github.com/voipmonitor/sniffer
- SIPp v3.8.0 / LICENSE.txt: https://github.com/SIPp/sipp/releases/tag/v3.8.0 ; https://github.com/SIPp/sipp/blob/master/LICENSE.txt
- 项目本身状态和隐私约束：docs/16、docs/26、docs/33、docs/35。


## 10. D1-B 工具输入路径与可比较边界补充

- sngrep 可用 `-I <pcap>` 离线读取抓包；`-H` 可将 SIP capture 事件发送至 HEP endpoint。其比较范围是 SIP 消息/呼叫/ladder，而非所有协议字段与 offset。
- VoIPmonitor Sniffer 官方文档提供 `-r <file.pcap>` 离线处理入口；需要隔离配置及后端存储进行结果核对，录音必须关闭。Sniffer 和商业 Web GUI 分开评估/授权。
- HOMER 11 是 HEP ingest + DuckLake storage + Node/Coordinator 查询平台，不能当成直接读取原始 PCAP 的解码器；通过 HEP 送入事件后验证 sensor/time/search 数据域。
- SIPp 3.8.0 正式发布说明包含多 Dialog/server transaction、WebSocket、PCAP RTP media play、多项 RTP/DTMF 统计能力；它生成测试流量，不负责解码。
- 因此 D1-B 以同一组 deterministic synthetic scenarios 为共同业务真值，但每个工具按其实际输入路径比较：TShark/NetParse 原始 PCAP frame-field；sngrep SIP Dialog/ladder；VoIPmonitor 离线 CDR/RTCP 统计；HOMER HEP/sensor ingest；SIPp scenario→PCAP 生成。禁止跨职责直接比较“协议覆盖率”。

D1-B 的测试场景集合、每个工具实际输入路径、运行门禁、被比较和不被比较的内容见 `docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md §7`。没有合法工具包/隔离 DB/本地 HEP 运行条件时，该项必须标记 BLOCKED，不能以文档审计冒充实际运行。


## 11. 2026-12-11 版本与运行证据增量复核

### HOMER 版本标注纠偏
本轮调用 HOMER 官方仓库的 GitHub Releases latest endpoint，返回 tag 11.0.367，published_at 为 2026-10-20。此前文档中“11.0.369 workflow published”与 PROJECT_STATE 中“11.0.390 (2026-12-09)”尚未由本次 latest official GitHub Release endpoint 复核；在取得对应正式 tag/release/workflow artifact 之前，不将 11.0.390 标记为已确认稳定版本。HOMER 的产品角色仍是 HEP ingest/query 与多 sensor 观测，不是 raw PCAP parser。

### D1-B 运行证据增量
- sngrep 1.10.0 离线 SIP ladder/Dialog 对照已完成并合入主线；它只验证对应的 SIP call-flow 语义。
- PR #43 的 VoIPmonitor Sniffer 2026.11.0 离线运行已成功：37-frame synthetic corpus 产生 4 CDR rows、0 connected calls、1 RTP stream、1 RTCP nonzero row。此证据证明 CDR/RTP/RTCP metadata ingestion 路径运行，不验证 connected-duration 或接通媒体质量语义。
- PR #43 的 TShark 5.0.0 synthetic selected-field oracle 与 Python 3.10–3.13 测试矩阵、Project Integrity 已通过；TCP benchmark 和 PR 合并状态以 GitHub 精确 HEAD 实时检查为准。
- HOMER HEP runtime comparison 仍未完成；需要单独 HEP ingress/query harness，不能把 raw PCAP 直接传给 HOMER 当作 parser 输入。

**决策保持不变：** 生产 decoder NOT_SELECTED。任何 future adapter 的许可/分发、Windows/Linux、进程隔离、隐私、资源、timeout/cancel/cleanup、fallback 与 field parity 门禁不因某次 synthetic tool comparison 成功而豁免。
