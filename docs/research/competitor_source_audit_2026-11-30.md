# MARKET-01 追加核验：直接竞品源码工作流与新增社区线索

**核验日期：2026-11-30**  
**性质：阶段性源码审查与市场线索补充；不构成最终需求排序或依赖引入批准。**

## 1. 本轮结论

1. 直接竞品 PcapAnalyzer 的关键优势不是“支持多少字段”，而是把成熟 TShark 的解析能力通过一次流式解析，转成会话统计、检测结果和面向操作人员的界面数据。
2. 其源码将 TCP retransmission、spurious retransmission、zero-window、duplicate ACK、out-of-order、lost segment、window-full、ACK RTT 等按会话聚合；并保留帧号/首个异常帧，便于从摘要回到证据。
3. 这说明成熟产品路线已经存在：**TShark dissector + 单次流式字段输出 + 会话级状态聚合 + 检测器 + 原始报文定位**。NetParse 不应继续把“再增加 TCP 字段”当作默认进展。
4. 新发现 GitHub 用户报告涉及抓包脱敏后 IP/端口映射破坏协议语义。它是新的 PCAP 工作流研究线索，但不是 TCP 故障诊断需求的直接证据，暂不纳入 TCP 功能优先级。

## 2. 直接竞品 PcapAnalyzer：源码级核验

仓库：[sebaandrada-cell/PcapAnalyzer](https://github.com/sebaandrada-cell/PcapAnalyzer)

已检查文件：
- [analysis/engine.py](https://github.com/sebaandrada-cell/PcapAnalyzer/blob/main/backend/app/analysis/engine.py)
- [tshark.py](https://github.com/sebaandrada-cell/PcapAnalyzer/blob/main/backend/app/tshark.py)
- [backend/tests](https://github.com/sebaandrada-cell/PcapAnalyzer/tree/main/backend/tests)

### 2.1 解析和处理路径

- 使用独立 TShark 进程，以 `tshark -T ek` 输出 newline-delimited JSON。
- 只请求分析引擎需要的字段（`-e`），逐行消费数据；不是把完整 JSON 一次性载入内存。
- 单次 pass 同时累积摘要、协议统计、会话状态和检测器所需材料。
- 可通过 display filter 限制输出；注释明确指出 TShark 仍按顺序解剖所有报文，以维持 TCP 分析正确性。
- 源码设置单行 JSON 上限（1 MiB），并实现超时、子进程和流式读取控制；这些是大文件工具需要核验的工程细节。

### 2.2 TCP 会话指标

源码中的会话状态包括：
- retransmissions 与 spurious retransmissions 分开统计；
- zero-window events；
- SYN / SYN-ACK 时间、RST 时间；
- duplicate ACK、out-of-order、lost segments、window-full；
- ACK RTT 样本数、总和和最大值；
- 两个方向的字节统计、首末时间和 TCP stream id。

重要产品启示：
- 不能把 spurious retransmission 与真实丢包混为一谈；
- 不能把 Wireshark/TShark 标记直接升级为“根因”；
- 必须把方向、会话、时间和帧证据放在同一条排查路径中；
- 摘要指标应帮助用户快速定位，再回到原始帧验证。

### 2.3 测试结构观察

测试目录包含分析 API、分析结果、ARP storm、agent privacy、agent runner/tools、TShark adapter 等多类测试文件。该结构可作为“解析输出、检测规则、接口、隐私边界分别测试”的对标线索。尚未对所有测试逐项执行或独立复现，故不声称其全部测试通过。

### 2.4 对 NetParse 现有工程的差距检查方向

NetParse 当前仓库已有独立 decoder、PCAP 读取、API/CLI、TCP parser、流重组和专项测试；历史本地基线为 99 passed / 1 skipped。现有基线不能直接证明产品工作流达到竞品水平。

下一步必须在相同抓包和相同任务上对比：
1. 导入后多快能看到最值得关注的 TCP 会话；
2. 是否能按异常严重度/影响/方向排序；
3. 点击异常能否定位到帧号、时间范围和相关上下文；
4. 是否能区分 retransmission、spurious retransmission、duplicate ACK、out-of-order、zero-window 等不同证据；
5. 是否能清楚说明“观察到什么 / 可能意味着什么 / 还缺什么证据 / 下一步怎么查”；
6. 大文件时的耗时、峰值内存、取消、错误恢复和隐私处理。

**当前判断：** PcapAnalyzer 是必须深入对标的直接竞品。其实现说明“成熟解析引擎 + 单次流式处理 + 会话聚合 + 检测器 + 证据跳转”是现实可行的产品架构。是否整合其代码不作决定；优先评估调用 TShark 与自有薄层工作流的边界，避免复制实现及许可证风险。

## 3. 新增 GitHub 市场线索：PCAP 脱敏语义保持

来源：[XionDot/privatiser-engine #5](https://github.com/XionDot/privatiser-engine/issues/5)  
创建时间：2026-11-30

用户报告使用 tcpdump PCAP 测试脱敏时，IP/端口组合被映射为无效组合；指出真实需求不仅是隐藏地址，还要按需选择源/目的 IP、端口、地址范围，并保持同一会话、子网、DHCP、多播和 IPv6 等语义一致。用户提供了 Wireshark sample capture 和 tcpdump 验证命令。

证据分类：
- USER-PAIN：直接用户报告，有明确样例与期望；
- 证据等级：B-/C+（细节具体但单一案例、零评论，尚无独立重复案例）；
- 关联性：PCAP 工具链/隐私与分享工作流；
- TCP 关系：用户举出 TCP FIN 伪造风险与端口映射例子，但核心是脱敏语义保持，不应误判为 TCP 故障诊断需求；
- 决策：记录为后续研究线索，不进入当前 TCP 功能排期。

## 4. NetParse 当前实现的源码核验与明确差距

已读取 NetParse 当前活动源码 `netparse/api.py`、`netparse/service.py`、`netparse/pcap.py`、`netparse/sessions.py`、`netparse/engines/tshark.py` 及专项测试。

### 4.1 已有能力（不是从零开始）

- Web API 已提供单文件分析和多观测点批量对比接口；页面由本地 `web/index.html` 提供。
- TCP 会话分析已有连接代次识别、方向统计、握手/窗口/重传/序列间隙/重叠等分析，并能把 finding 关联到 packet_indices。
- 多点对照已有连接指纹和 midstream exact-segment-overlap 的保守关联策略，避免仅凭四元组或纯 ACK 重叠误合并。
- 已有 TShark PDML 适配器，可提取协议字段、原始值和字节偏移，当前文档将其定位为离线差分测试用途。
- 专项测试覆盖场景分类、零窗口误报边界、多点可见性差异、中途抓包关联和不同 ISN 不误合并等。

### 4.2 已确认的工作流限制

当前 `service.py` 明确设置：
- 单文件最大 100 MiB；
- 单文件最多 100,000 个报文；
- 批量最多 8 个文件、总计 200 MiB、150,000 个报文。

当前 `api.py` 在上传时将文件读入内存；`pcap.py` 的 `read_capture` 返回完整 packet list；`service.py` 随后构建完整 parsed list，并在响应中返回全部 packets。多点批量路径也先完整分析每个文件，再进行关联。

因此当前工程不具备大文件流式分析工作流。TShark 适配器的 `parse_pdml` 也会通过 `subprocess.run` 收集完整 PDML 文本并构建完整 packet/field list；它不是可以直接拿来处理大型抓包的流式后端。

### 4.3 市场证据与差距的对应关系

- MS-001：用户明确说大型 PCAP 中逐个检查 retransmissions、RTT、Conversations 太慢，希望快速定位丢包/延迟线索。
- MS-005：40 GB PCAP 用户手工用 tcpdump + awk 提取 DNS 报文和片段。
- PcapAnalyzer：源码显示可用 TShark `-T ek` newline-delimited JSON 做单次流式消费，并在会话级聚合 TCP 证据。
- large-pcap-analyzer：成熟 CLI 展示大文件快速筛选、TCP 连接提取和 Top flow 报告，但 GPL-3.0 限制其直接集成可能性。

这些证据支持继续验证“大型 PCAP 下的高效筛查/会话级 TCP 诊断”方向，但还不足以证明具体容量目标、性能目标或最终产品优先级。不能简单把 40 GB 作为我们的承诺目标。

### 4.4 第二个大文件竞品：large-pcap-analyzer

仓库：[f18m/large-pcap-analyzer](https://github.com/f18m/large-pcap-analyzer)

已核验 README、命令行能力说明、`src/parse.cpp` 和 `src/large-pcap-analyzer.cpp`：
- 基于 libpcap，提供 BPF/tcpdump 语法过滤、连接四元组筛选、TCP 完整握手流筛选、GTP-U 内层过滤和 Top flow 流量报告。
- README 展示 5.6 GB / 875 万报文处理示例，并声称约 4 MB RAM、1–5 秒完成不同操作；这是项目作者的基准示例，硬件、数据、编译参数与复现实验未统一，不能直接作为性能承诺。
- 项目许可证为 GPL-3.0；不能把它当作可无条件嵌入商业产品的依赖。当前只借鉴其“流式读取、过滤优先、按连接筛选、输出子集 PCAP”的工作流思想，任何代码复用需单独完成法律审查。
- 该工具擅长大文件筛选和提取，并非完整 TCP 故障诊断 UI；与 PcapAnalyzer 的会话检测能力互补，不是同类替代品。

### 4.5 Wireshark 对 TCP 诊断结论的边界

Wireshark 官方 TCP Analysis 文档明确说明，重传、快速重传、乱序、spurious retransmission 等标记依据连接状态和时序条件计算；某些抓包存在分类歧义，且判断可能随客户端/服务端/中间观测点而不同。零窗口表示接收端通告当前无法接收更多数据，但文档也指出某些场景可能是正常行为。

因此 NetParse 的风险提示必须做到：
- 把 Wireshark/TShark 的 analysis 字段作为可追溯信号，而不是根因结论；
- 区分“抓包中观察到的事件”与“推断的网络故障原因”；
- 显示方向、帧号、前后时间上下文和抓包点；
- 当单点抓包不足时明确提示需要另一侧抓包、接口计数器或主机日志。

官方依据：[Wireshark User's Guide — TCP Analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis)。

### 4.6 候选最小整合切片（待同样例验收，不是已批准开发）

**候选：为 TCP 会话筛查增加基于 TShark 的流式分析路径，同时保留现有 stdlib decoder 作为轻量/差分/离线模式。**

验证重点：
1. TShark 是否能按需输出会话级 TCP 字段和原始帧号，且在流式读取时保持每条连接所需状态；
2. 先做全局摘要和 Top-N 异常会话，再按需加载/过滤报文详情，避免默认把完整报文列表塞入响应；
3. 结果能否映射回 NetParse 当前 finding/session 数据契约，保持中文易懂结论和证据定位；
4. 多点关联是否能在流式/分批模式下保持连接代次安全，不能为节省内存而降低误合并防线；
5. 对同一份 PCAP，比较耗时、峰值 RSS、输出完整性、取消/超时和错误处理。

在完成同一 PCAP 的 TShark / PcapAnalyzer / large-pcap-analyzer / NetParse 对照、性能测量和许可审查前，不开始大规模改造，不宣布该切片已获最终批准。

## 5. 本轮对标后的产品原则补强

对每项 TCP 诊断能力，必须拆成四层：
1. **事实提取**：优先复用 TShark/Wireshark 经过验证的 dissector 和 analysis 字段；
2. **会话聚合**：按双向会话、时间、方向归并证据，不能只做全局计数；
3. **运维解释**：用简单语言表达观察、可能原因、置信边界和下一步；
4. **证据回溯**：每条判断都能定位原始帧/时间/过滤条件，并说明单点抓包的局限。

不允许：
- 把重传数直接等同于链路丢包；
- 把 Expert Info 或某个 TCP analysis 标记当作根因；
- 只展示一个全局统计数字而没有会话、方向和原始帧上下文；
- 用协议字段数量代替运维任务完成度；
- 未经同一 PCAP 对照就宣称优于 Wireshark 或 PcapAnalyzer。

## 6. 下一步工作（仍属于 MARKET-01，不转移任务）

1. 继续审查 PcapAnalyzer 的 detector 实现、测试覆盖和 UI 数据模型，逐项记录“其已解决 / NetParse 已解决 / 尚有差距”。
2. 用同一公开授权 TCP PCAP 建立 Wireshark/TShark、PcapAnalyzer、NetParse 三方对照任务，重点验证会话排序、异常定位和证据回溯。
3. 对照 NetParse 当前 decoder/API/CLI 与真实用户任务，确定最小整合点；如果现有能力已足够，就优先改善工作流而非新增解析代码。
4. 扩大独立用户案例，特别是大型 PCAP、重传/延迟、连接中断、窗口受限和多观测点诊断；单一案例不得直接升为 A 级需求。
5. 许可证和隐私审查先于依赖引入；PcapAnalyzer 自身许可与其调用的 Wireshark/TShark 许可边界必须分别判断。

## 7. 证据来源与可复核链接

- PcapAnalyzer analysis engine: https://github.com/sebaandrada-cell/PcapAnalyzer/blob/main/backend/app/analysis/engine.py
- PcapAnalyzer TShark adapter: https://github.com/sebaandrada-cell/PcapAnalyzer/blob/main/backend/app/tshark.py
- PcapAnalyzer tests: https://github.com/sebaandrada-cell/PcapAnalyzer/tree/main/backend/tests
- New user report: https://github.com/XionDot/privatiser-engine/issues/5
- Existing initial market evidence: ../market_signal_evidence_2026-11-30.md

---
本文件只记录本轮核验事实和下一步研究任务。未执行的测试、未验证的用户需求、未批准的依赖均保持明确标记，不得在后续摘要中升级为已完成。
