# TCP 抓包分析架构模式与本项目取舍（2026-12-01）

## 1. 结论与证据等级

本轮源码/官方文档对标支持一个明确的工程结论：**会话诊断、TCP 序列分析、逐帧字段详情和 payload 重组应是可分层调用的能力，不应默认把每一层全部物化到同一份 JSON 响应。**

这属于架构实现证据（当前按 C 级：成熟工具能力/官方设计，不代表已证明某一功能的市场需求规模）。它与 NetParse 自身 10 MiB 实测相结合后，足以支持一次范围有限的报告架构改进；不能据此推导完整的流式上传、500 MiB 可用性或生产引擎选型。

## 2. 成熟工具对标

| 工具 | 可核验做法 | 对本项目的启发 | 不应误读 |
|---|---|---|---|
| Wireshark | TCP sequence analysis 与较高层协议的 TCP reassembly 有独立开关；关闭 reassembly 可降低内存/处理开销，out-of-order reassembly 另有控制 | 保留 TCP 序列/会话诊断，不强制每次都做字节流/上层重组；界面应显式说明模式差异 | Wireshark 仍是完整分析器；其开关不等于 NetParse 的接口设计或性能保证 |
| Zeek | conn.log 以连接记录表达状态、时长、双向包/字节计数；history 用紧凑标记表达 SYN、数据、FIN/RST、重传、gap、零窗口等事件 | 会话列表/搜索应首先使用紧凑可扫读的状态摘要，详细字段和原始包作为深挖入口 | conn.log 是网络安全监测/脚本事件模型，不是逐包协议字段树 |
| PcapPlusPlus | 重组器公开 closed-connection delay、清理批次和 out-of-order fragment 上限等资源参数；默认值需分别理解，部分缓存上限可为 unlimited | 连接关闭后清理、乱序缓冲、清理批次必须成为可解释的资源策略；不能只设置文件大小限制 | 参数存在不代表所有默认配置都有界；不能把文档 API 当作性能实测 |
| GoPacket | TCP assembler 暴露 per-connection 与 global buffered-page 限制；非正值表示 unlimited，达到阈值时会触发 flush | 需要同时有单流与全局资源上限，并把 flush/eviction 造成的证据不完整显式反馈给分析结果 | 默认 unlimited 不是安全默认；必须由集成方配置 |
| Arkime | 以可检索 session 为主要工作单元，支持时间线、会话筛选、packet details 与导出 | 让运维者先定位连接和异常，再进入具体报文；不要用全量字段树代替会话导航 | Arkime 的部署形态、索引系统和性能数据不能直接移植为本项目结论 |
| Suricata | EVE JSON 以事件/告警及其元数据为主要输出合同 | 结构化报告应按用途输出事件和证据，而不是把解析器内部对象无差别 dump | EVE 不等于通用 PCAP 字段详情 API |

### 原始资料（本轮核对）

- Wireshark User's Guide — TCP Analysis: https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html
- Wireshark User's Guide — TCP Reassembly: https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html
- Zeek conn.log: https://docs.zeek.org/en/current/reference/logs/conn.html
- Zeek connection history implementation: https://github.com/zeek/zeek
- PcapPlusPlus TCP reassembly API: https://pcapplusplus.github.io/docs/api/packet/tcp-reassembly
- PcapPlusPlus source and lifecycle discussions: https://github.com/seladb/PcapPlusPlus
- GoPacket TCP reassembly package: https://pkg.go.dev/github.com/google/gopacket/reassembly
- Arkime session analysis: https://arkime.com/
- Suricata EVE JSON: https://docs.suricata.io/en/latest/output/eve/eve-json-output.html

## 3. NetParse 自身证据与问题定位

主分支 10 MiB 确定性合成 PCAP（8,270 packets / 66 sessions）之前的完整报告基线：

- full：JSON 270,780,298 bytes；peak RSS 1,316,425,728 bytes；
- diagnostics_only：JSON 245,271,658 bytes；peak RSS 1,202,413,568 bytes；
- full 报告中 FieldNode tree JSON 为 202,820,990 bytes，约占 74.90%；diagnostics_only 同样保留这棵字段树，约占 82.69%；
- UI 的 packet list 只需要索引、时间、摘要、协议、端点和 TCP 标志；字段树只在选中一个报文后用于细节面板。

因此，切换 diagnostics_only 只解决 payload/重组的一部分开销，不会解决默认报告把所有报文字段树序列化的问题。当前瓶颈首先是**报告载荷与字段对象保留策略**，不是再增加一个 TCP 分析模式。

## 4. PR #11 的最小改造边界

分支：`perf/tcp-on-demand-packet-details-2026-12-01`；PR #11。

1. 默认 REST 的 `packet_detail_mode=inline` 保留，旧客户端继续得到完整报文字段。
2. UI 上传使用显式 `packet_detail_mode=on_demand`：每条报文返回紧凑摘要，保留原始 PCAP/PCAPNG frame byte offset。
3. 用户选中一条报文时，浏览器从自己仍持有的原始 File 执行 `File.slice(offset, offset + captured_len)`，仅发送该原始帧到 `/api/packet-detail`。
4. 服务端只解码当前这一帧；不保存完整 PCAP，不引入服务端缓存/TTL/跨请求 session，也不要求二次上传整个抓包。
5. Session 诊断、TCP full / diagnostics_only 算法和多点关联仍在首次分析时完成；按需解码需恢复会话推导字段（尤其 Window Scale 的有效窗口值）。
6. classic PCAP、PCAPNG Enhanced Packet Block、Simple Packet Block 均需验证文件内 frame offset 与切片字节完全一致。

### 明确的非目标

- 首次上传当前仍读取为完整 bytes；这不是 file-backed/网络流式上传。
- 解析后 ParsedPacket/session/findings 仍以当前架构在进程内计算；这不是完整 bounded pipeline。
- 不提高 100 MiB 单文件、200 MiB batch 上限。
- 不声称 500 MiB MemoryError 已解决。
- 不改变 full 为默认的字节流重组行为；diagnostics_only 对 payload overlap 仍只能标记 UNVERIFIED。
- 不把当前 10 MiB 合成语料的收益外推为生产数据集或所有主机的性能结论。

## 5. 按需详情模式验收矩阵

- 报文数、会话数、TCP 报文数相同。
- session findings、ACK/SACK 判定、FIN 线索、TCP 模式的 stream findings 相同。
- on_demand 首次响应的所有 packet 字段树为空、原始帧/负载预览为空；FieldNode 树不累积到整份报告。
- 选中帧再次解码后，Field IDs、raw hex、帧预览及会话推导值与 inline 报告的同一帧一致。
- classic PCAP / PCAPNG EPB / SPB 的 offset 切片结果与 parser yield 的 frame bytes 完全相同。
- 输入无效 frame index、超大 frame、非法元数据返回明确 4xx；detail endpoint 仅收单帧且不持久化。
- Python 3.10–3.13 完整 pytest、TShark Golden value/position/frame diff、project-state/JSON/plaintext guard 全绿。
- 10 MiB 同一 SHA、同一 runner 下比较 JSON bytes、FieldNode 数、peak RSS、wall time 与诊断 parity；只有结果回读后才决定是否跑 100 MiB。

## 6. 下一轮资源边界路线（不与本 PR 混做）

完成报告层后再推进真正 file-backed/bounded pipeline，并按如下顺序验证：

1. file-backed input / record iterator：不在服务入口把完整上传文件读入 bytes；多文件 batch 的总字节和并发也需要上限。
2. ParsedPacket 生命周期：session 分析和 packet detail 解耦；明确哪些 packet metadata 必须常驻、哪些可重读。
3. per-flow + global sequence interval/OOO byte/segment/flow caps；超限必须产生可见的 incomplete/evicted 状态和 frame evidence，不可静默丢弃。
4. offline EOF flush 与 live idle timeout / closed-flow grace 分开设计；RST 后迟到包、FIN capture order 和 4-tuple reuse 不能互相污染。
5. TShark child process timeout/cancel/reap、临时文件清理、长时 soak 与并发压力；结果与解析器 license/deployment review 一起进入候选引擎 ADR。

## 7. 可复用于下一种协议的工作方法

1. **真实问题优先**：从论坛/用户现场/Issue/Discussion 提取具体症状、环境、影响和复现材料；保留日期和原链接。
2. **能力核验**：读成熟工具官方文档、源码、测试和版本记录；区分“能识别”“能解码”“能诊断”“能处理大规模”。
3. **证据分层**：A = 两个独立用户案例加工具/代码佐证；B = 一个详实用户案例和独立技术佐证；C = 功能目录、规范或假设，只做研究线索。
4. **找最小集成缺口**：写明成熟工具已完成什么、本项目已有何能力、用户工作流仍断在哪里；优先复用成熟组件，不重写成熟 dissector。
5. **先写 ADR 与验收**：定义数据合同、隐私/授权、资源边界、兼容路径和不可声称的范围；冻结 deterministic PCAP 和 field/finding oracle。
6. **分层测试**：字段正/负/边界、RFC 状态机、会话/连接代际、逐帧 golden、跨工具差异归因、模糊/畸形输入、UI/API 工作流。
7. **同语料基准**：记录输入 SHA、包/流数量、工具/Python/OS/硬件、运行时间、RSS、输出 bytes、parity 和错误；不跨 runner 直接比较。
8. **分段发布和知识归档**：功能分支/PR、CI、实测、兼容决策、CHANGELOG、PROJECT_STATE、路线图和会话纪要同步；未关闭问题保留明确 owner/input/证据条件。
9. **移植到下一协议**：只替换“用户问题、协议语义 oracle、成熟 dissector、确定性样本和场景验证”；证据等级、兼容、资源、测试、CI 和 GitHub 交接方法保持一致。

此方法不是先做“全字段覆盖清单”，而是以可验证的运维任务闭环为交付单位。
