# TCP 工具市场问题与竞品源码审计（2026-11-30）

> 范围：只研究 NetParse Ops Lab 的 TCP/PCAP 分析能力。结论是下一步工程候选，不是预设功能清单。生产解析引擎尚未选定。

## 1. 本轮结论

目前最值得投入的不是继续增加 TCP 字段，而是：
1. 大文件与高包速率下的可用性；
2. TCP 重组边界正确性（FIN/RST、乱序、缺口、重传、重叠、连接代际）；
3. 从会话异常到原始帧的快速回溯；
4. 诊断结论区分抓包事实、解析推断和需要设备/主机/第二观测点确认的根因。

## 2. 新增真实案例/工程风险

| ID | 来源 | 报告内容 | 可证明的风险 | 证据边界 |
|---|---|---|---|---|
| TCP-MS-008 | [PcapPlusPlus #1979](https://github.com/seladb/PcapPlusPlus/issues/1979) | 现场 FTP 传输 355 次中 14 次提取数据不足；FIN 提前出现，之后仍有数据帧；双接口 TAP 抓包 | 重组必须正确处理乱序 FIN 与后续数据 | 真实组件用户案例；不能推断 NetParse 一定有相同缺陷 |
| TCP-MS-009 | [PcapPlusPlus #1781](https://github.com/seladb/PcapPlusPlus/issues/1781) | 使用者建议减少 TCP 重组内存分配/复制以改善高流量性能 | 重组复制和内存分配是实际优化点 | 未提供统一基准，仅作性能线索 |
| TCP-MS-010 | [GoPacket #1106](https://github.com/google/gopacket/issues/1106) | 250k–550k TCP packets/s、0.7–2Gbps，运行 12 小时后对象数量与内存持续增长 | 长时间高包速率需要状态回收、内存上限和压力测试 | 单一实现使用者报告，不代表普遍市场规模 |
| TCP-MS-011 | [GoPacket #444](https://github.com/google/gopacket/issues/444) | 533MB FTP 文件重组后内存约 78MB→877MB；第二次约 1.66GB | 大流重组峰值内存必须验收 | 历史 issue，必须用当前版本复测 |
| TCP-MS-012 | [GoPacket #112](https://github.com/google/gopacket/issues/112) | HTTP chunked response 后续 chunk 未继续从 TCP assembler 传给 HTTP assembler | TCP 字节流与应用层 framing 必须分层验收 | 历史 issue，作为边界测试线索 |

这些工程案例补强了已有大型 PCAP 手工分析、间歇性 TCP/TLS 卡顿和连接中途 FIN 等线索，但样本不足以代表整个市场。Issue 数量不作为需求规模指标。

## 2.1 GitHub 原始 Issue 与维护者回复复核（2026-11-30）

对表中 PcapPlusPlus / GoPacket 案例重新读取了 issue 正文和可见评论，补充如下：

- **PcapPlusPlus #1979**：用户在 355 次 FTP 传输中有 14 次重组数据不足；使用 PcapPlusPlus v25.05、Linux/Yocto、libpcap 和双接口 TAP。用户观察到 FIN 帧在序列空间位置上属于末尾，却在抓包到达顺序上早于后续数据帧。维护者回复确认当前 TcpReassembly 不支持 FIN/RST 后继续到达的数据，并指出 FIN 后立即清理流状态是现有设计，若等待一段时间再清理并不简单。该案例是明确的重组边界问题，不代表 NetParse 已有相同缺陷。
- **PcapPlusPlus #1781**：用户希望避免重组过程中的额外内存复制。维护者解释 libpcap 拥有原始 packet buffer，回调处理后不能假设该内存仍有效；重组又必须保留乱序数据，因此复制与 buffer ownership/lifetime 有关，不能只删掉 memcpy。POC 必须同时测量复制成本和缓冲区生命周期安全。
- **GoPacket #1106**：用户报告 250k–550k TCP packets/s、0.7–2Gbps，运行 12 小时后内存持续增长；使用者已尝试每分钟 FlushCloseOlderThan、sync.Pool、减少解码层和外部缓存，仍观察到大量 Stream / connection 对象长期存活。评论进一步提到 GC STW 会影响收包速率。该案例适合转化成长时状态回收与内存压力测试，不应直接作为 NetParse 的性能目标。
- **GoPacket #444**：历史 FTP 重组报告 533MB 文件导致进程内存从约 78MB 增至 877MB，第二次传输后约 1.66GB。年代较久，不能代表当前 GoPacket 版本，保留为历史回归线索。
- **GoPacket #112**：HTTP chunked response 的后续 chunk 未继续交给 HTTP assembler，提醒 TCP 字节流重组与 HTTP framing 是两个独立层次。当前 POC 只验 TCP 字节流，不借机扩展 HTTP parser。

这些报告是工程用户问题和风险案例，不等于 NetParse 已经出现同类 bug。必须将其转化为 deterministic PCAP、当前版本对照和内存/资源验收。

## 3. 竞品与成熟组件源码审查

| 项目 | 已核验实现 | 成熟能力 | 对 NetParse 的启示 | 约束 |
|---|---|---|---|---|
| Wireshark/TShark | 官方 TCP Analysis、Expert Info、Follow Stream 和 TShark 字段输出 | 深度 dissector、重传/重复 ACK/RTT/窗口分析、过滤和原始帧定位 | 作为解析语义 oracle；不重写 dissector | GPL 许可/分发边界审查；Expert Info 是调查线索，不是根因 |
| PcapAnalyzer | 已读 engine.py、tshark.py、detectors/__init__.py、tests/test_analyze.py | 单次 `tshark -T ek` 行式 JSON 流；`-e` 限定字段；单遍累计会话状态；模块化检测器；合成 PCAP 测试 | “成熟解析器 + 流式统计 + 规则 + 可读报告”可行 | README/SPEC 性能目标不是独立实测；测试夹具主要为合成数据；自托管依赖外部 TShark |
| Arkime | 官方文档/README：Session 索引、时间线搜索、会话详情、PCAP/CSV 导出、API | 大规模索引检索与从 Session 回到原始 PCAP | 借鉴先筛会话再下钻报文的信息架构 | OpenSearch/Elasticsearch 多节点栈偏重，不照搬 |
| PcapPlusPlus | 已读 TcpReassembly.cpp/.h 和 TcpReassemblyTests.cpp；测试含 sanity、retransmission、missing data | C++ TCP 双向流重组 callback | 候选重组对照实现 | #1979 暴露 FIN 到达顺序边界；#1781 提醒复制成本 |
| GoPacket | 已读 reassembly/tcpassembly.go；Assembler 有 StreamFactory/StreamPool、缓冲页阈值和并行 assembler | Go TCP stream reassembly | 候选重组/性能对照 | 源码注释承认 page cache 随负载增长且不收缩；#1106/#444 提醒长时内存风险 |

### PcapAnalyzer 代码级观察
- `backend/app/tshark.py` 通过 subprocess 启动 TShark，以 `-T ek` 输出行式 JSON，只抽取引擎需要字段，避免 PyShark XML/JSON 额外开销。
- `backend/app/analysis/engine.py` 流式消费 packet records，累计每条 conversation 的 packets/bytes、方向、retransmissions、spurious retransmissions、zero-window、SYN/SYNACK、duplicate ACK、out-of-order、lost segment、RTT 等状态。
- `backend/app/detectors/__init__.py` 将检测器拆成独立模块，统一输入状态、输出 Issue。
- `backend/tests/test_analyze.py` 覆盖非法/空文件、gzip 解压上限、状态上限、summary、协议分布、conversations 和 time series。
- README 将产品标为 beta，并要求真实抓包先脱敏；功能数量与 SPEC 性能目标不能代替我们自己的实测。

## 4. NetParse 当前实现盘点

| 模块 | 当前事实 | 限制/待验证 |
|---|---|---|
| `netparse/pcap.py` | `read_capture(data)` 将 PCAP/PCAPNG 解析为完整 `list[CapturePacket]`；`read_capture_file` 先 `Path.read_bytes()` | 整文件和 packet 对象同时驻留内存，非流式 |
| `netparse/service.py` | `MAX_CAPTURE_BYTES=100 MiB`、`MAX_PACKETS=100,000`；完整读取后构建完整 decoded packet list，再分析 sessions | 100 MiB/10万包是明确原型上限；内存对象会继续叠加 |
| `netparse/sessions.py` | 双端点 flow 分组、连接代际拆分，分析握手/ACK/窗口/重传 | 需真实长连接、四元组重用、FIN/RST 异常顺序验证 |
| `netparse/stream.py` | TCP 双向序列空间重组阶段一；处理缺口、重叠、乱序、序列号回绕 | 现有测试覆盖基本边界；尚未证明 FIN 早到后续数据、超长流、内存压力与异常关闭已覆盖 |
| `netparse/triage.py` | 代码仍有旧场景目录 | 现有实现不等于市场验证后的优先级；不继续增加规则数量 |
| `netparse/engines/tshark.py` | `tshark -T pdml` + `subprocess.run` 收集完整 stdout，再 XML parse | 仅用于差分，不是生产流式后端 |
| `netparse/api.py` | 上传 API 按 `MAX_CAPTURE_BYTES+1` 读取请求内容；支持多点/批量接口 | 上传路径仍整文件缓冲 |

**关键判断：** 当前差距不是缺少一个 TCP Option 字段，而是处理管线规模边界和 TCP 流状态边界尚未用足够真实语料验证。

## 5. 问题—工具—缺口矩阵

| 问题 | 成熟工具能力 | NetParse 当前能力 | 可验证缺口 | 优先级 |
|---|---|---|---|---|
| 大 PCAP 手工定位异常慢（MS-001/MS-005） | TShark 过滤/字段流；Arkime 索引 session；PcapAnalyzer 单遍统计 | 100 MiB/100k packets 上限，整文件/整包列表处理 | 超上限处理、流式统计、进度/取消、会话排序和帧回溯 | P0 候选，需基准 |
| TCP 重组遇到 FIN/数据乱序（TCP-MS-008） | PcapPlusPlus/GoPacket 重组引擎和测试 | 自研阶段一重组；未见该现场序列回归 | 构造可复现 PCAP，验证 FIN 早到后续 payload 与缺口证据 | P0 正确性门槛 |
| 长时间高包速率内存增长（TCP-MS-010/011） | GoPacket 提供缓存阈值；PcapPlusPlus 有内存复制优化讨论 | 整批内存模型，未见规模压力基准 | peak RSS、流状态回收、缓存上限、长时 soak test | P1 性能门槛 |
| 异常连接回到原始报文（MS-001/MS-007） | Wireshark Expert Info/Follow Stream；Arkime drill-down/export | findings、frame indices、session/stream evidence | 每条 finding 是否可定位帧、方向、时间窗、过滤表达式 | P1 UX 门槛 |
| 应用层 framing 与 TCP stream 区分（TCP-MS-012） | Wireshark/Zeek/TShark 有成熟 dissector | stream bytes 与协议字段分层；HTTP/1.1 framing 未实现 | 不自行造 HTTP parser；评估成熟 dissector adapter | P2，暂不做 |

## 6. 下一步唯一工程候选：TCP-SCALE-POC-01

当前证据不支持直接选择 PcapPlusPlus、GoPacket 或 TShark 作为生产引擎。先做小型可复现实验。

1. 固定工具版本：本项目 TShark 4.6.6；记录 PcapPlusPlus/GoPacket 精确 release/commit。
2. 构建 deterministic PCAP：短/长 TCP 流、双向流、乱序、重传、缺口、FIN/RST 边界、四元组重用；10/100/500 MiB 三档。
3. 比较当前 Python path 与 TShark `-T ek` streaming；PcapPlusPlus/GoPacket 只用于针对性重组正确性/性能对照。
4. 记录 wall time、packets/s、peak RSS、CPU、会话数、重传/乱序/缺口/FIN 事实、帧号和差异。
5. 验证取消、超时、内存上限、部分失败后的资源回收。
6. 独立审查许可证和部署边界；不复制 Wireshark dissector，不捆绑 GPL TShark。

### POC 通过条件
- 100 MiB 以上文件能被实验管线处理；peak RSS 不随文件大小线性保留完整 packet 对象，否则给出清晰上限和退化行为。
- 与 TShark 4.6.6 在共同字段/会话口径下对拍；差异分类到具体帧和原因，不以计数相同代替语义正确。
- FIN 早到、后续 payload、乱序、重传、缺口、序列号回绕有固定回归。
- finding 可回溯原始帧/方向/时间；不能定位的线索不得显示为已证实根因。
- 性能、正确性、许可证、部署和维护成本全部记录后，才提交生产引擎 ADR。

## 7. 本轮不做
- 不新增 TCP 场景，不扩大 Option 字段清单。
- 不将 GitHub stars、issue 数量、README detector 数量当作市场规模。
- 不照搬 PcapAnalyzer/Arkime 全部功能。
- 不复制 GPL 代码或捆绑 GPL 二进制。
- 不宣称 99 passed / 1 skipped 代表大 PCAP 或现场重组验收。

## 8. 版本/源码锚点
- PcapAnalyzer: <https://github.com/sebaandrada-cell/PcapAnalyzer>
  - engine.py blob `c887dac2b36f5b0ba6c63c8ea79e09409177d001`
  - tshark.py blob `8e3f188b5675ac2b4f3aa87a83db0667e84851f8`
  - detectors/__init__.py blob `dc9646861d76bc2d2d449541a1f6c8aeed87146d`
  - tests/test_analyze.py blob `06f395e57c676c2f86fd35e60e9ed91aae61fff0`
- PcapPlusPlus: <https://github.com/seladb/PcapPlusPlus>; TcpReassemblyTests.cpp blob `86e89610037d3c26678d315a1252c265286ac238`; issues #1979/#1781.
- GoPacket: <https://github.com/google/gopacket>; tcpassembly.go blob `e9a376170127c7db170d3a6d0f2ee84fb1ba6f4c`; issues #1106/#444/#112.
- Arkime: <https://arkime.com/index>; <https://github.com/arkime/arkime>.
- NetParse: service.py `6f30c4c726c174a2bdf25dfdfb80938aa34f7e51`; pcap.py `1376fbec00d79c69a03d7f7f7d9f5e62d9c8918a`; stream.py `71cad8c9b94e4d98523fb2e4dda0ee6d71ed8db4`; sessions.py `ac1b3bfa48c82de48e296d86472c14f4f564dec7`; engines/tshark.py `bd6e5730f4c6ee59428693190a3a4af0970cfe2a`; tests/test_stream_reassembly.py `3bcb69692b0c40c32cbb22e7104da05a2334e2b8`.


## 9. 竞品重组生命周期二次核验（2026-11-30）

复核 PcapPlusPlus 当前 master 的 `Packet++/header/TcpReassembly.h`（<https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h>）后，补充一个不能只看旧 issue 的实现细节：

- TCP 重组器在乱序数据到达时会先在内部排队；若缺失数据直到对向新报文或连接结束仍未到达，会在回调数据中注明缺失字节数。
- 连接被 FIN/RST 关闭后，连接信息不会立即删除；源码解释延迟清理是为了在 FIN 到达后还能检测迟到报文。
- 配置暴露 `closedConnectionDelay`、`maxNumToClean` 和 `maxOutOfOrderFragments`，分别控制关闭连接保留时间、单次清理批量和每条流保留的乱序片段数。

这与 PcapPlusPlus #1979 的 v25.05 使用者报告并不矛盾：issue 记录的是当时版本/配置下 FIN 后续数据的实际失败；当前 master 头文件体现了后续设计提供的连接延迟清理与乱序缓存控制。不能把当前 master 的文档反向套到历史 v25.05，也不能仅凭头文件声明就宣称实现所有 FIN 交错均无缺陷。后续必须锁定精确 release/commit，读实现与测试并用确定性 PCAP 复核。

GoPacket #1106 的使用者报告称长时间运行 12 小时后，`reassembly.Stream` 与连接对象分别累积到约 5600 万和 5790 万个 in-use object。它不是通用性能基准，但足以说明一次性吞吐测试不能替代长时状态生命周期/回收测试。

**对 NetParse 的可执行启示**：FIN/RST 状态不能简单收到关闭标志就立即释放；要测试迟到数据、对向新数据触发缺口关闭、连接四元组复用、超时清理、每流乱序缓存上限和全局活动流上限。资源策略必须与重组语义一起验收，不能为降低 RSS 牺牲证据正确性。


## 10. 重组资源默认值的反向审查（2026-12-01）

本次不仅核对竞品“有没有缓冲上限”，还读了默认值，避免把可配置项误认为默认安全策略。

### PcapPlusPlus current master
- `TcpReassemblyConfiguration` 默认 `closedConnectionDelay=5s`、`maxNumToClean=30`；
- **`maxOutOfOrderFragments=0` 的含义是乱序 fragments 无限期保留**，直到配对方向报文出现或配置/逻辑触发处理；不能把“存在此参数”说成“默认已限流”；
- `TcpReassembly.cpp` 读取配置，按 purge frequency 自动调用 cleanup，关闭状态排队清理，说明关闭状态延迟保留和周期回收是两个独立机制。

来源：<https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h>；<https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/src/TcpReassembly.cpp>

### GoPacket current master
- `tcpassembly.Assembler` 具备 per-connection 与 global buffered-page limits；超限时有明确的 flush/degrade 行为；
- **默认 `MaxBufferedPagesPerConnection=0`、`MaxBufferedPagesTotal=0` 表示 unlimited**；
- 官方注释指出默认配置若不定期调用 Flush 方法，可能造成持续增长的内存占用；
- `FlushOlderThan`/关闭操作同时承担推进乱序数据和回收长期无活动连接的职责，流对象回调数据在后续调用中会复用，消费者必须在回调后自行复制需要长期保留的字节。

来源：<https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go>

### 对 NetParse 的选择性借鉴
1. 不把“默认 unlimited”直接复制到产品；必须确定 per-flow / global / total bytes 三类上限。
2. 先确保序列语义和 FIN/RST 迟到包正确，再设计超限行为；超限时应该产生可解释的 incomplete/gap 证据，不应悄悄丢弃。
3. 分开验收 closed-state retention、idle timeout、buffer quota、cleanup batch 和 flush behavior。
4. 对回调/缓冲区 ownership 明确生命周期，避免为省复制引入 use-after-free 或数据被重用。
5. 用多流不均衡负载、单流极端乱序、长时 idle 流和 FIN 后迟到包四种组合压力测试。

这些是竞品当前源码的实现事实和配置默认值，不代表 NetParse 已有相同故障；也不意味着必须引入其代码或依赖。


## 11. TCP 诊断与 payload reassembly 的产品模式分离（2026-12-01）

### Wireshark 的明确用户级开关
Wireshark 用户指南把 TCP analysis 与更高层协议的 TCP reassembly 区分开：
- `Allow subdissector to reassemble TCP streams` 默认开启，用于将连续 TCP 段交给 HTTP/TLS 等上层 dissector；
- `Reassemble out-of-order segments` 默认关闭；需要乱序重组时，用户必须显式开启；
- 指南明确指出，如果用户只关心 TCP sequence number analysis，可关闭上层 TCP reassembly 来减少内存和处理开销；代价是上层 HTTP/TLS PDU 可能无法完整解析。

来源：<https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html>

### GoPacket：资源策略属于调用方合同
- Assembler 默认 `MaxBufferedPagesPerConnection=0` 与 `MaxBufferedPagesTotal=0`，表示 unlimited；
- 源码注释明确提示，若不定期调用 Flush*，默认配置可能导致内存持续增长；
- `FlushOlderThan` 会冲刷旧的乱序数据并关闭/回收长期不活跃连接；官方 HTTP assembly example 每分钟执行一次，窗口设为两分钟前。

来源：<https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go>；<https://github.com/google/gopacket/blob/master/examples/httpassembly/main.go>

### PcapPlusPlus：关闭流延迟清理 + 单次清理批量 + 乱序上限
当前配置说明：关闭连接信息默认延迟保留 5 秒，单次 cleanup 默认最多清理 30 个；`maxOutOfOrderFragments=0` 表示每条流的乱序 fragments 无限保留。实现中自动清理周期和连接关闭延迟是两个独立控制点。

来源：<https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h>；<https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/src/TcpReassembly.cpp>

### 对 NetParse 的产品/架构启示
1. **诊断模式与字节流模式应分离评估**。多数运维任务只需 TCP flags、SEQ/ACK、window、SACK、RTT、重传、gap、RST/FIN、时间线和证据帧；并不一定要把所有 payload 保存在内存中。
2. **重组能力应按需开启**。完整 byte-stream reconstruction 更适合用户明确要检查应用数据、请求边界或 payload overlap 时使用；应显示这是更高资源级别的工作。
3. **资源限制不能只用 packet count**。需至少分别设定 per-flow buffered bytes / out-of-order fragments、global buffered bytes、active flows、closed-flow retention / idle timeout 和 cleanup batch；任何 limit hit 都必须产生 incomplete/truncated finding 与 packet range，而不是静默丢失数据。
4. **离线 PCAP 与实时 capture 生命周期不同**：离线 EOF 应显式 final flush；实时流量才需要 periodic expiry / grace retention。不要把一套 timeout defaults 不加区分地套到两种模式。
5. **先测量再设默认值**：用多流不均衡、单流极端乱序、长时间 idle、FIN/RST 后迟到数据、同四元组重用和 buffer overflow 样本，测量 RSS/cleanup latency/证据丢失情况，然后冻结默认值。

注意：当前 NetParse 的 `analyze_sessions()` 仍会执行双向 stream analysis；以上是经竞品对标得到的下一项架构候选，不表示诊断/重组分离已经在产品中实现。需先盘点所有 API/UI consumer 对 `stream_analysis` 的依赖，再做最小兼容改造。


## 11. TCP 诊断与 payload reassembly 的产品模式分离（2026-12-01）

### Wireshark 的明确用户级开关
Wireshark 用户指南把 TCP analysis 与更高层协议的 TCP reassembly 区分开：
- `Allow subdissector to reassemble TCP streams` 默认开启，用于将连续 TCP 段交给 HTTP/TLS 等上层 dissector；
- `Reassemble out-of-order segments` 默认关闭；需要乱序重组时，用户必须显式开启；
- 指南明确指出，如果用户只关心 TCP sequence number analysis，可关闭上层 TCP reassembly 来减少内存和处理开销；代价是上层 HTTP/TLS PDU 可能无法完整解析。

来源：<https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html>

### GoPacket：资源策略属于调用方合同
- Assembler 默认 `MaxBufferedPagesPerConnection=0` 与 `MaxBufferedPagesTotal=0`，表示 unlimited；
- 源码注释明确提示，若不定期调用 Flush*，默认配置可能导致内存持续增长；
- `FlushOlderThan` 会冲刷旧的乱序数据并关闭/回收长期不活跃连接；官方 HTTP assembly example 每分钟执行一次，窗口设为两分钟前。

来源：<https://github.com/google/gopacket/blob/master/tcpassembly/assembly.go>；<https://github.com/google/gopacket/blob/master/examples/httpassembly/main.go>

### PcapPlusPlus：关闭流延迟清理 + 单次清理批量 + 乱序上限
当前配置说明：关闭连接信息默认延迟保留 5 秒，单次 cleanup 默认最多清理 30 个；`maxOutOfOrderFragments=0` 表示每条流的乱序 fragments 无限保留。实现中自动清理周期和连接关闭延迟是两个独立控制点。

来源：<https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/header/TcpReassembly.h>；<https://github.com/seladb/PcapPlusPlus/blob/master/Packet%2B%2B/src/TcpReassembly.cpp>

### 对 NetParse 的产品/架构启示
1. **诊断模式与字节流模式应分离评估**。多数运维任务只需 TCP flags、SEQ/ACK、window、SACK、RTT、重传、gap、RST/FIN、时间线和证据帧；并不一定要把所有 payload 保存在内存中。
2. **重组能力应按需开启**。完整 byte-stream reconstruction 更适合用户明确要检查应用数据、请求边界或 payload overlap 时使用；应显示这是更高资源级别的工作。
3. **资源限制不能只用 packet count**。需至少分别设定 per-flow buffered bytes / out-of-order fragments、global buffered bytes、active flows、closed-flow retention / idle timeout 和 cleanup batch；任何 limit hit 都必须产生 incomplete/truncated finding 与 packet range，而不是静默丢失数据。
4. **离线 PCAP 与实时 capture 生命周期不同**：离线 EOF 应显式 final flush；实时流量才需要 periodic expiry / grace retention。不要把一套 timeout defaults 不加区分地套到两种模式。
5. **先测量再设默认值**：用多流不均衡、单流极端乱序、长时间 idle、FIN/RST 后迟到数据、同四元组重用和 buffer overflow 样本，测量 RSS/cleanup latency/证据丢失情况，然后冻结默认值。

注意：当前 NetParse 的 `analyze_sessions()` 仍会执行双向 stream analysis；以上是经竞品对标得到的下一项架构候选，不表示诊断/重组分离已经在产品中实现。需先盘点所有 API/UI consumer 对 `stream_analysis` 的依赖，再做最小兼容改造。



### Current NetParse consumers inventory (2026-12-01; source-verified)

A repository-wide source inventory was performed before proposing a stream-reassembly default change:

| Layer | Current path | Verified dependency |
|---|---|---|
| Core service | `work/NetParse-Ops-Lab/netparse/service.py::analyze_capture` | Calls `analyze_sessions(parsed)` with the current default; returns `sessions` directly in the report. |
| REST single capture | `netparse/api.py::POST /api/analyze` | Wraps `analyze_capture(...)` in JSONResponse; no stream-specific transformation. |
| REST batch | `netparse/api.py::POST /api/analyze-batch` | Calls `analyze_capture_batch`; complete per-capture reports remain in the response. Cross-point observation summaries preserve findings/counters and do not create an alternate stream-analysis API. |
| Sample endpoint | `netparse/api.py::GET /api/sample` | Returns the standard service report, including the current session shape. |
| CLI | `netparse/cli.py analyze` | Calls `analyze_capture`, then serializes the same JSON report. |
| Browser UI | `web/index.html::renderSessions / renderStreamPanel` | Calls `renderStreamPanel(session)`; reads `session.stream_analysis.directions`, including `gaps`, `reassembled`, `coverage_ratio`, `payload_bytes_received`, `unique_bytes`, `retransmitted_bytes`, `overlaps`, and `stream_preview_hex`. |

### Compatibility decision

- Current stream reconstruction is not an internal-only optimization: it is in the public response shape and is rendered in the default UI.
- **Do not change the current default to diagnosis-only** as a side effect of a memory optimization.
- A safe future design should introduce an explicit request-level mode (for example, keep current `full` mode as default and allow an opt-in `diagnostics_only` mode), and return a machine-readable status such as `stream_analysis.status = "not_requested"` rather than silently omitting a field. Exact naming and UI wording require a small UX pass.
- Update REST form/query and CLI flag together. Batch mode must support per-batch or per-file mode consistently. Browser UI should make the resource/coverage trade-off visible before the user starts analysis.
- Tests required before rollout: existing default API/CLI/web sample contract unchanged; diagnostics-only mode contains all TCP finding/event and packet evidence but no retained stream byte buffers; no `stream_preview_hex` or reconstructed chunks; incomplete/disabled reason explicit; multi-point correlation unchanged; bounded-memory benchmark confirms the difference.
- Since `analyze_capture()` also returns all decoded packets, `frame_hex` and `payload_hex` previews remain another memory cost even in diagnosis-only mode. The future mode must audit packet preview retention as well; switching off stream reassembly alone may not solve the 500 MiB full-materialization failure.


## 12. NetParse diagnostics-only opt-in 与惰性 ingestion 试点（2026-12-01）

当前 mainline 在 PR #5 后仍是 full reconstruction 默认。功能分支 `feat/tcp-diagnostics-only-opt-in-2026-12-01` 增加了两个有边界的试点：

1. `tcp_mode=diagnostics_only`：保留 TCP fields/session/findings/ACK/SACK/window/counters；不调用 stream reassembly，不保存 ParsedPacket.payload_bytes，frame hex preview 上限 256 bytes；`stream_analysis.status=not_requested`。
2. `iter_capture(data)`：逐记录 yield classic PCAP / PCAPNG，兼容的 `read_capture(data)` 仍返回旧 list。service 改为逐条消费、decode 后释放 CapturePacket.data，避免在完整解析结果旁再保留第二份全部 CapturePacket frame 列表。

**不应该作出的结论**：
- 这不是完整 file streaming：REST/CLI 仍把上传读取为 bytes；service 仍需保留 ParsedPacket/FieldNode、session evidence 和 packet report。
- 这不解决 500 MiB 情况：当前 service/API 单文件 limit 仍为 100 MiB，未扩大；此前 500 MiB MemoryError 实测仍是架构边界。
- diagnostics-only 不提供 stream gap byte ranges、overlap byte accounting 或 reassembled chunks；界面明确显示 not requested。
- full mode 保持默认，不能未经性能、兼容和用户体验验收直接切换。

PR/CI 通过前，以上只能称为实现分支，不得宣布生产通过。


## 13. NetParse PR #7 implementation checkpoint (2026-12-01)

The product-mode split is now implemented on main:
- `full` remains default and keeps the existing payload byte comparison/reassembly contract.
- `diagnostics_only` uses sequence interval geometry from SEQ + payload length + frame/time/flags; it preserves internal gaps, out-of-order arrivals and overlap ranges without retaining/comparing payload content.
- Overlap is explicitly `TCP_STREAM_OVERLAP_UNVERIFIED`; identical/conflicting overlap, retransmitted byte counts, stream hashes, previews and reconstructed chunks are unavailable in this mode.
- PCAP/PCAPNG `iter_capture()` avoids the second raw-frame list, but upload input bytes and ParsedPacket/FieldNode/report objects remain materialized.

PR #7 merge: `a73e2991e4c64b6347a08ba35cbd4543a10ea80f`. Head CI: Python 3.10–3.13 each 158 passed / 2 skipped; TShark Golden value/position/frame diff 0; project-state/JSON/plaintext guard passed. Merge-commit CI is separately pending at the time of this note.

**Important correction to the original market hypothesis:** Wireshark's independent TCP sequence-analysis/reassembly switches support a mode split, but NetParse's lightweight mode is not equivalent to disabling all analysis. It preserves sequence geometry. The next memory question is no longer just “reassembly on/off”; it is bounded interval complexity, per-flow/global metadata retention, full input buffering, packet/field materialization and report serialization.
