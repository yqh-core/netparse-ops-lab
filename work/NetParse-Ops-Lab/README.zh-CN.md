# NetParse Ops Lab｜数通与有线调度通信运维分析工具

**版本：0.3.1 Preview｜集成工作树说明更新 2026-12-18**

> 当前是本机 Preview，不是托管在线服务或生产发行包。请先看[Windows 有线调度 Preview 快速上手指南](docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md)。

NetParse Ops Lab 面向网络与通信运维人员：导入一份或多份 PCAP / PCAPNG，先检查抓包质量与观察范围，再查看 TCP 会话及有线调度 IMS 的 REGISTER、SIP transaction/Dialog/fork、SDP offer/answer、RTP/RTCP、SCTP DATA 重组和 Diameter 事务，所有诊断均可回到原始帧核对。

## 当前集成状态（2026-12-18）

- 当前可试用工作树位于仓库的 work/NetParse-Ops-Lab；它包含已集成的 TCP 与有线调度通信分析代码、Web UI、自动化测试、样例和 Windows 启动脚本。
- 02B.7 隐私/资源/状态一致性工作包已关闭；UX-02A 通话组隐私安全定位已合并；KB-A1 已把 SCTP DATA 重组与 Diameter 消息/事务分离。
- 当前知识目录为 22 条规则（14 active / 8 planned）；active 规则均为 synthetic-regression-only，现场确认 0、生产验证 0。知识规则目录 v1.10.0 增加测试用例追溯和逐条覆盖缺口记录（以最新 main 为准）。
- 历史 releases/v0.3.1 ZIP 不是当前完整集成工作树。首次使用请下载仓库 main ZIP，再按快速指南运行。
- 产品仍是本机 Preview：无多用户认证/权限管理；不得监听 0.0.0.0、暴露公网或上传未授权抓包；不支持的协议扩展必须保留 unknown/unsupported 边界。

## 主要工作流

1. 导入一个或多个 PCAP / PCAPNG 文件。
2. 为每份抓包标注观察点和角色，例如 Client、Server、Firewall、Load Balancer / NAT、Router / Switch 或 SPAN / TAP。
3. 查看报文列表、协议栈以及 TCP 固定报头和 Options 字段。
4. 选择运维场景：建连、丢包/重传、接收窗口/流控、RST、中断、MSS/MTU/PMTUD、时延、连接释放、Keep-Alive/空闲连接、ECN 拥塞信号、多点可见性、畸形报文。
5. 展开某条发现，查看置信度、报文编号、预期 TCP 信令、RFC / IANA 依据、现场排查建议、判断边界和 Wireshark 显示过滤器。
6. 导出 JSON 结果，供后续复核或自动化处理。



## 有线调度 IMS 通信分析（PR #30 已合并，POC 阶段）

已合并的 POC 包含 SIP/SDP/RTP/RTCP/SCTP/Diameter 解码模块、通信报告与基础业务面板。当前代码仍是可验证的 POC，不代表完整 IMS 生命周期、媒体质量或生产级解析已经完成。

当前工作按以下门槛推进：
1. **D1-A 现场对拍：** 授权脱敏现场 PCAP 与固定 TShark 5.0.0 的 protocol/frame/field/value/offset 对照和差异归因。
2. **D1-B 成熟工具语义对照：** sngrep、HOMER、VoIPmonitor、SIPp 的呼叫梯形图、Dialog/分支、媒体腿、RTCP 报告和可重复场景。
3. **D1-C Decoder Adapter ADR：** 评估许可证/分发、Windows/Linux 部署、隐私、资源、超时/取消和回退。生产引擎仍为 NOT_SELECTED。

必须保留的分析边界：
- SIP 响应按 CSeq method、transaction、Dialog 和方向关联；100/180/183/200 不能只看状态码解释；PRACK 只在可靠临时响应条件下要求。
- SDP 每个 revision / m-line / MID 独立分析；RTP 每个 media leg、方向、SSRC、PT 和 tuple 独立统计；RTCP reporter 与 report target 分开。
- UDP 是 datagram；TCP 先做 sequence-space reassembly 再按 SIP Content-Length framing；SCTP 按 Association/TSN/Stream/DATA 语义处理。
- RTP 可见只证明采集点看见媒体包，不证明主机 socket、应用 media engine 或终端播放正常。没有正确关联 RR/XR 时，不推断接收端 loss/jitter/MOS。
- 原始现场 PCAP 含 SIP Digest 和明文 SNMP community；仅在授权本地环境处理，禁止提交公开仓库/CI。

完整路线见根目录 `docs/35_有线调度通信运维全局复核与项目执行基线.md`，核心架构/协议矩阵/知识库见根目录 `docs/26`–`docs/34`。
 
## TCP 共享基础：v0.3.1 Preview

本次迭代在 0.3.0 的 TCP 双向流重组和字段级 Wireshark/TShark 差分基础上，修正序列空间边界、首次到达重叠语义、乱序计数、差分完整性及服务能力声明。多点中途抓包关联进一步收紧：必须有唯一的数据段或 SYN/FIN/RST 序列承载报文重合；只有纯 ACK 重合不会自动合并，并会给出中英文证据不足提示。切换界面语言和载入分析结果时，会保留用户已选择的运维场景。

### 抓包与协议分层

- Classic PCAP：大小端及微秒/纳秒时间戳。
- PCAPNG：Section Header、Interface Description、Enhanced Packet Block、Simple Packet Block 基础读取。
- Link Type：Ethernet、VLAN（含双层）、Linux SLL / SLL2、Raw IP。
- 当前已解析协议层：Ethernet II、VLAN、IPv4、IPv6（含常见扩展头遍历）、ARP、UDP、TCP。
- 对 DNS、DHCP、HTTP、FTP、TLS、SNMP 和 OSPF 等当前尚未完成字段解码的协议，只给出识别线索或明确的待实现标记，不会伪装成已完成解析。

### TCP 字段与选项

- 固定报头：Source Port、Destination Port、Sequence Number、Acknowledgment Number、Data Offset、Reserved、AE、CWR/ECE/URG/ACK/PSH/RST/SYN/FIN、Window、Checksum、Urgent Pointer。
- 所有字段保留原始值、原始 HEX、位宽、帧内 byte offset 和 bit offset；字段行可反向定位 HEX 字节。
- 选项支持 EOL、NOP、MSS、Window Scale、SACK Permitted、SACK Blocks、Timestamps、User Timeout、MD5 Signature 字段提取、TCP-AO 基本字段、MPTCP Subtype、Fast Open Cookie；其他 Option 保留 Kind / Length / 原始 Value。
- Option 字段额外显示 IANA 注册状态。Kind 253/254 标记为实验用途，不应作为一般部署默认选项；保留、未分配及已知不兼容部署会明确提示。
- TCP MD5 / TCP-AO 只展示相关字段，不声称在缺少密钥时完成认证验证。
- Window Effective 是握手上下文派生值；只有双方在 SYN 中协商 Window Scale 后，才对相应方向的非 SYN 报文计算。SYN / SYN-ACK 的 Window 不做缩放。
- MSS 是 TCP Option，不是 MTU / PMTU。MTU / PMTU 不属于 TCP 固定报头字段；当前不会单凭 MSS 猜测路径 MTU。

### 运维场景与诊断

现有诊断覆盖握手是否完整、SYN 重复候选、SYN→SYN/ACK 观察间隔、连接拒绝/主动复位候选、同四元组连接代际复用、Window Scale、MSS、SACK、ECN、Timestamp、Keep-Alive 候选、Zero Window、Window Update、Persist Probe 候选、RST、FIN、重复段候选、符合条件的重复 ACK、快速重传模式候选、序列空间缺口/重叠候选、IP 分片、单向可见和 TCP 格式异常。

每条诊断都尽量提供：

- Severity：Info / Warning / Error。
- Confidence：High / Medium / Low。
- Packet evidence：对应报文编号。
- Expected signaling：规范下预期的信令或字段关系。
- Theory / specification：RFC、IANA 或抓包证据来源。
- Operational checks：现场下一步检查建议。
- Caveats：当前抓包能证明什么、不能证明什么。
- Wireshark display filter：可在 Wireshark 中复核的过滤表达式。

“重传候选”“序列缺口候选”“单点未观察到报文”等不会被直接升级为确定丢包或设备故障结论。

### TCP 流重组（阶段一）

- 每个连接代际按序列空间双向重建：序列号按 32 位串行数规则比较；拿到 SYN 时基准为 ISN+1（SYN 占用一个序列号），拿不到时以首个到达的数据段为偏移 0，并将后来发现的更早序列区间表示为负偏移。
- 重叠字节按抓包到达顺序处理：保留先到内容，后到数据只填补尚未覆盖的区间；内容冲突单独告警，不覆盖先到字节。重传字节按重复交付次数累计。
- 输出包括唯一字节、重复交付字节、相同/冲突重叠字节、缺口总量、覆盖率、连续片段、流前缀 SHA-256 与字节预览；详情列表限量展示时，汇总计数仍按完整结果统计。
- 乱序判定要求迟到段起点低于此前已见序列空间末端，且确实补入新字节；纯重复段不会重复计为乱序。新增 TCP_STREAM_SEQUENCE_AMBIGUOUS，标记恰好相差 2^31 的不可判定序列距离。

### 与 Wireshark / TShark 的字段级差分

- `tools/diff_tshark.py` 对比端口/序列号/确认号、Data Offset、Window、校验和、紧急指针、MSS、Window Scale、SACK、Timestamp，以及标志位掩码与 TCP Option 分段。
- 差异分为三类：值不一致与偏移不一致属于本工具缺陷；表述差异（如十六进制与十进制）不计为缺陷；覆盖差异仅作提示。
- 提供基线文件（TShark 4.6.6 生成），未安装 Wireshark 的环境也能跑；安装了则额外对测实时解析器。现在也会识别基线缺帧/多帧，并递归读取 PDML 嵌套字段。
- 内置样例实测：10 个报文（其中 8 个 TCP），值差异 0、字节偏移差异 0、Option 分段差异 0。

### 单点 / 多点抓包

- 最多一次导入 8 份抓包；每份最大 100 MB，合计最大 200 MB，合并最多 150,000 个报文。
- 每份抓包独立解析、独立保留 packet index 和 session；不把多点 packet count 合并成一份虚构的流。
- 同一四元组出现不同初始 SYN 序列号时，按连接代际拆分，避免把不同 TCP 连接的握手和诊断合并。相同 ISN 的重复 SYN 仍作为 SYN 重传候选。
- 跨点关联优先使用相同端点四元组与发起端 ISN；如果其中一个抓包从会话中途开始，则仅在共同 TCP 段完整指纹形成唯一匹配时才回退关联。多代连接匹配有歧义时不自动合并，并输出警告。
- TCP duplicate ACK 只有在累计 ACK 未倒退、SEQ/ACK/Window 保持不变、无负载且对端仍有未确认序列空间时计数；三个合格重复 ACK 后，才识别快速重传模式候选。
- 比较界面展示共同可见和仅单点可见的 segment fingerprint，支持标注 Client / Server / Firewall / Load Balancer / Network Device / SPAN-TAP 角色。

## 中英文术语原则

页面支持简体中文 / English 切换。协议名称、RFC 字段名、TCP Flags、Option Kind、Wireshark Filter 等保留业界通用英文写法；中文说明使用网络工程常用译法。字段名和数值不是依赖机器翻译生成。参考 `docs/BI_LINGUAL_GLOSSARY.md`。

## 本地运行

要求 Python 3.10+。

Windows PowerShell：

```powershell
.\run_demo.ps1
```

Windows CMD：

```bat
run_demo.bat
```

Linux / macOS：

```bash
./run_demo.sh
```

打开 `http://127.0.0.1:8000`。默认只监听本机，不应直接暴露到公网或不可信网络。

## CLI 与 API

```bash
# 分析单个 PCAP / PCAPNG
python -m netparse analyze samples/tcp_ops_lab.pcap --pretty -o analysis.json

# 查看解析环境能力
python -m netparse check

# 本机安装 TShark 后，导出 PDML 字段/offset 参照
python -m netparse tshark samples/tcp_ops_lab.pcap -o tshark-pdml.json

# 与 Wireshark 的字段级差分（--write-golden 可刷新基线）
python tools/diff_tshark.py samples/tcp_ops_lab.pcap --fail-on-mismatch

# 自动化测试
pytest -q
```

主要 API：

- `GET /api/health`：版本、当前解析器和可选 TShark 可用性。
- `GET /api/sample`：分析内置合成样例。
- `POST /api/analyze`：单个文件分析。
- `POST /api/analyze-batch`：多文件、多观察点分析和流量可见性对照。

上传的抓包仅在服务进程内存中处理，不主动持久化。原型没有身份认证，因此只适合本机或受控开发环境。

## 当前验证

- 自动化测试：当前交付环境 `77 passed, 1 skipped`；唯一跳过项是本机未安装 TShark 的实时对拍，安装后会自动执行。
- API：health、sample、single upload、batch upload 均通过。
- TShark 差分基线回放：10 帧对齐，值差异 0、字节偏移差异 0、帧差异 0；22 项 coverage-only 仅为当前引擎与 TShark 输出字段集合不同，不计作值/偏移错误。
- 浏览器检查：中文/英文切换、场景过滤、诊断详情展开、多观察点对照及角色标签通过。
- 样例 `samples/tcp_ops_lab.pcap` 为确定性合成回归样本，不是真实网络现场抓包。

## 明确未完成 / 限制

- 当前内置解析器是 Python reference decoder，用于字段模型、测试和流程验证，不是最终生产引擎。
- TShark 差分已在真实的 TShark 4.6.6 上跑通，并提供基线供无 Wireshark 环境回放；但基线仍只覆盖内置样例，还需覆盖分片、乱序、畸形报文的更大语料库。
- PcapPlusPlus 与 GoPacket 同题构建和字段差分尚未完成，不能宣称已选定生产解析引擎。
- TCP 流重组为阶段一：覆盖 TCP 序列空间，不包含应用层分帧（无 HTTP 消息边界解码、无 chunked 解码、无 TLS 解密）。
- 尚无 IPv4 / IPv6 fragment reassembly、应用层分帧（HTTP、chunked、TLS）及完整发送端拥塞控制状态机；TCP 序列空间重组仍为阶段一，不能单凭重组缺口断定网络真实丢包。
- 多点相关目前要求相同 IP/端口四元组；中途抓包关联必须有唯一的序列承载段（数据段或 SYN/FIN/RST）精确重合，纯 ACK 重合不足以确认连接身份。不自动推断 NAT / Proxy / Load Balancer 地址改写，抓包时钟也未自动归一化。
- 某个观察点没有捕获到报文，不代表该设备必然丢弃了报文；还需检查 SPAN/TAP、方向、过滤器、snaplen 和抓包丢包计数。
- 主机侧 TSO/GSO/LRO、checksum offload、非对称路由、采集时间窗和捕获截断可能影响分析结论。
- DNS、DHCP、SNMP、OSPF、HTTP、FTP 等应用字段尚未完整解析。

## 主要标准与参考

- [RFC 9293 — Transmission Control Protocol (TCP)](https://www.rfc-editor.org/rfc/rfc9293)
- [RFC 7323 — TCP Extensions for High Performance](https://www.rfc-editor.org/rfc/rfc7323)
- [RFC 2018 — TCP Selective Acknowledgment Options](https://www.rfc-editor.org/rfc/rfc2018)
- [RFC 3168 — The Addition of ECN to IP](https://www.rfc-editor.org/rfc/rfc3168)
- [RFC 9768 — Accurate ECN (AccECN) for TCP](https://www.rfc-editor.org/rfc/rfc9768)
- [IANA TCP Parameters](https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml)
- [Wireshark TCP Display Filter Reference](https://www.wireshark.org/docs/dfref/t/tcp.html)

0.3.1 变更记录见 `docs/RELEASE_NOTES_v0.3.1.md`；0.3.0 变更记录见 `docs/RELEASE_NOTES_v0.3.0.md`，流重组算法与边界见 `docs/STREAM_REASSEMBLY.md`；0.2.2 变更记录见 `docs/RELEASE_NOTES_v0.2.2.md`。详细记录见 `docs/`：`TCP_FIELD_COVERAGE.md`（字段验收）、`OPERATOR_SCENARIOS.md`（运维场景）、`BI_LINGUAL_GLOSSARY.md`（中英文术语）、`ENGINE_SELECTION.md`（引擎选型）和 `IMPLEMENTATION_PLAN.md`（实施状态）。


## 2026-12-10 最新状态增补

PR #36 已合并到 main（e9f7a7ea），精确 HEAD 的 Python 3.10–3.13、TShark 5.0.0 strict synthetic oracle、TCP 10 MiB benchmark 和 Project Integrity 全部通过。现场 PCAP parity 与生产验收仍未完成。D1-B 工具研究见 docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md；D1-C 候选适配器 ADR 见 docs/36_Decoder_Adapter候选评估与集成决策ADR.md。生产 decoder NOT_SELECTED，NetParse LICENSE 仍需 owner 决策。
