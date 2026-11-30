# 市场问题与开源工具证据摘录

**研究日期：2026-11-30。** 本文件是一份首轮证据摘录，不是统计意义上的市场调查报告，也不代表下列问题已经完成优先级排序。

## A. 用户真实问题

| ID | 来源与时间 | 用户实际描述 | 对产品的启示 | 证据判断 |
|---|---|---|---|---|
| MS-001 | [Reddit · r/wireshark](https://www.reddit.com/r/wireshark/comments/1sjx2mx/whats_your_fastest_way_to_detect_packet_loss/)，2026-04-13，17 票 | 用户分析大型 PCAP 时，逐个检查重传、RTT、Conversations 仍很慢，想更快确认是否丢包、延迟是否异常、可能原因是什么；回复建议 Expert Info、Conversations 和按流过滤，也提醒不存在适用所有场景的单一方法 | 快速总览、会话排序、异常事件到原始报文的跳转，比继续堆字段更直接 | A-/B：直接用户问题和多条回复，但只有一个主题帖 |
| MS-002 | [GitHub · OPNsense #10697](https://github.com/opnsense/core/issues/10697)，2026-08-10 | 升级后出现间歇性 TCP/TLS 卡顿：频道切换 30–45 秒、网站和管理页面变慢；ICMP 正常。用户同时在 LAN/WAN 两侧抓包，并检查 IDS、流量整形、offload 和状态表 | 多观测点对照、TCP/TLS 会话关联、抓包与设备指标结合；不能只看 ping 或单个 TCP 字段 | B：细节完整的现场报告，公开评论少 |
| MS-003 | [GitHub · OpenWrt 设备问题 #4](https://github.com/UdayKhare09/jcow414-openwrt/issues/4)，2026-11-22 | 同一条光纤下，下载约 200 Mbps、上传只有 0.4–0.8 Mbps；高负载时有 TCP 重传和 ICMP 丢包，空载时 ICMP 正常。作者认为还需要 OLT 侧 DBA/grant 数据 | 诊断要区分空载与负载、上下行和设备/链路侧证据；抓包无法替代设备计数器 | B：近期且量化的现场案例，但属于特定 GPON 场景 |
| MS-004 | [GitHub · Claude Code #67766](https://github.com/anthropics/claude-code/issues/67766)，2026-06-12，9 条评论 | 用户记录 10 次中途断连，抓包显示服务端在数据传输过程中发 FIN；之前没有重传，其他连接仍正常 | 不应把连接中断一概归为丢包；需要按连接、方向和时间关联 FIN/RST 与应用事件 | B：多次重复采样和数据较完整，但属于单一产品环境 |
| MS-005 | [GitHub · large-pcap-analyzer #10](https://github.com/f18m/large-pcap-analyzer/issues/10)，2022-08-05，4 条评论 | 用户有 40 GB PCAP，希望提取 DNS 报文并切出所需片段，正在用 tcpdump 导出再用 awk 处理 | 大文件筛选、分段提取、字段导出和流式处理是长期存在的效率需求 | B-/C+：需求直接，但案例较旧 |
| MS-006 | [GitHub · Weave #3287](https://github.com/weaveworks/weave/issues/3287)，2018-04-26，137 条评论 | Kubernetes 环境中每 50–100 次请求偶发一次约 5 秒 DNS 超时，讨论指向 conntrack/NAT race | 间歇性故障需要把 DNS 事务、连接状态、NAT/主机侧证据结合，不能只解析 DNS 报文 | B：历史案例、讨论丰富，但时间较久 |
| MS-007 | [Reddit · r/networking](https://www.reddit.com/r/networking/comments/h0yemd/how_do_you_diagnose_retransmits_in_a_pcap/)，2020-06-21 | 排查重传时，用户会前后检查 duplicate ACK、RTT、包间隔、Follow Stream 和图表，并通过反向测试与第二观测点确认拥塞链路 | 结果要把异常前后上下文、方向、图表和第二观测点串起来 | B-/C+：真实经验分享，但时间较久 |

## B. 成熟工具和产品已经证明的能力

| 项目 | 已核验能力 | 对我们的价值 | 不能据此推断 |
|---|---|---|---|
| [Wireshark](https://www.wireshark.org/docs/wsug_html/index) | Expert Information 汇总异常提示，并可跳转到相关报文；官方强调提示只是调查起点，不是最终结论 | 复用成熟解码、专家提示、过滤和报文定位 | 不能把每条 Expert Info 直接当作根因 |
| [PcapAnalyzer](https://github.com/sebaandrada-cell/PcapAnalyzer) | README 声称 27 个检测器，覆盖 TCP、DNS、DHCP、ARP、HTTP、TLS、隧道和安全；TShark 独立进程解析；支持会话视图、报告和可选 AI 调查 | 直接对标“现成解析引擎 + 检测规则 + 可读 UI + 证据链”的整合路线 | 246 stars、6 forks、0 open issues（2026-11-30 检索）是 GitHub 关注度信息，不是付费需求或满意度证明 |
| [Zeek](https://zeek.org/) / [Suricata](https://suricata.io/) | 成熟的网络连接事件、应用层协议分析、流处理和告警能力 | 评估复用事件/告警，而不是重写全部协议解析 | 不能在没审查许可、性能和输出适配前直接作为依赖 |
| [Arkime](https://arkime.com/) / [Malcolm](https://github.com/cisagov/Malcolm) | PCAP 搜索、会话查看，以及组合多个分析组件的完整工作流 | 学习大规模 PCAP 检索和工具链整合 | 不代表必须复制其完整部署架构 |
| [PcapPlusPlus](https://github.com/seladb/PcapPlusPlus) / [GoPacket](https://github.com/google/gopacket) | 报文读写、协议结构和流处理基础库 | 仅在具体缺口需要时作为组件候选 | 不因代码库存在就必须选一个作为主引擎 |

### PcapAnalyzer 最新状态核验（2026-11-30）

- GitHub 仓库：Apache-2.0；246 stars、6 forks、0 open issues；最近 push 为 2026-11-28。
- 2026-11-28 合并的 PR #39 明确撤下托管 Beta；公共站点只保留演示，自托管 Docker 版本仍保留。
- README 中“27 detectors”等为项目作者的能力声明；我们已通过 README、检测器目录和测试文件核对其架构。它是值得深审的直接竞品，不是独立用户需求统计样本。
- 项目把 TShark/Wireshark 作为独立程序运行；其 README/NOTICE 提醒 Wireshark/TShark 的 GPL 许可需与自身 Apache-2.0 区分。

## C. 本轮得到的初步结论

1. 多份案例共同指向：用户最耗时的不是缺少某一个 TCP 字段，而是**从大型/复杂抓包中快速找到相关会话、异常时间段和可验证证据**。
2. 真实排障经常需要跨层、跨观测点：TCP、DNS、TLS、NAT、防火墙、设备计数器和应用日志可能共同参与；工具应指出下一步需要补什么数据。
3. 成熟软件已具备大量解析与检测能力。我们的机会首先应从**组件整合、证据关联、结果可读性和操作路径**中寻找，而不是重写全部 dissector。
4. 本轮证据来自不同年份、不同产品和不同场景，数量不足以形成代表性统计。以上只用于提出下一轮核验问题，尚不作为最终功能优先级。

## D. 下一轮必须补的证据

- 扩大近期 Reddit、Wireshark/Q&A 社区和网络运维论坛独立案例，合并重复问题，保留原文链接和时间。
- 深审用户调研登记表中的 60 个 GitHub 候选；重点核验代码、测试、近期开源活动、Issues/Discussions 和许可证，不能只读 README。
- 对 PcapAnalyzer、Arkime、Malcolm、Zeek、Suricata 做同一工作流对照：导入 → 快速发现 → 会话定位 → 证据 → 下一步操作 → 导出。
- 把每个用户问题映射到“现有工具已解决 / 可以组合解决 / 仍存在空白”；只把最后一类以及明显的整合痛点作为候选开发项。
- 依据独立案例重复度、影响、现有方案不足、集成成本和许可/隐私风险排序；先确定一个最小集成切片再开发。

## E. TCP 重组与性能专项证据（2026-11-30 补充）

| ID | 来源 | 用户报告 | 含义 | 证据边界 |
|---|---|---|---|---|
| TCP-MS-008 | [PcapPlusPlus #1979](https://github.com/seladb/PcapPlusPlus/issues/1979) | 355 次现场 FTP 传输中 14 次提取数据不足；FIN 提前到达，之后仍有数据帧；双接口 TAP 采集 | FIN 到达顺序与后续 payload 必须纳入 TCP 重组回归 | 真实组件使用者案例；不是 NetParse 已复现缺陷 |
| TCP-MS-009 | [PcapPlusPlus #1781](https://github.com/seladb/PcapPlusPlus/issues/1781) | 使用者建议减少 TCP 重组内存分配和复制以改善高流量性能 | 需要评估数据复制和内存分配成本 | 未提供统一基准，作为性能线索 |
| TCP-MS-010 | [GoPacket #1106](https://github.com/google/gopacket/issues/1106) | 250k–550k TCP packets/s、0.7–2Gbps，持续 12 小时后对象数与内存持续增长 | 长时间、高包速率需要内存回收和压力测试 | 单一实现用户报告，不等于普遍市场问题 |
| TCP-MS-011 | [GoPacket #444](https://github.com/google/gopacket/issues/444) | 533MB FTP 文件重组后内存约 78MB→877MB；第二次约 1.66GB | 大流重组峰值内存必须纳入验收 | 历史 issue，需当前版本复测 |
| TCP-MS-012 | [GoPacket #112](https://github.com/google/gopacket/issues/112) | HTTP chunked response 后续 chunk 未继续从 TCP assembler 传递到 HTTP assembler | 需要明确 TCP 字节流与应用层 framing 的边界 | 历史 issue，作为边界测试线索 |
