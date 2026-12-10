# 原始对话归档规范

本目录用于存放 NetParse Ops Lab 相关任务的原始聊天导出。docs/06_对话纪要.md 是整理后的阶段摘要，不是逐字稿；docs/10_需求讨论与决策追溯.md 是按主题归纳的需求/决策链。二者均不能代替原始对话。

## 当前状态
- 已知 QwenWork 主线 chatId：mwx50ufucx94gqlh（见 docs/06）。
- 截至 2026-11-29，本次可访问资料中没有该任务系统的原始消息全文导出。
- 因此本目录暂不包含 RAW-CHAT 文件。取得导出后再放入，不伪造或补写逐字内容。

## 文件命名
建议：YYYY-MM-DD_<平台>_<主题>_<chat-or-task-id>.md 或原始导出格式。

## 每份原始记录应附带
- 平台/来源与 chatId/taskId；
- 导出日期和导出工具/格式；
- 原始文件 SHA-256；
- 是否经过脱敏、删节或格式转换；
- 对应的阶段、版本和关联 ADR。

## 归档要求
- 原始导出只做必要的隐私/凭据清理，不重写原文论证。
- 任何整理摘要另存，不覆盖原始导出。
- 账号密码、API Key、Cookie、SSH 私钥、真实用户个人数据和未经授权的现场 PCAP 不得进入仓库。
- 每次重要对话结束后同步更新 docs/06；只有原始导出实际入库后，才能将相应 RAW-CHAT 项标为已归档。


## 已归档的当前会话摘录
- 2026-11-29 GitHub 历史归档完整性任务：见 [2026-11-29_github-archive-completion.md](2026-11-29_github-archive-completion.md)。该文件保存当前会话可见的两条用户原文，不代表历史聊天全部导出。

- 2026-11-30 TCP 工具专项审计与 POC 交接纪要（整理摘要，非原始逐字稿）：见 [2026-11-30_TCP工具专项审计与下一步POC.md](2026-11-30_TCP工具专项审计与下一步POC.md)。

- [2026-12-01 TCP 逐帧 ACK 归因与重组模式复核](2026-12-01_TCP逐帧ACK归因与重组模式复核.md)

- [2026-12-01 TCP 诊断模式与惰性抓包读取推进](2026-12-01_TCP诊断模式与惰性抓包读取推进.md)：记录兼容模式、lazy PCAP/PCAPNG iterator、资源边界、CI 待办与下一 POC。

- [2026-12-01 TCP FIN 文件顺序与序列空间诊断推进](2026-12-01_TCP_FIN文件顺序与序列空间诊断推进.md)

- [2026-12-01 TCP 全量与轻量诊断模式基准推进](2026-12-01_TCP全量与轻量诊断模式基准推进.md)


- [2026-12-02 TCP 服务端分页实施](2026-12-02_TCP_server_side_paging_implementation.md)：P0-B 的 report store、服务端分页 API、UI 改造、边界和验证状态。

- [2026-12-03 TCP resource benchmark and product workflow handoff](2026-12-03_TCP_resource_benchmark_and_product_workflow_handoff.md)：PR #16 exact-head benchmark evidence, competitor resource contracts, next TCP budget implementation and user-facing troubleshooting workflow requirements.
- [2026-12-03 TCP resource benchmark and product workflow handoff](2026-12-03_TCP_resource_benchmark_and_product_workflow_handoff.md)：PR #16 exact-head benchmark evidence, competitor resource contracts, next TCP budget implementation and user-facing troubleshooting workflow requirements.
- [2026-12-10 有线调度 IMS 协议解码 POC 实施与接续](2026-12-10_有线调度IMS协议解码POC实施与接续.md)：记录 PR #23 的 SIP/SDP/RTP/RTCP/SCTP/Diameter 初版、通信业务 UI、隐私边界、CI 状态和 D1–D5 接续顺序。

- [2026-12-10 有线调度需求深化、知识库架构与 PR #23 最新性能门禁复核](2026-12-10_有线调度需求深化与知识库架构及PR23复核.md)

- [2026-12-10 有线调度架构深化与 PR #23 最新 A/B 门禁复核](2026-12-10_有线调度架构深化与PR23最新A-B门禁复核.md)：记录代码实现边界、真实现场证据、状态机/知识库顺序、A/B计量错误归因、统一基准脚本修复提交和最新 exact-head CI 状态。
- [2026-12-10 有线调度 SIP 生命周期状态机与界面证据推进](2026-12-10_有线调度SIP生命周期状态机与界面证据推进.md)：记录 REGISTER 顺序状态、100rel/RSeq/RAck/PRACK、Dialog fork/方向、CANCEL/487、双语时间线证据、性能历史证据和最新 exact-head 接续要求。
