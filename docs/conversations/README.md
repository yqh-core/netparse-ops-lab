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

## 整理过的会话纪要（非原始逐字稿）
- [2026-12-13 B3-2 缺失时间戳下 RTP 未观察诊断修正交接](2026-12-13_B3-2_缺失时间戳下RTP未观察诊断修正交接.md)：PR #134 修正 event-order 基准不一致、正反回归与精确门禁，以及下一步 MediaLeg timestamp completeness。

- [2026-12-13 B3-2 RTP 方向诊断纠偏与开源社区研究交接](2026-12-13_B3-2_RTP方向诊断纠偏与开源社区研究交接.md)：PR #126 修正/双门禁验收、PR #130 社区研究、完整架构边界和 B3-2 后续执行顺序。

- [2026-12-10 通信运维项目规划复核与 PR 精确验收](2026-12-10_通信运维项目规划复核与PR精确验收.md)：记录 PR #36 strict TShark oracle 失败字段、PR #37 文档同步、新版工具版本来源纠偏及下一会话执行顺序。
- 本纪要追加了 2026-12-10 官方排障工作流补充研究：采集点/双向镜像优先、SDP 与 RTP tuple 关联、CANCEL 200 与 REGISTER 2xx 语义、RTCP 证据边界。

- [2026-12-10 D1-B 成熟工具语义对照与 Decoder Adapter ADR](2026-12-10_D1-B成熟工具语义对照与Adapter选型ADR.md)：记录 PR #36 合并、PR #37 旧 base 重建、工具版本/许可核验、D1-B/C 当前状态和唯一接续顺序。

- [2026-12-17 文件选择控件键盘可访问性修复与 02B.7 接续](2026-12-17_UX-file-input-keyboard-accessibility.md)：记录 file input display:none 可访问性缺陷、低风险修复、回归测试、CI 状态和 02B.7 后续门禁。

- [2026-12-17 UX-02B 筛选恢复与窄屏布局接续](2026-12-17_UX02B_筛选恢复与窄屏布局接续纪要.md)：记录 PR #265 keyboard accessibility merge 与 PR #266 双亲整合、最新 head CI 和 02B.7 P0 接续。
