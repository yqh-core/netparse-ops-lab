# 研发工作流与每次会话 GitHub 同步协议

**版本：** 1.0  
**日期：** 2026-12-11  
**适用项目：** yqh-core/netparse-ops-lab

本文件是新会话恢复和项目记忆的强制执行入口。聊天记录只作为讨论来源；GitHub 仓库里的机器状态、架构文档、工作包文档、提交和 Actions 才是长期依据。

## 会话开始

1. 读取 main 最新 HEAD、PROJECT_STATE.json、README.md、docs/README.md、docs/11_长期研发总控台.md、docs/44 架构基线、docs/43 当前路线和最新 dated handoff。
2. 获取当前 open PR、分支、commit 和 Actions；每一个结论都按精确 SHA 核对。
3. 对照当前代码、测试、语料和已存在功能，检查需求是否已经实现，避免重复开发。
4. 有外部信息的工作必须核验官方 release、源码、测试、issue、论坛/运维案例日期；区分需求证据与技术依据。
5. 识别当前唯一主工作包、退出条件、阻塞项和不允许跨越的边界。

## 计划和实施

- 一次只推进一个主工作包；可记录并行阻塞项，但不把它们混成当前任务。
- 先写需求和验收边界，再写测试和代码。优先整合成熟工具，不复制许可证不兼容代码。
- 每个 PR 只处理一个清晰职责；必要时先 characterization tests，再改动实现。
- 保持 API/JSON/Field schema/frame index/Gol den 的兼容要求；重构逐步进行，不做无证据整文件重写。
- 真实 PCAP 必须有授权并在本地/受控环境脱敏；原始身份、认证信息、SNMP community、音频、媒体密钥不得进公开仓库、CI artifact、普通日志或第三方 SaaS。
- 不使用 WSL；不在 Windows NTFS 工作树写入仓库。当前默认采用 GitHub 原生 branch/commit/PR 工作流。

## PR 与验收门禁

1. 所有变更在独立分支，先确认 main base 和预期 SHA。
2. 代码 PR 运行 Python 3.10–3.13、相关 Golden/TShark/成熟工具对照、TCP 资源/基准和 Project Integrity/plaintext guard。
3. 文档 PR 至少运行 Project Integrity/plaintext guard；若仓库 CI 会触发 Parser CI，必须等待必要检查结束并核对精确 HEAD。
4. 不以旧 SHA 的通过结果替代新 SHA 的测试。
5. 全部 required checks 通过后才合并；合并后重新读取 main HEAD、变更文件和 post-merge Actions。
6. 无法读取证据、运行失败或工具不可用时标记 BLOCKED/PARTIAL，明确失败 SHA、run/job 和缺失内容，不写成功结论。

## 每次会话结束必须同步

- 代码、测试、测试语料/manifest、报告、研究结果和决策；
- PROJECT_STATE.json 中当前 milestone/work package、状态、下一项、阻塞项和 Actions evidence；
- README.md 和 docs/README.md 的简洁当前状态与文档入口；
- docs/11_长期研发总控台.md 的活动工作包；
- 一份日期化 conversations handoff，包含 main SHA、分支/PR、commit、Actions、变更文件、未完成项和下一步命令/入口。

同步后必须从 GitHub 回读所有更新文件、commit、PR 和 Actions。只有回读成功才报告“已同步”。如果写入或回读失败，明确报告 PARTIAL/BLOCKED 和精确恢复点。

## 新会话唯一启动短语

用户只需说：

“按 GitHub 的项目计划和工作方法进行推进。”

收到后不让用户重复项目背景，先按上述步骤恢复项目，然后围绕当前唯一主工作包推进。