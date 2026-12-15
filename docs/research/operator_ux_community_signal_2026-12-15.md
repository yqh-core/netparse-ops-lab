# 通信数通运维工具 UX 社区信号复核 · 2026-12-15

**用途：** 为 NetParse 的用户体验和交互回归提供可追溯的开源用户案例。  
**范围：** sngrep、HOMER、Arkime。  
**证据等级：** 具体 issue / 官方 release / 官方产品文档的定性样本；不是用户调研问卷，不用于推算市场份额、功能需求普及率或故障频率。

## 1. 用户反馈与产品改进信号

| 上游来源 | 状态/日期 | 反馈内容 | 对 NetParse 的启示 |
|---|---|---|---|
| sngrep #435 · Theme/readability | Open；创建 2023-05-16，最后更新 2023-05-18 | 用户指出终端 cyan 配色难以阅读，询问主题设置 | 状态/颜色不能只满足开发者偏好；需有足够对比度、不能仅靠颜色编码，后续可评估主题/高对比模式 |
| sngrep v1.10.0 release | 发布 2026-11-25 | 加入 negotiated codec 列、各面板鼠标支持、Media Inspector、SIP-free RTP inspection 和 color themes | 呼叫清单应暴露关键媒体信息；鼠标和主题可提升交互可达性；媒体检查应能独立于 SIP 信令探索 |
| HOMER #1094 · empty Method multi-select | Closed；创建并关闭于 2026-10-27 | Smart Search 的 Method 多选为空时发送 `method: []`，后端返回 400 Invalid request body | 空筛选值要在 UI/API 边界一致处理；必填条件、可选条件、空数组必须有明确语义和提示 |
| HOMER #906 · dashboard resize | Closed；创建并关闭于 2026-08-02 | 调整浏览器窗口或打开/关闭 DevTools 后，widget 布局变成单列，恢复窗口宽度后仍无法复原 | 响应式不能只测首次加载；要覆盖窄屏、宽屏、resize 和布局恢复 |
| HOMER #943 · alert deep-link | Closed；创建并关闭于 2026-08-14 | 用户希望告警保留触发时的查询条件和时间范围，一键回到对应 dashboard/search | Finding/报告的证据入口应尽量直达原帧/原 scope，并保留过滤和时间上下文，而不是让运维重新搜索 |
| Arkime #4083 · keyboard navigation | Open；创建 2026-06-30 | 提议会话行导航、打开/关闭详情、常用动作和可搜索快捷键帮助 | 长列表、证据浏览和展开/收起应支持键盘；快捷键说明必须可发现且避开输入框焦点 |
| Arkime #4082 · visual query builder | Open；创建 2026-06-30 | 提议字段/操作符/值的点选查询、AND/OR/NOT 分组，并保持与查询文本的无损往返 | 面向普通运维可以逐步提供结构化筛选；但完整查询 AST 可视化设计器范围很大，不适合作为当前 UX-01 |

## 2. 已核对来源

- sngrep issue #435：<https://github.com/irontec/sngrep/issues/435>
- sngrep v1.10.0：<https://github.com/irontec/sngrep/releases/tag/v1.10.0>
- HOMER issue #1094：<https://github.com/sipcapture/homer/issues/1094>
- HOMER issue #906：<https://github.com/sipcapture/homer/issues/906>
- HOMER issue #943：<https://github.com/sipcapture/homer/issues/943>
- Arkime issue #4083：<https://github.com/arkime/arkime/issues/4083>
- Arkime issue #4082：<https://github.com/arkime/arkime/issues/4082>
- Arkime Sessions workflow：<https://arkime.com/>

本次核验的 issue 状态以 2026-12-15 获取的 GitHub 数据为准。个别问题已经关闭，表示上游仓库将对应事项关闭，不代表所有部署版本都没有同类体验问题。

## 3. 对 NetParse 的具体回归/实施要求

### UX-01 当前切片

- 实验选项保持默认关闭，原输入 ID、默认值和事件逻辑不变。
- 必须测试普通单点默认路径无需配置实验选项。
- 结果首屏抓包质量前置，避免先看到“健康数字”再看到捕获限制。
- 通信统计只显示核心四项，其他计数通过原生 `details/summary` 展开；确保键盘可展开。
- 使用双语文案；状态不只靠颜色区分。

### UX-02 后续切片

- Finding 证据按钮直达对应帧、capture、section、interface 和时间基准。
- 从专家字段过滤回到业务摘要时保持当前 Dialog/观察点上下文。
- 多观察点/批量筛选输入必须覆盖空值、无匹配、歧义、无效组合和窗口变化。
- 测试 360px 窄屏、常规桌面宽度、浏览器 resize 和 DevTools 开合前后；不能只测固定 viewport。

### 暂不纳入

- 当前不实现 Arkime 级完整可视化查询语法树编辑器。
- 不复制上游界面或实现代码；NetParse 只吸收用户可理解的交互模式。
- 不将实时采集、分布式存储、HOMER dashboard 服务或生产 VoIP QoS 监控作为 local Preview 的依赖。

## 4. 结论

可重复验证的体验缺陷经常出现在“看得清楚吗、空值如何处理、调整窗口后是否仍可用、从告警能否直达证据、长列表能否键盘操作”这些细节，而不只是缺少某个高级协议解码器。NetParse 当前应优先完成简单清晰的普通运维路径和可靠证据跳转，不追求复杂查询设计器或大平台功能数量。
