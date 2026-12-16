# 2026-12-17 · 通信运维工具交互体验信号复核

## 1. 本轮选择的用户问题

当前 UI 已有采集质量前置、四项核心摘要、逐 Dialog 渐进披露和 Finding 筛选范围提示。源码审查仍发现两个易形成操作死角的空状态：报文列表被搜索/协议筛选过滤为空时，没有就地恢复动作；通信 Finding 筛选无结果时，提示没有区分“当前筛选无匹配”和“完整抓包分析没有诊断线索”。此外，窄屏 CSS 在 680px 以下仍将报文搜索输入与协议选择器并排，360px 手机宽度缺少专门布局。

这些是基于当前源码和公开上游交互问题的可复核工程观察，不是用户访谈，也不推断真实用户发生频率。

## 2. 上游工具与社区信号

| 上游来源 | 已核验信号 | 本项目吸收方式 | 范围边界 |
|---|---|---|---|
| HOMER issue #1094 | Smart Search 的 Method 多选值为空时，前后端对空数组处理不一致，出现 400 | 空筛选结果要说明当前过滤范围，能一键清除；前后端筛选语义应一致 | 不把这个 issue 当作 NetParse 同样存在的 API bug |
| HOMER issue #906 | resize / DevTools 开合后 widget 布局变成单列，窗口恢复时不能恢复原布局 | 360px 窄屏与窗口宽度变化列入独立 UX 回归 | 本轮只增加静态窄屏布局约束，未宣称完成真实浏览器 resize 矩阵 |
| HOMER issue #943 | 告警希望通过 deep-link 保留搜索条件和时间范围 | 本项目保留当前 Dialog/观察点/帧证据上下文；清除筛选应是显式动作 | 不引入 HOMER 服务或外部 Dashboard |
| Arkime issue #4083 | Sessions 页面提出键盘行导航、打开/关闭详情、分页和快捷键帮助 | 本轮恢复按钮使用原生 button；后续需补键盘与焦点实测 | 不照搬完整快捷键系统 |
| sngrep 1.10.1（2026-12-16） | 发布说明覆盖 gzip PCAP 兼容、键绑定计数、Call Flow 缓冲区安全与输入长度校验 | 将操作可达性和输入健壮性并列为质量要求 | gzip PCAP 单独作为后续输入兼容候选，不在本轮顺手扩展 |
| Arkime 6.9.3（2026-12-10） | 更新包含 PCAP 长度/计数与资源生命周期修复，并恢复 SPI 字段渐进加载 | 维持大数据渐进展示，禁止无界展开字段与长列表 | 不建设分布式索引平台 |
| VoIPmonitor Sniffer 2026.11.0（2026-11-06） | 文档增强采集器连接状态与 RTCP 证据，并对呼叫建立前 RTP 做阶段区分 | 首屏先解释采集范围，不能将阶段外 RTP 统计误读成体验结论 | 不把 QoS/MOS 或 sensor 部署能力伪装成本地 Preview 能力 |

### 来源

- HOMER #1094: https://github.com/sipcapture/homer/issues/1094
- HOMER #906: https://github.com/sipcapture/homer/issues/906
- HOMER #943: https://github.com/sipcapture/homer/issues/943
- Arkime #4083: https://github.com/arkime/arkime/issues/4083
- sngrep 1.10.1: https://github.com/irontec/sngrep/releases/tag/v1.10.1
- Arkime changelog: https://github.com/arkime/arkime/blob/main/CHANGELOG
- VoIPmonitor Sniffer changelog: https://www.voipmonitor.org/changelog-sniffer

公开 issue 和 release 只代表定性案例与上游版本行为，不是市场份额、故障频率、客户调研样本或 NetParse 竞争优势的统计证明。

## 3. 实施决策

1. 报文空列表区分“当前抓包没有可展示报文”和“当前搜索/协议筛选没有匹配”；无匹配时提供清除搜索词与协议筛选的按钮。
2. 通信 Finding 空列表区分“全部线索为空”和“指定诊断类型无匹配”；后一种提供恢复全部诊断线索的按钮。信令时间线仍独立显示，不能被 Finding filter 隐藏。
3. 420px 及以下视口把搜索与协议筛选纵向排列，并让分页、文件行与面板标题可换行，覆盖常见 360px 手机宽度。
4. 原生 button 保持键盘可达；中英文文案一致。

## 4. 严格不变更的语义

本轮不改 parser、TCP 序列/窗口/MSS 判断、SIP/SDP/RTP 关联、Dialog/Fork 身份、Finding 触发/置信度/严重程度、trust runtime、EvidenceRef、capture/Section/interface scope、API/JSON export 或知识库规则。UNKNOWN / NOT_ASSESSED 不会被转换为故障状态。无论筛选如何变化，业务时间线与底层报文数据都没有被删除。

## 5. 验收与下一步

- 静态 UI 回归覆盖中英文空状态、一键复位回调与 420px CSS 规则。
- PR exact-head Parser CI 和 Project Integrity 必须全部成功；若 browser-level viewport / keyboard matrix 尚未执行，应明确记录为未完成。
- 当前唯一工程 P0 仍为 02B.7：日志/traceback/provider-record/report-export 隐私、集成 Finding/Evidence/UI cardinality 和资源上限、全路径 unknown/ambiguity parity 与完整 DoD。
- 02B.7 关闭后，按 docs/91 对 21 条规则执行 KB-A0～A4：先核 trigger 与 tests，去重并补反例，再优化普通运维文案，最后按证据门槛调整成熟度；不得因为合成回归就标记 field-confirmed。
- 后续 UX 优先级：完成窄屏/resize/键盘/焦点/返回上下文的真实浏览器回归，再做完整 UX-02 业务结果页；最后做常见问题向导和交接报告。

**产品成熟度声明：** v0.3.1 local Preview、非生产；当前 KB 21 条（13 active / 8 planned），active 仍为 synthetic regression only；field-confirmed=0、production-verified=0。此份 UI 改动不改变这些状态。
