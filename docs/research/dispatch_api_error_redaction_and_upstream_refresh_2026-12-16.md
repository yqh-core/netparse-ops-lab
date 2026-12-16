# 2026-12-16 · API 异常信息脱敏与上游工具近期信号复核

## 1. 本轮产品安全问题

在当前 main `fab32a408965d6d52142c103e2a0eb3baa5d8136` 的 `work/NetParse-Ops-Lab/netparse/api.py` 中复核到多个 API catch-all 分支把异常原文拼入 HTTP 响应：

- `/api/analyze`：`Could not parse capture: {e}`
- `/api/analyze-batch`：`Could not compare captures: {e}`
- `/api/packet-detail`：`Could not decode selected frame: {e}`
- `/api/sample`：直接返回 `str(e)`
- 上传文件 seek 失败的分支也曾把底层异常文本传回客户端。

这不是说当前已证实有某个真实 provider 密钥通过 API 泄露；它是一个可复现的异常信息暴露面：将来如果 TShark、解码器、文件存储或 host provider 的异常含有 secret、内部路径、内部参数或原始标记，API 可能将其直接回传。

## 2. 本轮修复边界

分支：`feat/02b7-api-exception-redaction-2026-12-16`。

- 单文件分析、批量分析、单帧详情和演示样本的 catch-all 异常改为稳定、面向操作员的静态消息，不再附加异常对象文本。
- 上传文件 seek 失败不回传底层异常消息。
- 保留明确输入校验的既有提示；provider 内部异常仍通过既有 fail-closed reason code 表达，不把异常正文加入 Finding。
- 新增 API 回归：以合成 RuntimeError 注入唯一的私密标记，覆盖 `/api/analyze`、`/api/analyze-batch`、`/api/packet-detail` 与 `/api/sample`，断言响应仍给出稳定可读消息且标记不出现。
- 不改变 parser、信任验证、Dialog/SDP 关联、Finding schema、KB、TCP、导出格式或版本号。

这是 API 响应脱敏的一项收敛切片，不等于完整 02B.7 privacy DoD 已关闭；日志、traceback、provider-record 和 report/export 的全路径负例仍须按 docs/88 核验。

## 3. 上游成熟工具近期版本/社区信号

| 上游 | 截至本次复核的最新已核验版本/日期 | 可复用信号 | NetParse 决策 |
|---|---|---|---|
| Wireshark | 5.0.0 · 2026-12-02 | 小屏偏好设置改进、色盲友好主题、主题设计器、对话框帮助 | 把 360px/窄屏与颜色之外的状态语义列为 UI 回归；不照搬复杂偏好系统 |
| sngrep | 1.10.1 · 2026-12-16 | gzip PCAP 兼容修复、按键绑定计数修复、Call Flow 缓冲区安全修复、IPv4 长度验证、RTCP header length 防截断 | 输入健壮性与键盘交互同样重要；gzip 支持作为后续捕获格式候选，先核验本工具 PCAP ingress 与测试范围 |
| HOMER | 11.0.392 · 2026-12-15 | Parquet 跨 writer schema compaction、DuckDB settings WAL 恢复、HEP packet buffer 生命周期修复 | 可靠数据摄取、存储恢复与生命周期比再造 dashboard 更值得关注；不引入 HOMER 服务依赖 |
| Arkime | 6.9.3 · 2026-12-10 | 修复恶意流量高 CPU、PCAP 最后报文/长度丢失、zstd packet truncation、文件句柄泄漏；SPI 字段恢复渐进加载 | 把高基数/恶意输入/资源上限与渐进加载纳入验收；不建设分布式索引集群 |
| VoIPmonitor Sniffer | 2026.11.0 · 2026-11-06 | 可忽略呼叫建立前 RTP、基于响应文本判注册失败、补充 RTCP loss/sequence/reporter 数据、记录 sensor 连接丢失 | 注册和媒体诊断要严格按业务阶段解释；不得把连接前媒体或单个 RTCP 指标直接等同于用户体验结论 |

### 3.1 具体社区反馈

Arkime issue #4083（2026-06-30，Open）提出 Sessions 表的键盘行导航、展开详情、分页和快捷键帮助。这是一个具体需求样本，而不是用户总体需求频率统计。

- Wireshark 5.0.0：<https://www.wireshark.org/news/20261202.html>
- sngrep 1.10.1：<https://github.com/irontec/sngrep/releases/tag/v1.10.1>
- HOMER 11.0.392：<https://github.com/sipcapture/homer/releases/tag/11.0.392>
- Arkime 6.9.3 / changelog：<https://github.com/arkime/arkime/blob/main/CHANGELOG>
- Arkime keyboard navigation issue #4083：<https://github.com/arkime/arkime/issues/4083>
- VoIPmonitor Sniffer 2026.11.0：<https://www.voipmonitor.org/changelog-sniffer>

上述均是官方 release/changelog 或公开 issue 的定性证据，不能推算市场份额、真实故障发生率或 NetParse 的产品领先程度。

## 4. 产品方向调整（不改变当前工程顺序）

1. **当前 P0 仍是 02B.7**：先闭合 API/export/UI/Service privacy 一致性、日志与异常脱敏、资源/cardinality 上限和 unknown/ambiguity parity。
2. 完成 02B.7 后才启动 docs/91 的 21 条 KB 规则审计；不先扩规则数量。
3. UX 后续回归加入窄屏、颜色可访问性、键盘导航、空筛选/无结果提示、渐进加载与返回上下文。
4. gzip PCAP、进一步 RTCP 统计和更多仪表盘功能都只是候选项；只有核对现有实现、授权样本和真实工作流缺口后才建立工作包。
5. 普通运维每条结论仍最多给 1–3 项检查；专家细节按需展开。UNKNOWN、not_assessed 与真正故障必须可视区分。

## 5. 证据成熟度

- 本轮 API 回归使用合成输入，证明异常字符串不会被响应体回显；不证明生产部署的所有日志收集器均完成脱敏。
- 产品仍为 v0.3.1 local Preview / non-production。
- field-confirmed=0；production-verified=0。

## 6. API 异常脱敏的二次审查发现

首轮改动覆盖 Exception catch-all 后，复核 API 源码发现 ValueError 仍被优先捕获并原样返回。不能假定所有 ValueError 都是受控用户输入校验：它也可能来自内部 Service / decoder；JSONDecodeError 可能包含请求内容片段。因此：

- 内部分析层 ValueError 不再原样回传；客户端收到固定的“检查抓包格式、请求选项和分析限制”提示。
- ReportStoreError 作为专用子类单独处理；其仓库定义中的文案为受控容量/报告状态提示，因此保留状态码和提示。
- batch capture-point metadata 的 JSONDecodeError 改成静态说明，避免原始 JSON 文本被拼接进响应。
- packet-detail 的内部 ValueError 改为固定的帧元数据/抓包检查提示。
- 上传文件 seek 意外异常统一固定文案。
- 新增 test_unexpected_value_errors_are_redacted_from_api_responses 对 /api/analyze、/api/analyze-batch、/api/packet-detail、/api/sample 分别注入 secret marker 验证。

**剩余风险边界：** 该改动尚未验证服务端日志/traceback、host provider 的诊断事件、report JSON / 流式导出中是否出现敏感材料；这些仍属于 02B.7 独立 DoD，不因 HTTP body 脱敏而自动关闭。

## 7. Request-JSON echo regression coverage

The first new ValueError regression exposed a test-fixture issue: the batch case had not patched analyze_capture_batch, so the request ran the real batch analyzer and returned 200. The fixture was corrected to patch the exact entry point. A further marker test now submits malformed capture_context, batch capture_points and packet-detail capture_warnings values and asserts that JSON decoding responses do not echo the marker. This closes a test-coverage gap around user-controlled malformed JSON, not a parser or analyzer behavior change.
