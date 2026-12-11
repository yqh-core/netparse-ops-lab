# 有线调度内部互拨案例：被叫号码查询未命中后进入公告分支

**案例日期：** 2026-12-11
**场景：** 有线调度系统内部分机互拨
**来源：** 用户提供的 PCAP；本记录只沉淀此前对该包的初步人工分析摘要
**证据状态：** CASE_TRIAGE_NOT_FRAME_PINNED
**规则状态：** Research case / DRAFT；不计入已验证 KB 规则

## 1. 现象

主叫分机 A 呼叫系统内预期被叫分机 B。运维观察到呼叫没有按预期进入外部中继。初步分析显示呼叫已进入 IMS/AS 业务处理，随后转入“用户未找到”公告资源，而不是观察到被叫正常接续。

本公共记录不保存真实分机号码、IP、域名、Call-ID、认证字段、用户身份或原始 PCAP。

## 2. 已报告的抓包观察

以下是此前人工检查该 PCAP 后记录的现象摘要；本次 GitHub 同步没有重新解析原始 PCAP，未保存可复核的逐帧 frame/offset 清单，因此不得将本节表述为已完成机器对拍或生产验证。

1. 呼叫发起方发出 SIP INVITE，目标在业务处理时被规范化为一个 E.164 风格的内部 identity。
2. SIP 请求先经过 IMS 信令路径，再进入 AS/GroupAS 业务处理节点。
3. GroupAS 对用户上下文执行 Redis 查询，响应表现为 key 不存在/无返回值。
4. GroupAS 又对用户身份映射表执行查询，响应没有返回匹配的 subscriber row。
5. 随后 AS 向 MRFC 发起公告资源请求，公告类型为 user_not_found；请求中出现应用自定义的 cause=604。
6. MRFC 公告响应携带 Q.850 cause=1 / Unallocated number 的原因文字，以及 SIP 私有/应用层原因字段。
7. 主叫侧观察到的 180/200 必须按 transaction、CSeq method、Dialog 和媒体腿归属解释。此前报告的最终 200 与公告资源流程有关，不能据此断言目标终端已经应答。
8. 在此前检查的 capture scope 内未观察到发往外部中继的后续 INVITE。此项不能外推为所有中继口/所有采集点都没有流量。

## 3. 初步判断与严格边界

目前最有证据支持的判断：呼叫在被叫身份/用户上下文查询阶段没有命中，AS 选择了 user-not-found 公告路径；至少在当前观察范围内，没有看到继续向外部中继发起呼叫的信令。

尚未证实的最终根因：
- 被叫用户/IMPU 记录未开户或未配置；
- 号码规范化、前缀/域名映射错误，导致查询 identity 与开户数据不一致；
- Redis 用户上下文未建立、过期或与主数据库不同步；
- AS 内部号码分析/路由策略把本应内部接续的号码导入未找到分支；
- 当前业务策略本来就应在用户查询失败时直接播放未分配号码公告。

Redis miss 单独不能证明未开户；单条 SQL 查询无记录也要与正确的租户、域、号码转换和开户表核对。SIP 私有 cause=604 不是标准 SIP 状态码；Q.850 cause 1 的原因文字支持“未分配号码”这一业务提示，但不能仅凭它确定数据库哪一项配置有误。

## 4. 风险、置信度和采集完整度

| 维度 | 当前评级 | 理由 |
|---|---|---|
| Severity | High（业务影响候选） | 若 B 确实应为有效内部分机，则互拨无法完成会影响调度通信 |
| Confidence | Medium（限“查询未命中后进入公告”路径）；Insufficient（限最终配置根因） | 先前抓包摘要包含 Redis/SQL miss 和 MRFC user_not_found；但无逐帧引用、无配置核对 |
| Capture completeness | Partial / Unknown | 需重新核对抓包点是否覆盖 AS、MRFC 与全部中继出口，是否双向、是否有过滤和 drop 元数据 |

本节结论是 preliminary, evidence-limited；不作为设备故障归责，也不标记为 FIELD_CONFIRMED 或 PRODUCTION_VERIFIED。

## 5. 现场建议检查（按优先顺序，最多三项）

1. **核对 B 的开户身份映射：** 在用户资料/HSS/IMPU 对照真实被叫号码、完整 identity、域和业务租户；与一台确认可正常互拨的分机做字段级对照。期望看到正确的 subscriber/IMPU 记录。
2. **核对号码规范化与 AS 号码分析：** 对比终端拨号、AS 收到的 Request-URI/To、规范化结果及开户侧 identity；期望每一阶段都映射到同一个目标用户，不误加/漏加前缀或域。
3. **核对注册上下文和出口观察点：** 检查 REGISTER 最终响应、Contact/Expires、用户上下文建立/刷新与 DB→Redis 同步；同时在确认能覆盖中继出口的采集点确认是否出现 outbound INVITE。不要用单点无包替代出口确认。

## 6. 可复现回归建议

建立脱敏 synthetic scenario，至少覆盖：
- 正常已开户/已注册内部被叫：呼叫转入内部终端，不进入 user-not-found 公告；
- 已开户但未注册：按真实业务策略区分不可达/未注册路由，不强行套用号码未分配；
- 不存在的内部号码：按配置触发 user-not-found 或拒绝策略；
- 号码前缀/域映射错误：制造查询 identity 与开户 identity 不一致；
- Redis context 缺失或过期、数据库有记录：区分缓存/注册上下文故障与开户缺失；
- 预期外线号码：只在拨号计划明确匹配外线时才进入中继路由；
- 中继出口 capture scope 未覆盖：诊断必须输出“无法判断是否送中继”，而不是“未送中继”。

## 7. 建议的知识库候选

KB-IMS-ROUTE-USER-LOOKUP-MISS（DRAFT / Research only）

- 触发前提：同一 SIP call correlation 中出现被叫 identity 规范化、用户目录查询未命中、AS user-not-found 公告动作。
- OBSERVED：SIP INVITE 目标和方向；用户查询 key/SQL identity（必须脱敏）；AS 选择的公告资源请求；公告响应原因。
- DERIVED：该 call path 在 subscriber lookup 后进入 user-not-found branch。
- HYPOTHESIS：开户缺失、号码转换错误、注册上下文未同步、业务策略误分类。
- 禁止结论：单点无中继包不能证明全网没有中继发包；Redis miss 不能单独证明未开户；180 不证明终端物理响铃；200 不能脱离 CSeq method/Dialog 认作被叫接通。
- 晋升门槛：逐帧证据 pin、正常与异常号码对照、负例（外线号码/未注册用户/缓存未命中）、设备侧开户/路由配置核验、TShark 和 SIP ladder 复核。

## 8. 后续补证事项

- 重新分析原始 PCAP，记录 anonymized frame refs、protocol fields、offsets、CSeq/Call-ID relationship（不可记录原始 subscriber identifiers）。
- 核对 capture point、Section/interface、VLAN、direction、filter、snaplen、dropcount 和 timestamp validity。
- 若需要公开回归，只上传从原始证据抽取的 non-sensitive synthetic fixtures；不得上传原始 PCAP、Digest、SNMP community、真实号码、地址、音频或业务凭据。