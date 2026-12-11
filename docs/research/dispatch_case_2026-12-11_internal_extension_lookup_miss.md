# 有线调度内部互拨案例：被叫号码查询未命中后进入公告分支

**案例日期：** 2026-12-11  
**场景：** 有线调度系统内部分机互拨  
**来源：** 用户提供的原始 PCAP；已在本地按 PCAP/SLL2、IPv4、UDP/TCP、SIP/SDP、RTP、Redis RESP 与 MySQL classic protocol 做逐帧复核  
**证据状态：** `CASE_FRAME_PINNED_MANUAL_PARSE`  
**规则状态：** Research case / DRAFT；未完成 TShark 5.0.0 逐字段 oracle 对照、系统配置核验或正常号码对照，不计入 FIELD_CONFIRMED / PRODUCTION_VERIFIED KB 规则

## 1. 现象

主叫分机呼叫系统内预期被叫分机。用户观察到呼叫没有按预期进入外部中继。抓包显示呼叫进入 IMS/AS 业务处理，随后转入 `user_not_found` 公告资源，并在主叫侧建立公告媒体流；没有观察到发往第三方中继的 INVITE。

本公共记录不保存真实分机号码、IP、域名、Call-ID、MAC、认证字段、用户身份、音频或原始 PCAP。帧号仅作为该份用户提供文件的 1-based 证据索引。

## 2. 采集质量与证据边界

| 项目 | 本文件观察 |
|---|---|
| 文件格式 | classic PCAP（不是 PCAPNG） |
| LinkType | Linux cooked capture v2 / SLL2（276） |
| Snaplen | 262,144 bytes |
| 报文数 | 17,885 |
| 捕获时间窗 | 18.216 秒 |
| SLL2 interface index | 1 与 2；文件中没有 interface name 映射，不能直接命名为主叫口/中继口 |
| 截断 | 0 个 captured length 小于 original length 的记录 |
| 时间戳 | 有 4 处相邻记录时间戳轻微倒退（最大约 6 微秒）：#8362→#8363、#8550→#8551、#9514→#9515、#13790→#13791 |
| VLAN | 当前可解析记录中未观察到 VLAN tag |
| Drop/filter metadata | classic PCAP 未携带 PCAPNG ISB/EPB interface drop counters；本文件没有可核对的 capture-filter 表达式。均为未报告，不等于 0 |
| Direction metadata | SLL2 packet type 有记录，但缺 interface name/角色映射；不能仅凭 interface index 给链路命名 |
| REGISTER | 全文件没有捕获到 SIP REGISTER；本包不能证明终端当时的注册状态或注册是否成功 |
| 183 | 全文件没有观察到 SIP 183；不能据此说流程异常，需结合本次 MRFC 200/P-Early-Media 路径解释 |

上述时间戳回退幅度极小；逐帧时间线以 frame order 为主，毫秒级业务时序仍可用作本次单点观察的参考，但不能冒充跨传感器时钟精度或绝对时钟准确度。

## 3. 呼叫与用户查询证据（1-based frame refs）

| 帧号 | 时间（UTC+8） | 匿名化观察 |
|---:|---|---|
| #4354 | 18:50:56.658 | 主叫终端向 IMS 发出目标为内部号码的 SIP INVITE，携带 SDP；主叫媒体端口为 12014 |
| #4362 | 18:50:56.669 | IMS 将 INVITE 送入内部 S-CSCF 路径 |
| #4364 | 18:50:56.678 | IMS 将被叫目标规范化为内部 identity（匿名记录为 `tel:<normalized-destination>`），继续进入 GroupAS 路径 |
| #4368 | 18:50:56.688 | GroupAS/业务节点继续处理该目标的 INVITE |
| #4379 → #4380 | 18:50:56.708–.709 | Redis `HGET hss:ueImsContext` 查询该匿名 identity，响应为 RESP `$-1`（key 不存在/空值） |
| #4385 → #4386 | 18:50:56.709 | MySQL 查询 `hssdb.tbl_ims_impu` 的 identity；响应包括 11 列定义后以 EOF 结束，没有观察到任何 row packet |
| #4398 → #4399 | 18:50:56.729 | 第二次同条件 IMPU 查询；响应同样只有列定义和 EOF，没有 row packet |
| #4400 → #4401 | 18:50:56.729 | Redis 再次查询同一身份上下文，仍返回 `$-1` |
| #4405 | 18:50:56.738 | IMS/AS 业务链继续处理被叫侧 INVITE |
| #4414 | 18:50:56.819 | GroupAS 向 MRFC 发起公告 INVITE，URI 参数含 `play=user_not_found` 和应用原因参数 `cause=604` |
| #4419 | 18:50:56.829 | MRFC 对公告 INVITE 返回 `200 OK`；有 `P-Early-Media: sendonly`，Reason 含 Q.850 cause 1 / “Unallocated number” 与应用侧 SIP cause 604 |
| #4429 | 18:50:56.889 | 主叫侧收到 `180 Ringing`；它不能证明目标分机终端物理响铃 |
| #4437 / #4447 | 18:50:56.949 / .990 | GroupAS 的公告媒体应答经 IMS 转发至主叫侧，原始主叫 INVITE 收到 `200 OK`；响应 SDP 指向 GroupAS 媒体端口，方向为 `sendonly` |
| #4448 | 18:50:56.996 | 主叫终端对其 INVITE 的最终应答发送 ACK |

**SIP 状态码解释：**

- 本次主叫侧可见 `180`，但没有证明 8001 终端振铃。
- 本次未见 `183`。MRFC 的独立公告 INVITE 在 #4419 返回 `200 OK`，并携带 `P-Early-Media: sendonly` 和 SDP；因此不能把“未出现 183”当作没有早期/公告媒体。
- 主叫侧最终 `200 OK`（#4447）对应的是被叫失败后的公告媒体业务路径，不是 8001 终端成功应答。
- `cause=604` 是该设备/应用信令中的私有业务原因参数，不是标准 SIP 状态码；Q.850 cause 1 的文字为未分配号码提示。它支持当前公告分支判断，但不独立证明错误配置发生在哪张表或哪个网元。

## 4. RTP / RTCP 媒体证据

本次抓包不仅能看到 MRFC 公告 SIP，还能看到公告媒体经 GroupAS 转发到主叫侧：

| 方向（匿名角色） | 帧范围 | 数量 | RTP 观察 |
|---|---:|---:|---|
| MRFC → GroupAS | #4521 至 #13732 | 370 | PT 0 / PCMU，单一 SSRC，序列号 16040–16409 连续 |
| GroupAS → 主叫终端 | #4522 至 #13733 | 370 | 与 MRFC→GroupAS 的 370 个 RTP payload、SSRC 和序列号逐一相同，证明公告 RTP 被转发到本抓包所见的主叫侧媒体端口 |
| 主叫终端 → GroupAS | #4455 至 #13578 | 404 | PT 0 / PCMU；捕获到终端向 AS 发送的 RTP |

这证明的是**公告 RTP 已到达当前抓包可见的主叫侧接口/媒体地址**，不证明终端扬声器实际播放、用户听感正常或完整通话质量良好。主叫→AS 与 AS→主叫的包数不同，不能直接按包数差推导网络丢包。

仅观察到 1 个 RTCP compound packet（#13291，主叫侧发往 GroupAS 的 RTCP 端口），不足以建立持续的 RTCP 丢包、抖动、RTT 或 MOS 趋势。现有证据支持媒体路径存在，但不支持全面媒体质量评级。

## 5. 挂断与呼叫生命周期

- 主叫终端在 #13579（18:51:05.159）发送 BYE。
- 主叫侧在 #13746（18:51:05.219）收到 BYE 对应的 `200 OK`。
- 从首次 INVITE #4354 到 BYE #13579，约 8.5 秒。
- 全文件没有 REGISTER；因此只能还原本次呼叫和媒体/释放，不能还原“注册 → 呼叫 → 挂断”的完整终端生命周期。

## 6. 当前最有证据支持的判断

**已观察事实：**

1. 呼叫已进入 IMS/GroupAS 业务处理，目标被规范化为内部 identity。
2. Redis 用户上下文查询返回 RESP nil。
3. 两次 IMPU 数据库查询返回列定义和 EOF，未观察到匹配记录行。
4. GroupAS 随后向 MRFC 发起 `user_not_found` 公告请求。
5. MRFC 返回包含 Q.850 cause 1 的公告应答；公告 RTP 经 GroupAS 转发到主叫侧。
6. 当前抓包中的 SIP INVITE 均属于主叫/IMS/AS/MRFC 内部业务节点，**没有观察到发往第三方中继的 INVITE**；这只适用于该文件覆盖的接口和观察时间，不代表未采集的中继接口绝对没有流量。

**最有证据支持的路径判断：** 本次呼叫在被叫用户目录查询后进入 `user_not_found` 公告分支，没有进入被叫终端接续或可见的第三方中继发起路径。

**最终配置根因仍未证实：**
- 被叫 IMPU/用户资料实际未开户或未同步；
- 号码规范化、前缀或域转换与开户 identity 不一致；
- Redis 注册上下文缺失/过期，或 DB→Redis 同步异常；
- GroupAS 内部/外部号码分析规则把目标送入错误分支；
- 业务设计本来就要求查询 miss 时播放公告。

Redis nil + MySQL no-row 是当前查询身份未命中的强证据，但要确认“号码应该是什么”和“正确表/域/租户应有什么值”，仍需对照一台健康内部分机及后台配置。该包没有 REGISTER，因此注册状态不能据此下结论。

## 7. 严重度、置信度与完整度

| 维度 | 评级 | 说明 |
|---|---|---|
| Severity | High（有条件） | 如果被叫分机按业务规划应有效，内部调度互拨失败会造成业务影响 |
| Confidence（公告分支） | High | Redis nil、MySQL no-row、MRFC user_not_found、Q.850 cause 1 和转发 RTP 证据相互吻合，且已逐帧定位 |
| Confidence（最终配置根因） | Insufficient | 未核对用户开户/号码规划/租户域配置和健康号码对照 |
| Capture completeness | Partial | 2 个 SLL2 interface index，但无接口名称映射；无 REGISTER；无 drop/filter metadata；时间戳有 4 次微小回退 |
| Media assessment | Announcement path observed; quality not rated | 已有 RTP 转发证据，但仅 1 个 RTCP compound packet，不能计算稳定质量趋势 |

本案例现在可以作为 **FRAME_PINNED / MANUAL_PARSE** 的现场证据案例；由于尚无 TShark 5.0.0 逐字段/偏移对照、设备配置核验与健康号码对照，仍不得晋升为 FIELD_CONFIRMED 或 PRODUCTION_VERIFIED 的根因规则。

## 8. 现场优先检查（最多三项）

1. **核对被叫开户 identity：** 在用户资料/HSS/IMPU 对照完整号码、域、租户、IMPU 类型和 implicit registration set；与一台正常内部分机逐字段比较。期望看到目标 identity 在正确域/租户中存在且可路由。
2. **核对号码规范化和 GroupAS 路由：** 对比终端 Request-URI、IMS 规范化后的 identity、GroupAS 查询键、外线/内线号码分析规则；确认为何当前 identity 触发 user-not-found，而不是内部被叫接续。
3. **单独核对注册与中继观察点：** 另取包含 REGISTER/401/REGISTER/200 的注册抓包或 HSS 注册记录；若仍需证明中继未发起，在实际中继出口/对端观察点同步抓包，不能用本文件单点无 INVITE 代替全路径证明。

## 9. 可复现回归与知识库候选

候选规则：`KB-IMS-ROUTE-USER-LOOKUP-MISS`（DRAFT / Field-evidence-backed case; root cause unconfirmed）

必须覆盖：

- 正常已开户/已注册内部被叫：呼叫送往被叫终端，不进入 user-not-found；
- 已开户但未注册：区分未注册/不可达与未分配号码；
- 不存在的内部号码：按真实业务策略走 user-not-found/拒绝；
- 号码前缀/域映射错误：制造查询 identity 与开户 identity 不一致；
- Redis context 缺失但数据库有记录：区分上下文/缓存问题与未开户；
- 外线号码：仅拨号计划匹配外线时进入中继；
- 只有 AS 侧抓包、未覆盖中继出口：报告“无法判断中继出口是否发起”，而非断言“全网未送中继”。

**规则 OBSERVED**：Frame #4354/#4364 的 INVITE 目标链；#4379/#4380 Redis miss；#4385/#4386 和 #4398/#4399 IMPU 查询无行；#4414 MRFC user_not_found；#4419 MRFC Q.850 cause 1；#4429 180；#4447 200 + announcement SDP；#4521/#4522 及对应 RTP payload 证明媒体转发；#13291 单个 RTCP compound；#13579 BYE。  
**DERIVED**：该呼叫在当前可见业务路径中进入 user-not-found 公告媒体分支。  
**HYPOTHESIS**：开户/号码转换/注册上下文/AS 号码分析的最终配置根因。  
**晋升门槛**：TShark 5.0.0 frame/field/value/offset 对照、健康号码与故障号码对照、配置/开户核验、REGISTER 证据和至少一个采集点明确覆盖中继出口的复核。

## 10. 隐私与复现资料

- 本案例只保留 1-based frame refs、协议类别和匿名化角色。
- 原始 PCAP 不提交 GitHub；真实号码、IP、域名、Call-ID、MAC、认证字段、SNMP community、音频和密钥不提交。
- 若构造公开回归 fixture，必须使用合成号码、地址、Call-ID、SSRC 和媒体负载，不从现场文件直接复制可识别字段。
