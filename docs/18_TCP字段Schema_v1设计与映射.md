# TCP 字段 Schema v1.0.0：设计、实现与状态记录

工作包：NP-M1-01  
Schema：1.0.0  
状态：已在活动工作树实现；M1 尚未验收。

## 为什么冻结字段身份

字段 ID 必须独立于界面展示名称。英文标签、中文翻译、说明文本和 UI 布局可以迭代，但 API 消费者、报告导出、Golden 断言和未来解析引擎适配不能因文案变化而失去字段身份。

v1 约定 ID 为 `tcp.` 命名空间下的小写点分隔名称。ID 表示字段类型，不表示唯一一次出现。多个 SACK block 使用同一个 left/right 类型 ID，通过字段数组顺序和绝对帧 byte offset 区分；多次重复的 Option envelope 字段按同一规则区分。

## 字段类别边界

| category | 含义 | 示例 |
|---|---|---|
| wire | TCP 固定头直接编码 | sequence number、window、flags |
| wire_decoded | Option 字节承载的语义字段 | MSS、Window Scale、Timestamp |
| raw / raw_authenticator | 字节保留但不做语义/认证判定 | unknown Option、MD5 digest、TCP-AO MAC |
| registry | IANA 注册状态元数据 | Assigned / Reserved / Experimental |
| padding | 被保留但不解释为协议值的字节 | EOL 后 bytes、AccECN remainder |
| derived | 从帧/协议字段计算 | header length、payload length、checksum result |
| session_derived | 依赖连接协商与上下文 | effective receive window |

`raw_hex` 保留真实捕获字节；`raw_value` 与 `value` 不应被合并解释。会话/派生值不能伪装成线上出现过的 wire 字段。

## 实现路径

- `netparse/field_schema.py`：Schema version、54 个 field type descriptors 和 layer/name → stable ID mapping。
- `netparse/protocols/common.py`：通过 `add_field` 创建的 TCP 字段由中央映射分配 ID；注册字段添加 `schema_version`。
- `netparse/models.py`：FieldNode 输出新增可选 `schema_version`，非 TCP 字段保持 null。
- `netparse/sessions.py`：协商后的 Effective Window 使用 `tcp.session.effective_window`，并明确标为 session-derived。
- `netparse/service.py`：单抓包和多点报告均输出顶层 `field_schema_version: 1.0.0`。
- `docs/TCP_FIELD_SCHEMA_V1.json`：运行时 schema 的 machine-readable mirror。测试要求两者完全一致。

## 验证

本地活动工作树（Python 3.13.5）：

- pytest：**93 passed / 1 skipped**；skip 为未安装 TShark 时的 live TShark invocation。
- compileall：通过。
- TShark 4.6.6 Golden：10 frames；value mismatch 0、byte-position mismatch 0、frame mismatch 0；22 个 engine-only coverage fields。
- API TestClient 验证报告输出 `field_schema_version`，并验证 TCP fields 各自带有 `schema_version`。
- pip check 仍报告共享环境 MoviePy 2.2.1 要求 Pillow less than 12、环境 Pillow 12.3.0 的既有冲突；未更改无关依赖。

## 仍未完成

- IANA 所有 Kind × Length 组合的穷举合法/非法/截断测试。
- 扩展 Golden 与获得授权的真实语料。
- TShark 实时对拍及 Python 3.10–3.13 clean environment matrix。
- GitHub Actions bootstrap 仍是 BLOCKED_NO_STEPS_OR_LOGS；本次不得宣称 CI 通过。
- M1 仍 IN_PROGRESS；此 Schema v1.0.0 是完成的子交付，不等于 M1 完成。

## 规范与注册表复核

- IANA TCP Parameter 页面本次阅读显示最近更新日为 2026-04-24，并列出 assigned Option Kind 与 Reserved 区间。后续发布必须刷新动态注册表。
- RFC 9768 §3.2.3 / Table 5：AccECN 长度 11/8/5/2 分别承载 3/2/1/0 个 24-bit counters；其他长度解析可容纳的完整 3 字节计数器，剩余部分作为 padding；AccECN Option 不得出现在初始 SYN。
- RFC 7413 §4.1.1 给出 6–18 的偶数长度 Cookie；已验证勘误 EID 4239 将 §4.2.1 的 nil-cookie 请求 Length 更正为 2。Length 2 因此是明确的空 Cookie request 特例，不代表普通 Cookie 长度范围。

外部来源：
- IANA TCP Parameters: https://www.iana.org/assignments/tcp-parameters
- RFC 9768: https://www.rfc-editor.org/rfc/rfc9768.html
- RFC 7413: https://www.rfc-editor.org/rfc/rfc7413.html
- Verified Erratum 4239: https://www.rfc-editor.org/errata/eid4239
