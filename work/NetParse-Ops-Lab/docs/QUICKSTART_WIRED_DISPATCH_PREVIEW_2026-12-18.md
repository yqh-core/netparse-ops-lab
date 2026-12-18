# 有线调度通信运维工具 · 本机 Preview 快速上手

更新：2026-12-18。适用：Windows 10/11、Python 3.10+、Git、Edge/Chrome。无需 WSL，无需先安装 TShark。

## 0. 获取当前集成版（推荐下载 ZIP，无需安装 Git）

[下载当前 main 主线源码 ZIP](https://github.com/yqh-core/netparse-ops-lab/archive/refs/heads/main.zip)。下载后解压，在 PowerShell 中进入：

```powershell
Set-Location .\netparse-ops-lab-main\work\NetParse-Ops-Lab
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\run_demo.ps1
```

也可以用 Git 克隆（见下方）。注意：仓库 releases 目录中的 v0.3.1 ZIP 是较早的历史快照，不等同于当前已整合的有线调度工作树；使用最新功能时请下载 main 源码 ZIP 或克隆 main。

## 1. 启动

PowerShell：

```powershell
git clone https://github.com/yqh-core/netparse-ops-lab.git
Set-Location .\netparse-ops-lab\work\NetParse-Ops-Lab
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\run_demo.ps1
```

保持终端运行，在浏览器打开 http://127.0.0.1:8000。健康检查：http://127.0.0.1:8000/api/health。默认只监听本机地址；不要改为 0.0.0.0，也不要暴露到局域网或公网。

## 2. 第一次先熟悉界面

1. 点击“加载演示样本”，确认导入、分析、报文列表、诊断卡片和 JSON 报告流程。
2. 右上角切换中文/English。
3. 先看“抓包质量与证据覆盖”，再看 TCP 会话和“通信业务分析”。
4. 演示样本是确定性合成样本，不代表真实网络故障，也不用于现场规则验收。

## 3. 分析有线调度 SIP/IMS 抓包

1. 选择同一业务、同一时间范围的 PCAP/PCAPNG；尽量覆盖注册、呼叫建立、媒体协商、媒体传输和释放。
2. 多观察点抓包逐份标注名称和角色，例如 Client side、Server side、Firewall、SPAN/TAP。不要把不同业务或不同时间窗的文件混成一个批次。
3. 先保持默认分析选项。高级关联选项标记为 experimental，普通单点分析不需要打开。
4. 点击“开始分析”，在“通信业务分析”面板按顺序检查：
   - REGISTER/注册事务：challenge、认证重发、成功/失败和抓包内未确认状态。
   - SIP 呼叫组/信令时间线：INVITE、临时响应、最终响应、ACK、CANCEL、BYE 和 fork/Dialog 分支。通话较多时，在通话组列表上方使用“定位通话”栏：输入帧号（会命中覆盖该帧的通话组）、SIP 方法（如 INVITE/BYE）或生命周期状态；结果显示匹配/总数/当前显示数，可清除恢复全部。
   - SDP 合同：Offer/Answer、媒体行、有效修订和未能唯一关联的原因。
   - RTP/RTCP：区分由 SDP 确认的 RTP 与未关联的 RTP 候选流；检查 RTCP 报告块和证据帧。
   - SCTP/Diameter：只对已完整解码的消息/数据报展示相应证据。
5. 点击证据帧回到报文详情，核对原始帧、字段和字节范围；结合设备日志、端点日志和采集点计数器复核。
6. 导出 JSON 前检查报告是否完整，并按组织要求保护/脱敏。

## 4. 如何解释结果

- “观察到”表示抓包中存在对应报文/字段，不代表业务端到端成功。
- “候选”不是确认关联；跨观察点候选不自动证明路径、丢包或时延。
- 未观察到某报文，只能说明当前文件没有记录到它；不能直接归因某台设备丢包。
- SDP 媒体合同被观察到，不代表 RTP 到达终端或用户实际听到声音。
- 未关联 RTP 只是结构化 RTP-header 候选；没有 SDP 端点和 Payload Type 关联，不可视为本次通话媒体。
- RTP 可见性中断评估若显示“未评估 / not_assessed”或“证据不足”，不得解释为网络丢包或终端静音。
- 抓包时间戳、方向、Section/interface、snaplen、过滤器、丢包计数不充分时，降低结论强度，不得用近似时间/端口替代严格身份关联。

## 5. 当前能力与限制

- 这是本机 Preview，不是已部署的生产系统；没有多用户认证、权限管理和生产加固。
- 单文件 100 MiB、每批最多 8 个文件、总计 200 MiB；具体资源上限以当前 API 返回为准。
- 不自动校准多观察点时钟，不自动推断 NAT/Proxy/B2BUA 地址改写。
- SIP/TCP、SCTP、SDP、RTP/RTCP 按当前支持子集解码；不支持的扩展必须保留 unknown/不完整状态。
- 不解密 TLS/SRTP/IPsec，不推断 MOS，不根据单点缺包判定网络丢包。
- 知识库 active 规则仍为 synthetic-regression-only；现场确认 0，生产验证 0。

## 6. 隐私

PCAP 可能含 SIP URI、Call-ID、内部 IP、端口、SSRC、账号和业务信息。未经授权不得上传、分享或提交到 GitHub。分享 JSON/截图前先脱敏。只在本机可信环境运行。

## 7. 反馈与问题定位

反馈时尽量提供：工具版本、操作步骤、脱敏后的 JSON、错误提示、是否单点/多点、抓包时间窗和采集角色。不要提供密码、密钥、未经授权的原始抓包。


## 8. 快速定位通话（UX-02A）

在“通信业务分析”面板的通话组列表上方使用“定位通话”搜索栏：

- 输入帧号，例如 `120`，可匹配其帧范围覆盖该帧的通话组。
- 输入 SIP 请求方法，例如 `INVITE`、`BYE`，按方法定位。
- 输入通话状态关键词，例如“释放待确认 / Release pending”，可按当前语言的状态标签筛选。
- 搜索只作用于浏览器当前已返回的分析结果；每个抓包点最多显示 50 个匹配通话组。缩小条件可在较长列表中继续定位。
- 点击“清除筛选”恢复全部通话组；重新分析新抓包时旧筛选会自动清空。
- 搜索不使用 Call-ID、SIP URI、号码或 Dialog tag；需要核对身份时请展开 Dialog，并以抓包证据帧为准。


## 9. 区分承载重组与 Diameter 事务问题（KB-A1）

通信业务分析面板现在把两类 Finding 分开显示：

**承载与重组 / Transport & reassembly**
- 用于 TCP SIP stream 与 SCTP DATA 用户消息重组问题。
- 看到 `SCTP-REASS-001` 时，先确认同一 SCTP association 的双向抓包，再看 TSN、DATA B/E 标志、重复/冲突 chunk，以及是否使用当前版本尚不支持的 I-DATA。
- 单点抓包缺少一个 fragment，不等于网络一定丢包；如果没有 INIT/INIT-ACK，关联上下文可能是中途抓取。

**Diameter**
- 仅在一个完整的 SCTP PPID 46 用户消息重组后分析 Diameter 报文和事务。
- 看到 `SCTP-DIA-001` 时，先查看 Diameter Header / Message-Length / AVP 边界，再核对 Application-ID、Command-Code、Hop-by-Hop、End-to-End、对端方向与 Result-Code。
- Request 未观察到 Answer 可能是 Answer 不在当前时间窗或观测点；不能单凭离线抓包认定 HSS/AS 超时。
- 1000 类 informational 与 redirect 结果不是普通终态失败，不要把它们当成拒绝或超时。

界面筛选“承载与重组”只显示 TCP/SCTP 承载层线索；“Diameter”只显示应用层消息/事务线索。Finding 卡片会显示所属协议层。两类 Finding 都可展开原始证据帧，按各自层级逐步排查；不要跨层借用证据或用时间近似合并事务。
