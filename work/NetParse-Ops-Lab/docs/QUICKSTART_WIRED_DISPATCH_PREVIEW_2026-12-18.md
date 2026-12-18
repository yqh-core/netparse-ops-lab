# 有线调度通信运维工具 · 本机 Preview 快速上手

更新：2026-12-18。适用：Windows 10/11、Python 3.10+、Git、Edge/Chrome。无需 WSL，无需先安装 TShark。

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
   - SIP 呼叫组/信令时间线：INVITE、临时响应、最终响应、ACK、CANCEL、BYE 和 fork/Dialog 分支。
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
- RTP 可见性中断评估若显示“未评估 / not_assessed”或“证据不足”，不得解释为网络丢包或终端静音。可信策略、采集连续性和时钟输入尚未全部生产化。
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
