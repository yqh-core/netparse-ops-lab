# 2026-12-10 D1-B 成熟工具语义对照与 Decoder Adapter ADR

**仓库：** yqh-core/netparse-ops-lab  
**分支基线：** main e9f7a7ea2083ce34fce0d66f36e4f33357e00d02  
**唯一工作包：** DISPATCH-IMS-D1  
**接续触发语：** 按 GitHub 的项目计划和工作方法进行推进。

## 1. 已执行工作

- 合并 PR #36：扩充 SDP 多 m-line 保序和 SIP/SDP 选定字段值/offset 对照；精确 HEAD 的 Python 3.10–3.13、TShark 5.0.0 strict synthetic oracle、TCP 10 MiB benchmark、Project Integrity 全部通过。
- PR #37 因基于旧 main，随 PR #36 合并变成 non-mergeable；未强行合并，已在当前 main 基础上重建文档分支。
- 新增 D1-B 工具语义审计：docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md。
- 新增 D1-C 候选评估 ADR：docs/36_Decoder_Adapter候选评估与集成决策ADR.md，状态 PROPOSED；生产 decoder 仍 NOT_SELECTED。
- 继续带入 docs/35、capture-quality-first 研究、README、研发总控台、PROJECT_STATE 与会话交接。

## 2. 工具核验结论

| 工具 | 已核实版本 | 许可/范围 | 项目定位 |
|---|---|---|---|
| TShark/Wireshark | 5.0.0 固定 oracle | Wireshark 主体 GPLv2，部分组件许可不同 | 测试 oracle；外部 CLI 可选候选 |
| sngrep | 1.10.0 | GPLv3 | SIP ladder、Dialog、轻量媒体交互参考 |
| HOMER | 11.0.367 | AGPLv3；HEP、多节点、DuckLake/Parquet | 仅借鉴多观察点与查询模型 |
| VoIPmonitor Sniffer | 2026.11.0 | GPL-2-or-later；WEB GUI 商业许可 | RTP/RTCP/RTCP-XR 语义和排障参考 |
| SIPp | 3.8.0 | GPLv2-or-later | 可复现场景发生器，不是生产解析依赖 |

HOMER 11.0.390 未核实，不作为已发布版本引用。SIPp GitHub SPDX 元数据为 NOASSERTION，但 LICENSE.txt 明确写明整体 GPLv2-or-later。

## 3. 重要决策边界

- 不直接链接 libwireshark；不复制 sngrep/HOMER/VoIPmonitor 代码；不捆绑第三方二进制。
- TShark 保持固定 oracle；外部 CLI Adapter 只是条件候选，需完成许可、分发、Windows/Linux、超时/取消、内存/吞吐、隐私和回退审查。
- 不选择生产 decoder。NetParse 自身 LICENSE 文件缺失（K5），由仓库 owner 决定，不能擅自代选。
- 不把 vendor 专属端口、阈值或超时写成通用 IMS 规则。

## 4. 尚未完成

- D1-A：授权脱敏现场 PCAP vs 固定 TShark 5.0.0 的 protocol/frame/field/value/offset parity；本轮没有现场原件访问权，未执行。
- D1-B：已完成来源/版本/许可/工作流审计；同一 synthetic corpus 的运行对照仍 OPEN。
- D1-C：ADR 已提交为 PROPOSED；最终适配器决定、许可与部署审批未完成。
- 知识规则仍 12 active synthetic-only；field-confirmed=0、production-verified=0。

## 5. 下一会话执行顺序

1. 核验 main commit e9f7a7e 的 Parser CI / TShark post-merge checks。
2. 在授权受控环境完成 D1-A 现场对拍；原始 PCAP 和认证材料不得提交公开仓库。
3. 完成 D1-B 同语料工具运行对照和差异归因。
4. 评审 ADR-36，完成 D1-C 许可、部署、性能、隐私、timeout/cancel 与 fallback 门禁。
5. 再冻结 D2 CaptureObservation/ProtocolFact/CorrelationEdge 数据合同，进入 D3 最小整合，不重写 communications.py。

不使用 WSL；不上传原始 PCAP/凭据/真实身份/音频；不把 synthetic 验证升级为 field-confirmed。


## 6. D1-A 抓包输入可用性核查

已检索当前会话附件与用户 Library。当前会话没有附件；Library 中唯一检索到的 PCAP 为 `tcp_ops_lab.pcap`，929 字节、10 帧、Ethernet LinkType，模型生成的通用 TCP/443 + UDP/DNS 测试样本，不含 IMS 现场通话流程证据，因此明确标记 NOT_SUITABLE_FOR_DISPATCH_IMS_D1_A。未使用该样本冒充现场抓包，未执行 D1-A。待授权受控环境拿到覆盖 REGISTER、SIP 呼叫、SDP、RTP/RTCP 和释放的脱敏 IMS PCAP 后，再进行固定 TShark 5.0.0 逐协议/帧/字段/值/offset 对拍；原始凭据和 PCAP 不入库。


## 7. 工具版本再核验与 D1-B 运行比较路线（2026-12-10）

本轮进一步核对官方和包管理器来源：
- HOMER 的官方 Build-n-Release workflow #137 将 11.0.369 标记为 published/success（2026-10-25）；因此旧 11.0.367 已过时。11.0.371 是第三方显示的 pre-release channel，不作为稳定版本。
- sngrep v1.10.0 is confirmed as an official GitHub Release, published 2026-11-25 at tag commit `3b5a62b27b1851784a9bd8d358828164f46d1793`; upstream tag LICENSE is GPLv3. Homebrew package metadata separately records the cryptsetup-OpenSSL exception.
- SIPp v3.8.0 官方 GitHub release page：multi-Dialog/server transaction、WebSocket、Lua、NAPTR/SRV、PCAP media play、RTP stats/DTMF。
- VoIPmonitor Sniffer 2026.11.0 官方 changelog：REGISTER 2xx response text、RTP pre-connect filtering、RTCP report fields 和 CANCEL 200 progress-time 纠偏。
- D1-B 不把工具输出混为一类：NetParse/TShark 同 PCAP 比 frame/fields/offset；sngrep 看 SIP Dialog/ladder；VoIPmonitor -r 离线 PCAP 看 CDR/RTCP；HOMER 通过 HEP ingest 比 sensor/query；SIPp 生成场景和 PCAP。详细最小语料和退出条件已加入 docs/research/ims_dispatch_mature_tool_semantics_2026-12-10.md §7。
- 这轮只更新来源和运行方法，没有宣称完成 sngrep/VoIPmonitor/HOMER 实际同语料运行；D1-B runtime comparison 仍 OPEN，D1-A field parity 仍 OPEN。
