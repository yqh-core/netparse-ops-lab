# NetParse Ops Lab

**基于真实网络运维问题，整合成熟开源工具的数通抓包与协议分析平台。**

我们先研究开源社区、论坛和 GitHub 上用户实际遇到的问题，再核验成熟工具已经具备的能力，只补足真实存在的整合缺口，不重复造轮子。当前 TCP POC 已有确定性 PCAP 生成器和双引擎基准脚本，等待可用 CI/主机执行。

## 当前工作

**TCP-SCALE-POC-01 · 大文件流式处理与 TCP 重组正确性 POC**

- [市场调研与整合原则](docs/20_市场调研驱动的数通工具整合原则.md)
- [首轮用户问题证据](docs/research/market_signal_evidence_2026-11-30.md)
- [TCP 工具市场问题与竞品源码审计](docs/research/tcp_tool_competitor_audit_2026-11-30.md)
- [直接竞品源码审查与新增 PCAP 工作流线索](docs/research/competitor_source_audit_2026-11-30.md)
- [TCP-SCALE-POC-01 运行规程与验收边界](work/NetParse-Ops-Lab/docs/TCP_SCALE_POC_01.md)
- [可复用的数通协议工具整合方法论](docs/21_数通协议工具市场驱动整合方法论.md)
- [已有 389 条研究登记资料](docs/research/network_protocol_analysis_research_register_2026-11-27_TEXT-EXTRACT.txt)
- [当前研发总控台](docs/11_长期研发总控台.md)

已有 TCP 解析代码和测试保留为可复用基础，但不再以协议字段完整度或自拟场景清单决定产品方向。