# 2026-12-14 · RTP 投影实现和新会话接续

## 本轮实现
PR [#222](https://github.com/yqh-core/netparse-ops-lab/pull/222)，head `a1f53bb1948eb70f62f691cb990323e046556b77`，分支 `feat/dispatch-rtp-stop-dialog-projection-2026-12-14`。改动 4 个文件：per-Dialog media lifecycle projection、Python tests、双语 NOC UI、UI regression tests。匹配键为同 capture/Section/interface scope + Call-ID + negotiation ID + media index/MID + SDP offer/answer frame；仅投影到 DERIVED Dialog，不用 IP/port/SSRC/time fallback。无策略仍 not_assessed。

## 最后核验的门禁
- Project Integrity 49295272868 SUCCESS。
- Parser CI 49295272562：Python 3.10/3.11/3.12/3.13 全部 SUCCESS（各 604 passed / 2 skipped）；Wireshark 5.0.0 oracle SUCCESS；10 MiB mode comparison、inline/on-demand details、near-limit 100 MiB full TCP/on-demand SUCCESS。
- 最后状态：100 MiB server-side paging/page latency/full export 仍运行；same-run base-vs-PR A/B、adversarial interval、high-cardinality interval 仍待完成。不可提前合并。

## 外部对标
Wireshark/TShark 5.0.0 作字段/值/偏移 oracle；sngrep 1.10.0 作呼叫/媒体导航参照；SIPp 3.8.0 作多 Dialog/transaction/媒体合成场景；HOMER 11.0.391 作 HEP/HTTP/SIPREC 和输入/权限安全参考；Arkime 6.9.3 作磁盘满/PCAP 收尾/存储稳定性参考；VoIPmonitor 手册强调先确认包抵达采集接口，再看 SPAN/VLAN/filter/drop/snaplen/buffer/offload/乱序。研究支持工具能力和运维流程，不代表市场份额、故障频率或现场验证。

## 合并结果
PR #222 merged; exact-head Parser CI 49295272562 SUCCESS, Project Integrity 49295272868 SUCCESS. Main post-merge Project Integrity 49296921369 SUCCESS; Parser CI 49296921660 running.

## 下一唯一代码包
PR #222 全门禁通过并合并后，进入 **DISPATCH-IMS-RTP-STOP-02-TRUSTED-INPUTS**：管理验证站点媒体策略、独立 same-scope collector continuity attestation、精确 Dialog active/hold/released 和 SDP revision、Service 传可信输入、positive/negative tests。未知继续 not_assessed；不得推断用户无声、网络丢包或物理根因。

## 恢复步骤
1. 重查 PROJECT_STATE.json、main SHA、PR #222 和所有 Actions jobs；
2. 所有 100 MiB paging/export、same-run A/B、adversarial/high-cardinality 门禁全绿才合并；
3. 核验 main post-merge Parser CI / Project Integrity；
4. 合并本 docs/state PR；
5. 继续 docs/78 的唯一下一代码包。
