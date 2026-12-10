# D1-B 已接通媒体场景与 VoIPmonitor CDR 验收切片

**日期：2026-12-11**  
**工作包：** DISPATCH-IMS-D1 / D1-B  
**分支：** `feat/d1b-connected-call-corpus-stack-2026-12-11`  
**基线：** stacked on PR #43 VoIPmonitor runtime comparison  
**状态：** 已提交代码与回归，等待精确 HEAD GitHub Actions 结果；不是工具运行验收。

## 1. 为什么增加这个场景

前一轮 VoIPmonitor Sniffer 2026.11.0 对照运行成功，并从 37 帧合成语料读到：
- 4 条 CDR；
- 0 条 `connect_duration > 0` 的 connected CDR；
- 1 条 RTP stream；
- 1 条 RTCP nonzero row。

这能证明离线读包和部分媒体统计链路可运行，但不能证明已接通通话的 connected duration 语义。原有样本总帧间隔较短；“200 OK + ACK + RTP 可见”也不能替代 CDR 已接通字段的实际验证。

因此增加单独的已接通音频通话样本，不修改旧五组场景顺序，避免改变之前针对 frame 号和 SDP release 的断言。

## 2. 新增场景合同

场景 ID：`connected-audio-media`  
Call-ID：`d1b-connected-audio@example.invalid`  
地址只使用 RFC 5737 TEST-NET-1，所有身份均为虚构。

阶段和帧内容：
1. INVITE 携带单条 PCMU audio SDP offer。
2. 100 Trying。
3. 180 Ringing。
4. 200 OK（CSeq method=INVITE）携带 SDP answer。
5. ACK。
6. 双方向 RTP：caller 与 callee 各 100 个 RTP 包，独立 SSRC；PCMU PT=0；协商 ptime=40ms，RTP timestamp 步长与每方向到达间隔一致。
7. 双方向 RTCP Sender Report + SDES，以及双方 Receiver Report，reporter SSRC 与 target SSRC 可区分。
8. BYE，随后收到对应 CSeq method=BYE 的 200 OK。

样本总计 211 帧（5 个 SIP 建链帧 + 200 个 RTP 包 + 4 个 RTCP datagram + 2 个 SIP 释放帧），默认 20ms 每帧捕获间隔，通话可见时间跨度超过 4 秒。它是 synthetic regression，不是现场流量模型，也不代表物理终端播放。

## 3. 新增验收

### NetParse 本身
- manifest 场景数量 6，输入 PCAP、manifest 和 SHA-256 可重复生成。
- 单场景必须确认 INVITE response codes 为 100/180/200，单 Dialog 最终释放。
- 当前 SDP revision 必须建立一条 audio media contract。
- 200 个 RTP 包均由 SDP contract 关联，两个方向的 IP tuple 都被观察到。
- 4 个 RTCP datagram 与 SDP media contract 关联。
- 组合语料旧的前五个场景 frame 号和 release 断言保持不变。

### sngrep
在既有 SIP Call-ID/ladder 检查中增加新 Call-ID，要求可见 INVITE、180、ACK、BYE。sngrep 只作 SIP workflow 对照，不作为 RTP/RTCP 质量 oracle。

### VoIPmonitor Sniffer
`summarize_database` 增加 `min_connected_calls` 门槛；runtime workflow 使用 `--min-connected-calls 1`。成功必须同时满足：
- 至少两条 CDR；
- 至少一条 RTP stream；
- 至少一条 CDR 的 `connect_duration > 0`；
- 工具版本、输入 hash、临时 DB schema 和 offline `-k -r` 过程可追溯。

如果该门槛失败，不降低门槛、不把 0 connected 解释为 PASS；应检查 VoIPmonitor 的真实 CDR 字段、SIP 事务/ACK/释放语义和时间基准，再决定是否修正场景。

## 4. 变更范围

- `tools/create_ims_d1b_corpus.py`：加入新场景，corpus id 更新为 `netparse-wired-dispatch-d1b-2026-12-11-v2`。
- `tests/test_ims_d1b_corpus.py`：确定性、NetParse dialog/SDP/RTP/RTCP 和 combined frame contract 检查。
- `tools/ims_sngrep_compare.py` 与测试：增加新 Call-ID SIP ladder 证据。
- `tools/ims_voipmonitor_compare.py` 与测试：加入可配置 connected CDR 最低数量，保留原有默认兼容行为。
- `.github/workflows/d1b-voipmonitor-runtime.yml`：要求至少一个 connected CDR。

不包含生产解码器选择、现场诊断规则晋级、音频解码/录音或新部署依赖。

## 5. 风险与限制

- `connect_duration > 0` 是 VoIPmonitor CDR 的工具输出字段语义，只用于此 runtime 对照；不能直接等同于业务端用户主观听到声音。
- RTP 可见仍只证明抓包观察点看到包，不证明操作系统 socket、应用进程、DSP 或终端扬声器消费。
- 本用例仅使用 PCMU/IPv4/UDP；不代表动态 codec、IPv6、SRTP、NAT/media relay、多 m-line 与现场拓扑全部覆盖。
- 所有工具输出仅保存非敏感计数/版本/hash；不保存原始现场包、音频、认证信息或数据库 artifact。

## 6. 当前验证状态

代码已在 stacked feature branch 提交。必须回读当前精确 HEAD 的：
- Python 3.10–3.13 Parser CI；
- TShark 5.0.0 synthetic oracle；
- sngrep 1.10.0 runtime；
- VoIPmonitor 2026.11.0 runtime（含 connected CDR 门槛）；
- Project Integrity 与 TCP 基准门禁。

这些门禁全部完成且成功后，才可将该切片标记为 synthetic runtime PASS。即使全部通过，D1-A 授权现场 parity 仍独立 BLOCKED，production decoder 仍 NOT_SELECTED。

## 7. 下一步

1. 完成 stacked PR 的精确 HEAD 检查；发现 CDR 未连接时先分析真实输出，不降低门槛。
2. 在 #43 合并后将本切片 rebase/retarget 到 main，并独立合并。
3. 下一个 D1-B 工作项是 HOMER HEP ingest/query：生成/发送 HEP 事件，核验 sensor、时间、Call-ID、CSeq method、SIP/RTP/RTCP 数据域；不得把 raw PCAP 直接交给 HOMER 并称为 parser 对拍。
4. D1-A 只在合法授权、充分脱敏现场 IMS PCAP 可用时执行。
