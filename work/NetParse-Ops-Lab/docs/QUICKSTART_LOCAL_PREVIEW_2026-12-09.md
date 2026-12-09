# NetParse Ops Lab v0.3.1 Preview — Windows 本机快速上手

更新日期：2026-12-09  
代码位置：`work/NetParse-Ops-Lab`  
当前版本：`0.3.1 Preview`

## 先说明当前可用状态

现在可以开始试用，但形态是**本机运行的 Preview 网页**，不是已经部署好的公网网站，也不是 GitHub Release 安装包。仓库当前没有正式 Release。核心解析使用内置 Python reference decoder；TShark 是可选的对照工具，未安装 TShark 不影响网页主流程。

已合并的能力包括 TCP 字段/Option 解析、会话诊断、阶段一双向 TCP 序列空间重组、Full 与 Diagnostics-only 两种模式、单点/多点 PCAP 分析、服务端报文分页、完整 JSON 导出、三层重组资源预算，以及离线 EOF 与 FIN/RST 证据状态。

当前仍是 Preview：TCP 生命周期清理/故障注入/慢消费者/长时 soak 尚未全部结束；应用层 HTTP/DNS/TLS 等字段解码、IPv4/IPv6 分片重组、NAT 自动映射、500 MiB 输入都不属于当前可承诺能力。

## 一、电脑准备

- Windows 10/11。
- Python 3.10 或更高版本（当前 CI 覆盖 Python 3.10–3.13；随仓库启动脚本默认优先 Python 3.10）。
- Git。
- 浏览器：Edge 或 Chrome。
- 不需要 WSL，不需要先安装 TShark。

确认 Python：

```powershell
py -3.10 --version
```

如果没有 Python Launcher，可改用：

```powershell
python --version
```

## 二、下载项目

打开 PowerShell，执行：

```powershell
git clone https://github.com/yqh-core/netparse-ops-lab.git
Set-Location .\netparse-ops-lab\work\NetParse-Ops-Lab
```

## 三、启动本地网页

### 方式 A：使用仓库启动脚本（推荐）

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\run_demo.ps1
```

脚本会在当前项目目录创建 `.venv` 虚拟环境、安装 `requirements.txt` 中的依赖，再启动 Uvicorn。执行策略只对当前 PowerShell 进程生效，不会永久修改系统策略。

### 方式 B：手动启动

如果脚本遇到 Python Launcher 或执行策略问题，使用以下命令：

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn netparse.api:app --host 127.0.0.1 --port 8000
```

依赖安装只需在首次创建虚拟环境时执行一次。后续启动可在项目目录运行：

```powershell
.\.venv\Scripts\python.exe -m uvicorn netparse.api:app --host 127.0.0.1 --port 8000
```

### 方式 C：Windows CMD

也可以打开 CMD，在项目目录运行：

```bat
run_demo.bat
```

看到 Uvicorn 显示监听 `127.0.0.1:8000` 后，保持这个终端窗口运行。不要关闭窗口。

## 四、检查服务并打开网页

在浏览器打开：

- 网页：<http://127.0.0.1:8000>
- 健康检查：<http://127.0.0.1:8000/api/health>

健康检查应返回 `"status": "ok"`，并显示版本、解析引擎和 `tshark_available`。如果 `tshark_available=false`，内置解析器仍可执行网页分析；这只表示当前电脑没有检测到 TShark。

## 五、先跑一次演示样本

1. 打开网页，默认是简体中文；右上角可以切换 English。
2. 点击 **加载演示样本**。
3. 保持 TCP 模式为 **完整字节流重组（默认）**。
4. 运维场景先选 **全部场景**。
5. 点击 **开始分析**。
6. 等结果出现后，查看报文数、TCP 会话数和风险/诊断线索数。
7. 展开一条会话和其中一条诊断，确认能看到报文编号、置信度、规范依据、预期信令、排查建议、判断边界和 Wireshark 过滤器。
8. 点击任意报文，在右侧检查协议栈、TCP 字段、原始值、HEX 和字段偏移。

演示样本是仓库中的确定性合成 PCAP，用于验证流程，不代表真实网络故障。

## 六、分析你自己的单份抓包

### 1. 准备 PCAP

建议先从 Wireshark 导出一段较短、双向完整的 `.pcap` 或 `.pcapng`：

- 尽量包含连接建立时的 SYN/SYN-ACK/ACK，以及后续双向报文。
- 尽量使用完整 snaplen，避免只捕获报文头或截断 payload。
- 选择与问题时间段对应的流量；先用 1–10 分钟的小文件试跑，再扩大范围。
- 保留原始文件，不要只给经过过滤/截断的副本。
- 当前网页选择器接受 PCAP / PCAPNG / CAP 文件；不支持直接上传 ZIP/TAR 压缩包。

### 2. 导入并标注

1. 点击 **选择抓包文件**，选中 PCAP/PCAPNG。
2. 在该文件对应的行中填写观察点名称，例如 `Client-LAN`、`Server-LAN`、`FW-Inside`。
3. 选择观察角色：Client side、Server side、Firewall / security device、Load balancer / NAT、Network device / router / switch、SPAN / TAP 或 Unspecified。
4. 单点分析只需一个文件；不要为了“多点”把不同时间、不同业务的抓包随意放在同一批次。

### 3. 选择 TCP 模式

- **完整字节流重组（Full，默认）**：适合检查双向序列空间、重传/重叠内容、缺口和连续字节片段。需要保留必要 payload，资源消耗较高。
- **TCP 诊断（Diagnostics-only）**：不保留/比较 payload 字节，仍分析 TCP 字段、会话、ACK/窗口及序列缺口、乱序和重叠范围。不能提供内容冲突判定、完整字节流、流哈希或重建后的 payload。

第一次使用建议保持 Full。若只想检查 TCP 控制字段和序列几何，再切换 Diagnostics-only。

### 4. 选择运维场景

场景选择器用于**筛选/突出相关诊断线索**，不是切换不同协议解析引擎。支持：

- 全部场景。
- 连接建立失败。
- 丢包、重传与乱序。
- 接收窗口与流控。
- 连接复位与中断。
- MSS、MTU 与路径 MTU。
- 建连时延与响应时序。
- 连接释放。
- Keep-Alive 与空闲连接。
- 拥塞信号与恢复。
- 抓包可见性与中间设备对照。
- 畸形报文与协议异常。

不知道问题属于哪类时，先选 **全部场景**，不要过早缩小范围。

### 5. 开始分析和查看结果

点击 **开始分析**。分析完成后：

- 顶部统计：报文数、TCP 会话数、诊断线索数、多观察点匹配流数。
- 会话区：按连接/观察点展示会话摘要与诊断。
- 诊断卡片：展开后看 Severity、Confidence、关联报文、规范依据、Expected signaling、Operational checks、Caveats 和 Wireshark display filter。
- 报文列表：可按协议/文本筛选并分页；每页最多 200 行。
- 报文详情：点击报文查看协议栈、TCP 固定字段与 Options、原始值及 HEX 偏移。字段行可用于定位对应 HEX 字节。

置信度的解释：
- **High**：对抓包中直接观察到的字段/信令事实有高把握；不代表已经锁定底层故障设备。
- **Medium**：多个时序/序列关系支持判断，但仍有其他解释。
- **Low**：启发式候选，需要补充报文、观察点或设备日志验证。

### 6. 多观察点对照（可选）

要定位问题发生在哪段链路，可一次选择多个文件，例如：

| 文件 | 观察点名称 | 角色 |
|---|---|---|
| client.pcapng | Client-LAN | Client side |
| fw-in.pcapng | FW-Inside | Firewall |
| fw-out.pcapng | FW-Outside | Firewall |
| server.pcapng | Server-LAN | Server side |

要求：
- 尽量采集同一时间段、同一业务、同一连接，并确认两个方向都抓到。
- 记录每份抓包所在接口/方向，确认不是错误 SPAN 方向或过滤器造成的缺失。
- 多点时钟尽量通过 NTP/PTP 对齐；工具当前不自动校正时钟偏移。
- 当前关联优先依赖相同源/目的 IP/端口四元组与发起端 ISN；中途抓包需要唯一的序列承载段重合。纯 ACK 重合不足以自动关联。
- NAT、Proxy、Load Balancer 可能改写地址/端口，当前工具不会自动推断转换关系。存在 NAT 时先分别分析各点，不要把“没有自动匹配”当成“流量一定消失”。

多点结果展示共同可见的 TCP 段以及仅某个观察点可见的候选段。某个点没看到报文，只能说明该抓包文件没有记录到它；不能单凭缺失就认定该设备丢包。

## 七、导出报告

1. 分析完成后，点击 **导出 JSON 报告**。
2. 浏览器会下载 `netparse-ops-analysis.json`。
3. 建议将 JSON 与原始 PCAP、采集点说明、分析时间一起归档。
4. 报告服务端分页存储有约 15 分钟 TTL；需要完整报告时请在分析完成后及时导出。若刷新页面、服务重启或报告过期，重新导入并分析即可。
5. 完成后在运行 Uvicorn 的终端按 **Ctrl+C** 停止服务。

## 八、输入限制与结果边界

| 项目 | 当前限制/行为 |
|---|---|
| 单文件大小 | 最大 100 MiB |
| 单次文件数 | 最多 8 个 |
| 批次总大小 | 最大 200 MiB |
| 报文数量 | 单文件最多 100,000 个报文；批次另有批量上限 |
| 支持输入 | PCAP、PCAPNG、CAP；不支持 ZIP/TAR 直接解包 |
| TCP 重组 | 序列空间阶段一；不是 HTTP/TLS 应用层完整解析 |
| 应用层 | DNS、DHCP、HTTP、FTP、TLS、SNMP、OSPF 等并非完整字段解码器 |
| 大文件 | 500 MiB 不支持；如出现资源限额事件，缩短时间窗或使用显示过滤器重新导出 |
| 多点关联 | 不自动做 NAT 地址映射；不自动校准多点时钟 |

重要解释：
- 序列缺口/重传/乱序是基于当前观察到的报文给出的线索，不能单独证明网络真实丢包。
- 资源预算触发时，流分析会标记为 `incomplete_resource_limit`；这是工具停止继续保留重组证据，不是网络丢包结论。
- 离线 PCAP 到 EOF 但没有 FIN/RST，不代表真实网络连接仍然开放；报告会标明 `network_socket_state=not_inferable_from_capture_alone`。
- MSS 不等于 MTU/PMTU；不能单凭 MSS 推断路径 MTU。
- 校验和异常可能由 TSO/GSO/LRO/checksum offload 引起；要在接收侧或 TAP/SPAN 复核。
- 单点抓包一般给出候选原因和证据，不应直接归责某台路由器、防火墙或负载均衡器。

## 九、隐私与安全

- 网页和 API 默认只绑定 `127.0.0.1`，抓包在本机 Python 进程内处理，不会主动发送到第三方服务。
- 不要把启动参数改成 `--host 0.0.0.0`，不要将无认证的 Preview 服务暴露给局域网或公网。
- 这是本机评审/运维辅助工具，不具备多用户认证、权限控制和生产部署加固。
- 真实抓包可能包含账号、Cookie、业务数据和个人信息。分享 JSON/PCAP 前先脱敏，并按组织数据安全制度处理。

## 十、常见问题

**浏览器打不开 127.0.0.1:8000**  
确认运行 Uvicorn 的终端没有关闭，且显示监听 127.0.0.1:8000。若端口被占用，可使用 8001：

```powershell
.\.venv\Scripts\python.exe -m uvicorn netparse.api:app --host 127.0.0.1 --port 8001
```

随后打开 <http://127.0.0.1:8001>。

**提示没有 TShark**  
不影响内置解析器分析。TShark 只用于可选的字段差分/外部参照；如需对照测试，再单独安装 Wireshark/TShark 并确认可在 PATH 或标准安装目录找到。

**上传后出现资源限额或分析不完整**  
先缩短时间范围、缩小显示过滤器、减少同一批次文件数；再用 Full/Diagnostics-only 对照。不要将资源限额标记误读为网络丢包。

**没有多点匹配流**  
核对五元组、初始 SYN/ISN、采集时间窗和方向。若存在 NAT/代理改写，当前版本不会自动做映射。

**如何查看当前版本和状态**  
打开 <http://127.0.0.1:8000/api/health>；项目研发状态看仓库根目录 `PROJECT_STATE.json`。

---

快速入口：<https://github.com/yqh-core/netparse-ops-lab>。本指南描述的是 `main` 分支 v0.3.1 Preview 的当前本机运行方式，不代表 500 MiB、应用层深度解析或生产环境能力已经交付。
