# TCP 从抓包学

## 三条真实链路的完整拆解

**素材来源**：5G 核心网 / IMS 网元的现场抓包（2026-11-26），共 3 个抓包文件、4 条 TCP 链路样本。

| 样本 | 链路 | 业务 | 定位 |
|---|---|---|---|
| **一** | `127.0.0.1:50712 → 127.0.0.1:8080` | HTTP（gunicorn） | 完整生命周期，读懂 TCP 报文头本身 |
| **二** | `192.168.220.82:3736 ↔ 192.168.220.70:3868` | Diameter Cx | 机房内，理解 BDP 与窗口缩放的动机 |
| **三** | `90.0.66.149:44945 ↔ 192.168.220.82:5060` | SIP REGISTER | 跨广域，理解窗口缩放的代价 |

**本书目标**：不背 RFC，直接从真实报文的字节出发，把 TCP 的每个机制对上号；
读完能独立用 Wireshark/tshark 回答三个问题——**这条链路有多快？瓶颈在哪？谁该改？**

---

## 第 0 部分 通用方法

### 0.1 素材清单

| 文件 | 内容 | 样本 |
|---|---|---|
| `45G20261126-155853-any(1).pcap` | 5G 核心网 any 口抓包（异常时段） | 样本一、二 |
| `45G-20261126-161526-any(1).pcap` | 5G 核心网 any 口抓包（正常时段） | 对照 |
| `IMS-20261126-161520-any(1).pcap` | IMS 侧 any 口抓包 | 样本三 |
| `tcpdump_Vpp_20261126.*.pcap` | N2 面（gNB↔AMF，NGAP over **SCTP**） | 对照 |

已过滤好的教学 pcap（可直接拖进 Wireshark）：

| 文件 | 包数 | 说明 |
|---|---|---|
| `TCP_teaching_stream137.pcap` | 18 | 样本一全生命周期 |
| `TCP_teaching_diameter_stream26.pcap` | 1216 | 样本二 Diameter 长连接 |
| `TCP_teaching_wscontrol_stream87.pcap` | 25 | 样本二的**阳性对照**（抓到 SYN，WS 可见） |
| `TCP_teaching_wan_sip_44945.pcap` | 14 | 样本三全生命周期 |
| `TCP_teaching_wan_all26.pcap` | 335 | 样本三全景（26 条跨广域连接） |

配套逐包原始字节（hexdump）：`TCP_stream137_packet_hexdump.txt`、`TCP_diameter_stream26_transaction_hexdump.txt`、
`TCP_wscontrol_stream87_handshake_hexdump.txt`、`TCP_wan_sip_handshake_hexdump.txt`。

> **过滤器提醒**：`tcp.stream` 是**按文件内会话重新编号**的。
> 原始大包里样本一/二/三分别是 137 / 26 / 208；导出的小包里只剩一条会话，会被重编号为 **0**。
> 跨文件通用写法见第 5 部分。

### 0.2 抓包链路层结构：字节从哪开始

每一帧的物理结构（`capinfos` + `tshark -x` 实测）：

```
[ SLL 16 字节 ][ IPv4 20 字节 ][ TCP 头 32~40 字节 ][ TCP 载荷 ... ][ F5 trailer 16 字节 ]
 ^Linux cooked capture v1                 ^文件偏移 0x24 = 36 就是 TCP 头起点
```

- **SLL**（Linux cooked capture）：抓包点用 `any` 混合口，Linux 用 SLL 统一封装各网卡，16 字节。
- **F5 trailer**：末尾多出的 16 字节是 F5 BIG-IP 加的抓包尾巴（tshark 里叫 `f5ethtrailer`），
  **不属于 IP/TCP**，算校验和时不要算进去。IP 头里的 `ip.len` 才是权威长度。

IPv4 头 20 字节（样本一帧 4854 实例）：

```
45 00 00 3c b6 32 40 00 40 06 86 87 7f 00 00 01 7f 00 00 01
^Ver/IHL ^TOS ^TotalLen=60 ^ID=0xb632 ^DF ^TTL=64 ^Proto=6(TCP) ^CkSum ^Src ^Dst
```

### 0.3 TCP 报文头全景

样本一帧 4854（SYN）的 TCP 段原始字节，偏移 0x24 起：

```
0024  c6 18 1f 90 cc d0 0a c4  |........|   源端口 0xc618=50712 | 目的端口 0x1f90=8080
      00 00 00 00 a0 02 aa aa  |........|   序号 0xccd00ac4=3436186308 | 确认号 0
0034  fe 30 00 00 02 04 ff d7  |.0......|   偏移/标志 0xa0/0x02 | 窗口 0xaaaa=43690 | 校验和 0xfe30 | 紧急指针 0
      04 02 08 0a 20 c7 bc f6  |.... ...|   选项：MSS(4) | SACK_PERM(2) | Timestamp(10)
0044  00 00 00 00 01 03 03 0b  |........|   TSval=549960950 | TSecr=0 | NOP | WS(shift=11)
```

**20 字节固定头部字段表**

| 字节 | 字段 | 帧 4854 的值 | 含义 |
|---|---|---|---|
| 0-1 | Source Port | `c6 18` = 50712 | 客户端临时端口 |
| 2-3 | Destination Port | `1f 90` = 8080 | 服务端口 |
| 4-7 | Sequence Number | `cc d0 0a c4` = 3436186308 | 初始序号 ISN（随机） |
| 8-11 | Acknowledgment Number | `00 00 00 00` = 0 | SYN 无效，ACK 位没置 |
| 12 高 4bit | Data Offset | `a` = 10 → 10×4 = **40 字节** | 固定 20 + 选项 20 |
| 12 低 4bit | Reserved | 0 | 保留，4 字节对齐用 |
| 13 | 9 个标志位 | `02` = **SYN** | 见下表 |
| 14-15 | Window | `aa aa` = 43690 | 接收窗口（SYN 中不缩放） |
| 16-17 | Checksum | `fe 30` | 伪首部+头+数据的 16 位 one's complement 和 |
| 18-19 | Urgent Pointer | `00 00` | URG 才有效 |
| 20-39 | Options | 20 字节 | MSS / SACK_PERM / Timestamp / NOP / WS |

**9 个标志位**（TCP 实际 8 个，第 9 位是 NS）

| 位 | 名称 | 缩写 | 样本一中的出现 |
|---|---|---|---|
| 0 | (reserved) | — | — |
| 1 | Congestion Window Reduced | CWR | — |
| 2 | ECN-Echo | ECE | — |
| 3 | Urgent | URG | 未出现 |
| 4 | Push | PSH | 4857 / 5175 / 5180 / 5183 |
| 5 | Reset | RST | 本流无（同包其它流有 59 个） |
| 6 | Synchronize | SYN | 4854 / 4855 |
| 7 | Final | FIN | 5194 / 5204 |
| 8 | Acknowledge | ACK | 除首个 SYN 外全部 |
| — | No Significant Sum | NS | 保留位 |

Wireshark 的 `tcp.flags.str` 正好打印这 9 位：
`··········S·` = 只有 SYN；`·······A··S·` = ACK+SYN；`·······AP···` = ACK+PSH；`·······A···F` = ACK+FIN。

**选项区结构（kind + len）**

| kind | 名称 | len | 样本一内容 |
|---|---|---|---|
| 0 | EOL | 1 | 未用 |
| 1 | NOP | 1 | `01`（1 字节对齐填充） |
| 2 | MSS | 4 | `02 04 ff d7` → **MSS = 65495** |
| 3 | Window Scale | 3 | `03 03 0b` → **shift = 11 → 倍数 2048** |
| 4 | SACK Permitted | 2 | `04 02` |
| 5 | SACK | 10+ | 仅在实际报告乱序时出现 |
| 8 | Timestamp | 10 | `08 0a` + TSval(4) + TSecr(4) |

### 0.4 读 TCP 头的 5 个必查字段

拿到一条 TCP 报文，按顺序问这 5 个问题，基本能定性：

1. **谁发谁收、什么标志**（`tcp.flags.str`）→ 这是 SYN/ACK/PSH/FIN/RST 的哪一步？
2. **序号与确认号**（`tcp.seq_raw` / `tcp.ack_raw`）→ 确认号是"**期望的下一个字节**"，不是最后一个已收字节。
3. **窗口**（`tcp.window_size_value` × `tcp.window_size_scalefactor`）→ 对方还愿意收多少？
   忘了乘缩放倍数就会把大窗口误读成小窗口（见 4.2）。
4. **有没有 SYN**（`tcp.flags.syn`）→ **没有 SYN 就不知道双方协商了什么**（见 3.4）。
5. **异常标注**（`tcp.analysis.*`）→ 重传/重复 ACK/零窗口/乱序，有就说明有问题。

### 0.5 tshark 基础功

```bash
# 只看某条流（原始大包）
tshark -r <pcap> -Y "tcp.stream==137" -T fields -e frame.number -e tcp.flags.str -e tcp.seq_raw -e tcp.ack_raw -e tcp.len

# 看原始字节（-x 逐帧十六进制；-V 逐字段解释）
tshark -r <pcap> -Y "frame.number==4854" -x
tshark -r <pcap> -Y "frame.number==10086" -V | grep -iE "cause|authentication"

# 导出过滤后的包
tshark -r <pcap> -w out.pcap -Y "tcp.stream==137"

# 字段不存在会直接报错，先查字段表
tshark -G fields | grep -i "tcp.window"
```

---

## 第 1 部分 样本一：环回 HTTP —— 读懂 TCP 报文头本身

### 1.1 样本与过滤器

`45G20261126-155853-any(1).pcap` 的 **tcp.stream = 137**：
`127.0.0.1:50712 → 127.0.0.1:8080`，18 个包，完整生命周期（握手→请求/响应→四次挥手）。

```
ip.addr == 127.0.0.1 && tcp.port in {50712, 8080}
```

选它当教材的理由：握手带齐 **MSS / SACK_PERM / Timestamp / WindowScale** 四个选项、
双向数据、纯 ACK 窗口连续放大、四次挥手齐全，且 `tcp.checksum.status = 2`（Good，18 包全部验证通过）。

### 1.2 十八包全景表

| 帧 | 时刻(rel) | 方向 | 标志 | seq(相对) | ack(相对) | 载荷 | 窗口(原始×2048) | 讲解 |
|---|---|---|---|---|---|---|---|---|
| 4854 | 7.368027 | C→S | SYN | 0 | – | 0 | 43690 | 握手 1，选项协商 |
| 4855 | 7.368035 | S→C | SYN,ACK | 0 | 1 | 0 | 43690 | 握手 2，ACK=ISN_C+1 |
| 4856 | 7.368042 | C→S | ACK | 1 | 1 | 0 | 22 → **45056** | 握手 3，窗口开始缩放 |
| 4857 | 7.368060 | C→S | PSH,ACK | 1 | 1 | **966** | 22 → 45056 | HTTP GET 请求 |
| 4858 | 7.368063 | S→C | ACK | 1 | **967** | 0 | 23 → 47104 | 累积确认 966 字节 + SYN |
| 5175 | 7.467090 | S→C | PSH,ACK | 1 | 967 | **408** | 23 → 47104 | 200 OK 响应头（完整） |
| 5176 | 7.467095 | C→S | ACK | 967 | **409** | 0 | 22 → 45056 | 确认首段 408 字节 |
| 5178 | 7.467122 | S→C | ACK | 409 | 967 | **22528** | 23 → 47104 | 响应体第 1 段 |
| 5179 | 7.467127 | C→S | ACK | 967 | **22937** | 0 | 86 → **176128** | 纯 ACK + 窗口放大 |
| 5180 | 7.467137 | S→C | PSH,ACK | 22937 | 967 | **22528** | 23 → 47104 | 响应体第 2 段 |
| 5181 | 7.467145 | C→S | ACK | 967 | **45465** | 0 | 150 → **307200** | 纯 ACK + 窗口放大 |
| 5182 | 7.467160 | S→C | ACK | 45465 | 967 | **22528** | 23 → 47104 | 响应体第 3 段 |
| 5183 | 7.467163 | S→C | PSH,ACK | 67993 | 967 | **14078** | 23 → 47104 | 响应体第 4 段（末段） |
| 5184 | 7.467176 | C→S | ACK | 967 | **82071** | 0 | 214 → **438272** | 全部确认 + 窗口放大 |
| 5185 | 7.467179 | C→S | ACK | 967 | 82071 | 0 | 228 → **466944** | 窗口再放大（应用读空缓冲区） |
| 5194 | 7.467840 | C→S | **FIN,ACK** | 967 | 82071 | 0 | 228 → 466944 | 主动关闭，FIN 占 1 个序号 |
| 5204 | 7.468457 | S→C | **FIN,ACK** | 82071 | **968** | 0 | 23 → 47104 | 对端回 FIN |
| 5205 | 7.468461 | C→S | ACK | **968** | **82072** | 0 | 228 → 466944 | 第四次挥手，客户端进 TIME_WAIT |

> 相对序号 = 绝对序号 − 本方向 ISN。客户端 ISN = 3436186308，服务端 ISN = 1766609117。

### 1.3 三个"数字对得上"的硬证据

**① 确认号是"期望的下一个字节"**

```
客户端发 966 字节（相对序号 1..966）
4858 的 ack = 967 = 966 + 1(SYN)
```

**② 载荷字节数完全闭合**

```
HTTP 响应体 Content-Length = 81662 字节（tshark -e http.content_length 实测）
下行分段 = 22528 + 22528 + 22528 + 14078 = 81662   ✅ 一字节不差
首段 408 字节 = 完整响应头（以 "31449600; Path=/\r\n\r\n" 收尾）
下行总计 82070 = 408(头) + 81662(体)
```

**③ FIN 各占 1 个序号，四次挥手序号连续**

```
5194 客户端 FIN : seq 967  → 占用 967，下一个可发 968
5204 服务端 FIN : seq 82071 → 占用 82071，下一个可发 82072
5205 客户端 ACK : seq 968, ack 82072  ✅
```

### 1.4 十三个 TCP 核心机制（逐条对到帧号）

**① 三次握手为什么必须三次**
4854 客户端发 SYN + 自己的 ISN(3436186308) + 能力选项；4855 服务端回 SYN+ACK（ack=3436186309）并给出自己的 ISN(1766609117)；4856 客户端 ACK。
不能只两次：服务端无法确认"客户端是否收到自己的 ISN"，客户端可能用错误 ISN 发数据且服务端察觉不到。

**② 序列号空间**：相对序号从 1 开始（SYN 吃掉 0）；SYN 和 FIN 各消耗 1 个序号，纯 ACK 不消耗。

**③ 累积确认**：4858 一次 ACK 掉 966 字节。ACK 是累积的，ack=N 表示"≤N−1 全部收到"。
代价是丢一个包后后面 ACK 数字都一样（这是重复 ACK 与快重传的基础）。

**④ 滑动窗口与流量控制**
客户端窗口一路放大：`22 → 45056 → 86 → 176128 → 150 → 307200 → 214 → 438272 → 228 → 466944`。
物理含义：应用不断把数据从 socket 缓冲区读走 → 缓冲区空出来 → 接收窗口变大 → 服务端可以发得更快。
**5179/5181/5184/5185 这四个纯 ACK 是本流最精彩的流控教材**：Len=0、ack 不变、只有 window 在涨。

**⑤ 窗口缩放**：见 4.2 专章。

**⑥ MSS 协商**：4854 通告 MSS=65495（环回 MTU 65535 − 40 字节固定头）。
实际分段 22528 字节**远小于 MSS** —— 分段大小由**应用 write 大小 / socket 缓冲区 / 拥塞窗口**决定，MSS 只是上限。

**⑦ SACK 协商**：SYN 里带 `04 02`（SACK Permitted）。只有真发生乱序/丢包时后续 ACK 才带 SACK 块，本流零丢包，没有出现。

**⑧ TCP 时间戳**：`TSval`=本端时钟（毫秒），`TSecr`=**回显对端上次发来的 TSval**。
4855 的 TSecr=549960950 = 回显 4854 的 TSval。
**实测 TSval 是毫秒级墙钟**：帧 4857 → 5176 墙上时间差 = 99.035 ms，而 TSval 从 549960950 → 549961049 正好 **+99 ms**。
三个用途：RTT 测量、PAWS（防序号回绕）、空闲判定。

**⑨ PSH**：带数据且希望立刻交给应用的包置 PSH（4857/5175/5180/5183）。
PSH **不是**"最后一段"——5183 也是 PSH，后面还有 FIN。

**⑩ 分段与重组**：上行 1 段 966 字节；下行 5 段（408/22528×3/14078）。
TCP 交付给应用的是字节流，分段边界不可见。本流各段都在 65535 MTU 内且无乱序，Wireshark **没有触发** `[TCP PDU reassembled in N]` 标注（同文件 `tcp.stream eq 87` 有实例可对照）。

**⑪ 四次挥手与 TIME_WAIT**

```
5194 C→S  FIN,ACK   (seq 967)      C 进 FIN_WAIT_1
5204 S→C  FIN,ACK   (ack 968)      S 进 CLOSE_WAIT→LAST_ACK；C 进 FIN_WAIT_2
5205 C→S  ACK       (ack 82072)    C 进 TIME_WAIT，S 进 CLOSED
```

握手 3 次而挥手 4 次：握手里 SYN+ACK 可合并；挥手里 ACK 和 FIN 通常不能合并（收到 FIN 时本端数据还没发完）。
TIME_WAIT 必须存在 2MSL：① 保证最后一个 ACK 能重传；② 让残留旧报文消散，避免污染相同四元组的新连接。

**⑫ 校验和**：`tcp.checksum.status = 2`（Good），18 包全部由 Wireshark 重算验证通过。
TCP 校验和覆盖**伪首部**（源/目的 IP、协议号、TCP 长度）+ 头 + 载荷，伪首部用于防止"IP 头改错地址但校验还过"的错投。

**⑬ Keepalive 与 RST（同包真实样本）**
- **Keepalive 真实样本 = `tcp.stream eq 93`**：空闲连接上双方每隔 **15.04 秒**各发一个探测包，
  序号用 `snd.nxt − 1`（老序号）。帧 2253 探测包序号 2844697204 比正常数据序号 2844697205 小 1。
  TSval 逐轮推进：549957760 → 549972800 → 549987840 → 550002880 → 550017920 → 550032960，间隔恒定 15040 ms。
- **同一机制的另一种标注 = `tcp.stream eq 18`**：周期同样恒定 15040 ms，但因 seq/ack 完全重复被标成 `[TCP Dup ACK]`。
  **看到规律性重复 ACK，先想到 keepalive，而不是丢包。**
- 同包另有 **59 个 RST**：连接被异常中止的典型标志。

### 1.5 实测 RTT

`tcp.analysis.ack_rtt`：4858 = **3 µs**，5176 = **5 µs**，5184 = **16 µs**，5204 = **617 µs**，5205 = **4 µs**。
本机环回，零时延——这也是为什么这个包里重传/拥塞/乱序全部为零。

---

## 第 2 部分 样本二：机房 Diameter —— BDP 与窗口缩放的动机

### 2.1 样本与过滤器

**tcp.stream = 26**：`192.168.220.82:3736 ↔ 192.168.220.70:3868`（跨设备，Diameter 端口 3868），1216 包 / 82.788 秒。

```
ip.addr == 192.168.220.70 && tcp.port == 3868
```

### 2.2 BDP 是什么

**BDP（Bandwidth-Delay Product，带宽时延积）= 带宽 × 时延**，单位是**字节**。

把它想成一根水管：带宽是出水速度（字节/秒），RTT 是水来回跑一趟的时间（秒）。
**管子里能同时装多少水 = 带宽 × RTT**。TCP 要把管子填满，**发送窗口必须 ≥ BDP**，否则利用率 = 窗口 / BDP。

关键推论（16 位窗口的硬约束）：

```
单连接可达带宽上限 = 有效接收窗口 / RTT ≤ 65535 字节 / RTT
```

### 2.3 实测画像

**RTT 分布**（`tcp.analysis.ack_rtt`，744 个样本）

| 指标 | 数值 |
|---|---|
| min | 0.000006 s（6 µs） |
| **p50** | **0.000090 s（90 µs）** |
| 平均 | 0.002570 s（2.57 ms） |
| p95 | 0.025180 s（25.18 ms） |
| **max** | **0.040065 s（40.065 ms）** |

40.065 ms 高度疑似 **Linux Delayed ACK 定时器上限**（`TCP_DELACK_MAX = 40ms`）：
高 RTT 的帧全是 `192.168.220.82 → .70` 的**纯 ACK**（Len=0），例如帧 4499（`Ack=32469 Win=356 Len=0`）。
正常 ACK 会 piggyback 捎带（所以 p50 只有 90 µs），对端无数据可捎时最多推迟 40 ms。

> **教学点：算 BDP 用哪个 RTT？必须看分布的尾部，不能用平均值甚至最小值。**
> 用 p50 算这条链路毫无压力，用 p95/max 算就致命——真实网络里的 BDP 是**概率事件**。

**通告窗口**

| 方向 | 取值 | 样本数 |
|---|---|---|
| `192.168.220.82:3736`（客户端） | 352 / 353 / 354 / 355 / **356** | 727 |
| `192.168.220.70:3868`（服务端） | **恒定 90** | 489 |

**管道占用（in-flight）与分段**

| 方向 | 最大未确认字节 | 分段数 | 段长 min/max/avg | 总字节 | 吞吐 |
|---|---|---|---|---|---|
| `.70 → .82` | **2676**（帧 3184） | 489 | 120 / 1448 / 655 | 320,096 | 3,866 B/s ≈ 30.9 kbps |
| `.82 → .70` | **1096**（帧 32348） | 285 | 72 / 1096 / 436 | 124,300 | 1,501 B/s ≈ 12.0 kbps |

**质量统计：重传 0 | 重复 ACK 0 | 乱序 0 | 零窗口 0 | 窗口耗尽 0。**

### 2.4 抓包完整性陷阱（本部分的核心推理链）

**现象：SYN 不在抓包里。**
四个核心网抓包中，与 3868 端口相关的 SYN 包数量 = **0**——这些 Diameter 长连接在抓包启动前就已建立。
因此 tshark 报 `tcp.window_size_scalefactor = -1`（"未缩放"），`tcp.options.wscale.shift` 整条流为空。

> ⚠️ **`-1` 是 Wireshark 在"没看到 SYN"时的默认假设，不是事实。**

**矛盾点：如果真是 356 字节窗口，就该出事。**
统计"发送端未确认字节 vs 对端通告窗口"：

```
.70 → .82 方向：in-flight 超过对端通告窗口(356) 的次数 = 313 次
    首个反例：帧 304   in-flight=720  > 356
    最大反例：帧 3184  in-flight=2676 > 356
同时：zero_window = 0（客户端从未通告零窗口），重传 = 0
```

逻辑冲突：Linux 发送端严格尊重对端窗口不会超发；接收端一旦收满 356 字节就该通告零窗口。
实测却是"发了 2676 字节、对方从未喊停" ⇒ **对端有效窗口远大于 356 ⇒ 窗口被缩放过**。

**阳性对照：同一对宿主机、同一套栈，抓到了 SYN。**
`tcp.stream = 87`（`192.168.220.70:58014 → 192.168.220.82:8504`）：

```
帧 2010 (.70 → .82)  SYN      MSS=1460  SACK_PERM  WS 选项: 01 03 03 0b
                                                    └─ kind=3(WS) len=3 shift=0x0b=11 → ×2048
帧 2011 (.82 → .70)  SYN,ACK  MSS=1460  SACK_PERM  WS 选项: 01 03 03 09
                                                    └─ kind=3(WS) len=3 shift=0x09=9  → ×512
帧 2012 (.70 → .82)  ACK      窗口原始值 21 → Wireshark 换算 21 × 2048 = 43008 ✅
```

> **两侧各自使用自己的 shift**，SYN 里通告的窗口值**不缩放**，握手之后才按各自 shift 换算。
> `.70` 用 11（×2048），`.82` 用 9（×512）——同一对设备，shift 不同。

**反推 + 自洽验证（闭环）**

| 通告方 | 头部原始值 | 用对照连接的 shift 换算 | 实际接收窗口 |
|---|---|---|---|
| `.82:3736` | 356 | ×512（.82 的 shift=9） | **182,272 B ≈ 178 KiB** |
| `.70:3868` | 90 | ×2048（.70 的 shift=11） | **184,320 B ≈ 180 KiB** |

- 最大 in-flight **2676 B ≪ 178 KiB** ✅ 不存在超窗
- 对端**从未**通告零窗口 ✅ 合理（缓冲区远没满）
- 零重传 / 零重复 ACK / 零乱序 ✅ 健康

> **硬规矩：没有 SYN，你连"这条连接开没开窗口缩放"都无法从抓包里直接判定。**
> 现场抓包必须包含连接建立阶段，或至少单独抓一次握手。

### 2.5 窗口缩放的动机（定量，用本链路的真实 RTT）

| RTT（本链路实测） | 16 位窗口的单连接上限 | 1 Gbps 需要的 BDP | 需要 shift | shift=11（134,215,680 B 窗口）时的上限 |
|---|---|---|---|---|
| 90 µs（p50） | 5.83 Gbps | 90 KB | 1 | 1.49 Tbps |
| 2.57 ms（平均） | 204 Mbps | 2.57 MB | 6 | 418 Gbps |
| 25.18 ms（p95） | 20.8 Mbps | 25.18 MB | 9 | 42.6 Gbps |
| **40.07 ms（max）** | **13.1 Mbps** | **40.07 MB** | **10** | **26.8 Gbps** |

三条硬结论：

1. **窗口缩放的收益恰好是 2^shift 倍**，前提是"管道真的需要装下超过 65535 字节"。
2. **BDP 要用尾延迟算。** 本链路 p50 毫无压力，p95 之后才致命——**网络的问题总在长尾出现**。
3. **shift 取多少取决于 RTT 与目标带宽的乘积**，不是越大越好：
   shift=11（×2048）→ 最大窗口 134,215,680 B ≈ 128 MiB；shift=14（×16384）→ ≈ 1 GB（RFC 7323 允许 0~14）。

### 2.6 缩放不是万能药

| 量 | 实测值 | 含义 |
|---|---|---|
| 真实接收窗口（.82 侧） | 182,272 B ≈ 178 KiB | 管道能装 178 KiB |
| 实际管道占用 | **2676 B** | 只用了 1.5% |
| 窗口受限的理论上限 | 182,272 B / 2.57 ms ≈ 71 MB/s | 远高于实测 |
| **实测吞吐** | **3.9 kB/s（下行）** | 比理论上限低 **4 个数量级** |

这条连接既不是窗口受限，也不是带宽受限，而是**应用节奏受限**（Cx 请求/响应量本来就小）。

> **窗口缩放只能放大"你真的想要的量"，不能凭空创造接收能力。**
> 接收缓冲区大小、应用读数据的速度，才是硬约束。

这同时解释了为什么 `.82` 长期只通告 356（换算后 178 KiB）、`.70` 恒定通告 90（180 KiB）：
**接收缓冲区可用空间长期就是这么大**——一来一回的 Cx 事务，读完一个才处理下一个。
**通告窗口小 = 接收端应用慢（或 buffer 配得小），不是 TCP 的毛病。**

---

## 第 3 部分 样本三：跨广域 SIP —— 窗口缩放的代价

### 3.1 样本与过滤器

**tcp.stream = 208**：`90.0.66.149:44945 ↔ 192.168.220.82:5060`，14 包 / 33.32 秒。
对端 `90.0.66.149` 是公网地址的远端信令对端，本端 `192.168.220.82` 是 IMS/SBC 节点。
业务：**SIP REGISTER** → **401 Unauthorized** → 本端主动关闭（FIN 重传 3 次 → 对端 RST）。

```
ip.addr == 90.0.66.149 && tcp
ip.addr == 90.0.66.149 && tcp.port == 44945     # 只看主教材这条
```

> `90.0.66.149` **只出现在 IMS 抓包里**，两个 45G 核心网包中命中数为 0。

### 3.2 握手的两种 shift（原始字节）

```
帧 12960  对端 SYN   90.0.66.149:44945 → 192.168.220.82:5060
  0024  af 91 13 c4 74 45 5e b2  |....tE^.|   srcport 44945 | dstport 5060
        00 00 00 00 80 02 40 00  |......@.|   seq 1950703282 | ack 0
  0034  61 db 00 00 02 04 05 14  |a.......|   offset/flags 0x80/0x02(SYN) | Win 0x4000=16384 | CkSum | Urgent
        04 02 03 03 00 00 00 00  |........|   MSS(02 04) 05 14 = 1300 | SACK_PERM(04 02) | WS(03 03) shift=00
                                                 └──────── shift = 0 → 倍数 2^0 = 1，缩放等于关闭

帧 12961  本端 SYN+ACK  192.168.220.82:5060 → 90.0.66.149:44945
  0024  13 c4 af 91 62 5f b2 13  |....b_..|
        74 45 5e b3 80 12 72 10  |tE^...r.|
  0034  18 a1 00 00 02 04 05 b4  |........|   Win 0x7210 = 29200 | MSS 05 b4 = 1460
        01 01 04 02 01 03 03 05  |........|   NOP NOP | SACK_PERM | NOP | WS(03 03) shift=05
                                                 └──────── shift = 5 → 倍数 2^5 = 32
```

**两侧参数对照（26 条连接里 20 条 SYN 全部一致，无一例外）**

| 参数 | 对端 90.0.66.149 | 本端 192.168.220.82 |
|---|---|---|
| MSS | **1300** | **1460** |
| **Window Scale shift** | **0（×1，等于关闭）** | **5（×32）** |
| SYN 里的通告窗口 | 16384（**不缩放**） | 29200（握手后按 ×32 生效 → 934,400 B） |
| SACK Permitted | 有 | 有 |
| **Timestamp** | **不提供** | 本端也不启用 |

> **shift 不是随机的，是两套栈各自的固定策略。**
> "一方开、一方不开"的组合非常常见：对端往往是老版本设备或刻意关闭（`tcp_window_scaling=0`）。

### 3.3 真实 RTT：20~30 毫秒

这条连接**没有 Timestamp 选项**，RTT 只能靠 ACK 时序：
取"我方发出的数据"到"对端确认它"的时间差。

| 事件 | 帧 | 相对时刻 | 间隔 |
|---|---|---|---|
| 本端发 SYN+ACK | 12961 | +0.029 ms | — |
| **对端 ACK** | 12965 | +32.829 ms | **RTT = 32.80 ms** |
| 本端发 401（840 B） | 13003 | +123.061 ms | — |
| **对端 ACK** | 13018 | +152.590 ms | **RTT = 29.53 ms** |

**26 条连接汇总**

| min | p50 | 平均 | max |
|---|---|---|---|
| 0.05 ms | **21.03 ms** | 25.96 ms | **119.63 ms** |

> 对比样本二（同一台 .82 到机房内 .70）：RTT p50 = **90 µs**。
> **广域路径的 RTT 是机房内的 234 倍**，尾延迟 119.63 ms 更是机房内最大值（40 ms）的 3 倍。

### 3.4 真实 BDP 代价：这条连接只能跑 6.23 Mbps

**对端通告窗口实测：恒定 16384，从不缩放。**

```
对端(90.0.66.149)通告窗口取值分布：
  16384 × 103 次   ← 几乎恒定
  15084 / 15544 / 15543 / 15298 / 15969 / 15297 / 15968 …  ← 只是可用空间的小幅波动
全部 ≤ 16384，因为 scale = 1，没有任何放大
```

代入 BDP 公式：

| RTT（实测） | 对端窗口 16384 B 的单连接上限 | 折合 |
|---|---|---|
| 21.03 ms（p50） | 16384 / 0.02103 = 779,077 B/s | **6.23 Mbps** |
| 25.96 ms（平均） | 631,126 B/s | **5.05 Mbps** |
| 119.63 ms（最大） | 136,951 B/s | **1.10 Mbps** |

> **这就是窗口缩放最真实的动机**——不是教科书上的假设，而是正在跑的生产信令：
> 对端只有 **16 KB** 接收窗口，关在一条 **21 ms** 的广域路径上，
> **单条 TCP 连接上限就是 6.23 Mbps**，而这个上限由对端配置决定，我方无权调整。
> 样本二里"65535 字节在 40 ms RTT 下只够 13 Mbps"的纸面结论，在这里被真实数据坐实：
> **16 KB + 21 ms = 6.23 Mbps。**

**如果对端开了缩放**

| 对端若采用 | 有效窗口 | @21.03ms 单连接上限 | 相对现状 |
|---|---|---|---|
| **shift=0（现状）** | 16,384 B | **6.23 Mbps** | 1× |
| shift=5（与我方相同） | 524,288 B | 199.4 Mbps | **32×** |
| shift=9 | 8,388,608 B | 3.19 Gbps | **512×** |
| shift=11 | 33,554,432 B | 12.76 Gbps | **2048×** |

> **1 Gbps @ 21 ms 需要 BDP = 21 MB。** 对端实际通告的原始值只有 **16384**，
> 要撑到 21 MB 需要 **shift ≥ 11**（16384 × 2048 = 33.5 MB）；
> 若对端把原始值提到 65535，则 shift ≥ 9 即可（65535 × 512 = 33.5 MB）。
> 也就是说：**光有 shift 还不够，原始窗口值也要一起提**——这正是 `tcp_rmem` 要调的原因。
>
> 我方已经开了 shift=5（934,400 B 有效窗口 → @21 ms = **355 Mbps**），
> 而真正卡住这条链路的是**对端的 16 KB**——**窗口缩放是双边协商，单边发力无效**。

### 3.5 三个现场细节

**① MSS 不对称：1300 vs 1460**
取**双方较小值 1300** 生效——所以对端每个数据段正好 **1300 字节 = 它的 MSS**（帧 12968 `tcp.len = 1300`）。
1300 是"隧道内 MTU 1348 减 40 字节固定头"的保守取值，说明对端按**穿隧道的路径**算 MSS，而本端按物理口算。

**② 对端不提供 Timestamp → 整条连接没有 TS**
对端 SYN 选项区只有 `MSS / SACK_PERM / WS(shift=0)`，**没有 `08 0a`**。
按 RFC 7323，**只有双方都提供才启用时间戳** → 本端也不启用。后果：
❌ 不能用 `TSval/TSecr` 测 RTT；❌ 没有 **PAWS**；❌ 没有时间戳辅助的 keepalive 判定。

> **RTT 的测量手段本身，就是连接能力的镜子。**
> 样本一/二能直接读 TS 差值，样本三必须自己配对 ACK——因为对端连时间戳都不给。

**③ FIN 连续重传 3 次，最后被对端 RST 终结**

```
25539  +32,124.314 ms  本端 FIN,ACK          （连接空闲 32 秒后本端想关）
25669  +32,355.988 ms  [TCP Retransmission]   间隔 +231.674 ms
25756  +32,587.991 ms  [TCP Retransmission]   间隔 +232.003 ms
25892  +33,052.989 ms  [TCP Retransmission]   间隔 +464.998 ms   ← 指数退避
26005  +33,320.077 ms  对端 [RST]             距首个 FIN +1,195.763 ms
```

- **RTO ≈ 232 ms**，后续翻倍（232 → 232 → 465）。Linux 最小 RTO 是 200 ms，
  30 ms 的 RTT 本该算出更小的 RTO，被下限夹住——**这是 RTO 的下限，不是路径的真实需求**。
- 对端**始终没有 ACK 这个 FIN**，1.2 秒后直接回 **RST**：对端早就把这个连接从 TCB 表删了。
- 同型连接 `192.168.220.82:25060 ↔ 90.0.66.149:44962` 呈现完全一样的
  "FIN 重传 3 次 → 对端 RST" 模式，说明这是**对端侧的连接清理策略**（idle 超时直接删表项），不是偶发丢包。

> **RTO 有下限，所以"小 RTT + 大 RTO"是常态。**
> 一条 21 ms RTT 的广域链路真丢了包，232 ms 的 RTO 意味着**每个丢包包都要等 0.23 秒**。

### 3.6 一个必须打折扣的地方

对端包 **TTL = 255**、本端包 **TTL = 64** → 这批"公网 IP"流量是安全网关解封装后重写 TTL 的，
**TCP 层看到的是网关内侧的路径，不等于真实公网路径**。
用这份抓包评估真实广域 BDP 时必须注意；要拿真实 WAN RTT，得抓在公网侧或网关外侧。

---

## 第 4 部分 三张对比表

### 表 4-1 三条流的总览

| | 样本一：环回 HTTP | 样本二：机房 Diameter | 样本三：跨广域 SIP |
|---|---|---|---|
| 流编号（原始包） | stream 137 | stream 26 | stream 208 |
| 源文件 | `45G20261126-155853-any(1).pcap` | 同左 | `IMS-20261126-161520-any(1).pcap` |
| 路径 | `127.0.0.1` 环回 | `.82 ↔ .70` 机房内 | `.82 ↔ 90.0.66.149` 广域 |
| 应用 | HTTP / gunicorn | Diameter Cx（端口 3868） | SIP REGISTER（端口 5060） |
| 包数 / 时长 | 18 包 / 0.1 s | 1216 包 / 82.8 s | 14 包 / 33.3 s |
| **RTT** | 3~16 µs | p50 **90 µs** / 尾 40.07 ms | p50 **21.03 ms** / max 119.63 ms |
| 本端 WS shift | 11（×2048） | 11（推断） | **5（×32）** |
| **对端 WS shift** | 11 | 9（推断） | **0（缩放关闭）** |
| SYN 是否在包内 | ✅ | ❌ | ✅ |
| 对端有效窗口 | 456 KiB | 178 KiB | **16 KiB** |
| 管道占用 in-flight | — | 2676 B | 2676 B（同量级） |
| **单连接上限** | — | 2.02 GB/s @p50 | **0.78 MB/s = 6.23 Mbps** |
| MSS | 65495（环回 MTU） | 1460 | 本端 1460 / **对端 1300** |
| Timestamp | 双方有 | 有 | **对端不提供 → 无 TS** |
| 异常 | 无 | 无 | **FIN 重传 3 次 → 对端 RST** |
| 丢包 / 重传 | 0 | 0 | 0（但有 FIN 重传与 RST） |

### 表 4-2 窗口缩放协商与换算

| 链路 | 角色 | SYN 里的 shift | 缩放倍数 | 头部原始窗口 | **有效窗口** | 换算验证 |
|---|---|---|---|---|---|---|
| 样本一 | 本端 .70 | 11 | 2^11 = 2048 | 22 → 228 | 45,056 → 466,944 B | Wireshark `Win=45056` ✅ |
| 样本一 | 对端 | 11 | 2048 | 43690（SYN 不缩放） | 43690 | — |
| 样本二 | 本端 .70 | 11（对照连接实测） | 2048 | 90 | **184,320 B (180 KiB)** | in-flight 2676 « 180 KiB ✅ |
| 样本二 | 对端 .82 | 9（对照连接实测） | 512 | 356 | **182,272 B (178 KiB)** | 313 次"超窗"矛盾消解 ✅ |
| 样本三 | 本端 .82 | **5** | 32 | 29200 / 994 | 934,400 / 31,808 B | 帧 12969 `Win=31808` ✅ |
| 样本三 | **对端 90.0.66.149** | **0** | **1（关闭）** | 16384 | **16,384 B（16 KiB）** | 103 次恒定 16384 ✅ |

> 换算规则：**SYN/SYN-ACK 里的窗口值不缩放；握手之后才按各自 shift 换算。**

### 表 4-3 BDP 与单连接吞吐上限推演

| 链路 | RTT 取值 | 16 位窗口上限 | 该链路的有效窗口 | 实际单连接上限 | 相对差距 |
|---|---|---|---|---|---|
| 样本一（环回） | ~0.003 ms | 极小值 | 45,056 → 466,944 B | 受环回带宽限制 | — |
| 样本二 @p50 | 0.090 ms | 728.17 MB/s (5.83 Gbps) | 182,272 B | **2.02 GB/s** | — |
| 样本二 @尾 40.07 ms | 40.065 ms | 1.64 MB/s (13.1 Mbps) | 182,272 B | 4.56 MB/s (36.5 Mbps) | 尾延迟是 p50 的 **233 倍** |
| 样本三 @p50 | 21.03 ms | 779.08 KB/s (**6.23 Mbps**) | 16,384 B | **0.78 MB/s (6.23 Mbps)** | 现状 |
| 样本三 @p50 | 21.03 ms | 同上 | 若对端 shift=5 → 524,288 B | 24.93 MB/s (**199.4 Mbps**) | **32×** |
| 样本三 @p50 | 21.03 ms | 同上 | 若对端 shift=11 → 33,554,432 B | 1.60 GB/s (**12.76 Gbps**) | **2048×** |

**三个量级差异**

| 对比项 | 倍数 |
|---|---|
| RTT：广域 21.03 ms ÷ 机房 90 µs | **234×** |
| 对端有效窗口：机房 178 KiB ÷ 广域 16 KiB | **11×**（广域更小） |
| **单连接吞吐上限：机房 2.02 GB/s ÷ 广域 0.78 MB/s** | **2600×** |

> **本系列落点**：窗口大一点、缩放开一点，听上去是"多给几十 MB"的配置问题；
> 但在同一条广域路径上，**"对端关掉窗口缩放"这一个开关，就把单连接上限从 200 Mbps 压到了 6.23 Mbps**，
> 而这个开关**我方无权修改**。
> 样本二里"缩放只能放大你真的想要的量"是**能力**问题，
> 样本三里"对端没开缩放"是**协商**问题——前者靠自己调，后者只能靠对齐。

---

## 第 5 部分 统一 tshark 实验清单

> 变量约定：`P45` = `45G20261126-155853-any(1).pcap`，`PIMS` = `IMS-20261126-161520-any(1).pcap`
> 下列命令可直接复制执行，每条都标注了**看什么**。

### 5.1 定位与身份（每条链路的起点）

```bash
# 【样本一】锁定这条完整生命周期的流
tshark -r $P45 -Y "tcp.stream==137" -T fields -e frame.number -e tcp.flags.str -e tcp.seq_raw -e tcp.ack_raw -e tcp.len
# 看：18 个包，SYN → SYN,ACK → ACK → ... → FIN,ACK → FIN,ACK → ACK

# 【样本二】跨设备 Diameter 长连接（不看流号也能定位）
tshark -r $P45 -Y "ip.addr==192.168.220.70 && tcp.port==3868" -T fields -e tcp.stream | sort -u
# 看：全部流都指向 3868

# 【样本三】跨广域 SIP
tshark -r $PIMS -Y "ip.addr==90.0.66.149 && tcp" -T fields -e tcp.stream | sort -u
# 看：26 条连接；确认它只出现在 IMS 包
tshark -r $P45 -Y "ip.addr==90.0.66.149" | wc -l          # → 0
```

### 5.2 序号与确认号

```bash
# 相对序号 vs 绝对序号（-e tcp.seq 是相对值）
tshark -r $P45 -Y "tcp.stream==137" -T fields -e frame.number -e tcp.seq -e tcp.seq_raw -e tcp.ack -e tcp.ack_raw

# 确认号是"期望的下一个字节"：看 4857 发 966 字节后 4858 的 ack
tshark -r $P45 -Y "frame.number==4857 || frame.number==4858" -T fields -e frame.number -e tcp.seq_raw -e tcp.ack_raw -e tcp.len
# 看：4857 len=966，4858 ack = 4857.seq+966 → 确认号 = 已收字节 + 1

# FIN / SYN 各占 1 个序号
tshark -r $P45 -Y "tcp.stream==137 && (tcp.flags.fin==1 || tcp.flags.syn==1)" -T fields -e frame.number -e tcp.flags.str -e tcp.seq -e tcp.nxtseq
```

### 5.3 窗口与窗口缩放（核心）

```bash
# 原始 16 位窗口 + 缩放倍数（乘起来才是真实窗口）
tshark -r $P45 -Y "tcp.stream==137" -T fields -e frame.number -e tcp.window_size_value -e tcp.window_size_scalefactor

# 只挑"纯 ACK + 窗口放大"的包（流控教材核心）
tshark -r $P45 -Y "tcp.stream==137 && tcp.len==0 && tcp.ack_raw==3436187275" -T fields -e frame.number -e tcp.ack_raw -e tcp.window_size_value -e tcp.window_size_scalefactor

# 握手里的 WS 选项：两侧 shift 各是多少
tshark -r $P45 -Y "tcp.stream==87 && tcp.flags.syn==1" -T fields -e frame.number -e ip.src -e tcp.options.wscale.shift -e tcp.window_size_value
# 看：.70 shift=11，.82 shift=9

# 样本三：一边 shift=0 一边 shift=5，20 条连接全部如此
tshark -r $PIMS -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==90.0.66.149" -T fields -e tcp.options.mss_val -e tcp.options.wscale.shift -e tcp.window_size_value | sort | uniq -c
tshark -r $PIMS -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.dst==90.0.66.149" -T fields -e tcp.options.mss_val -e tcp.options.wscale.shift -e tcp.window_size_value | sort | uniq -c

# 对端窗口是否被缩放：取值集合（≤16384 说明 scale=1）
tshark -r $PIMS -Y "ip.src==90.0.66.149 && tcp.window_size_value>0" -T fields -e tcp.window_size_value | sort -n | uniq -c

# 缩放状态不可判定时的反证：in-flight 与通告窗口
#   思路：统计"发送端未确认字节 > 对端通告窗口"的次数；再查 zero_window 是否为 0
tshark -r $P45 -Y "tcp.stream==26 && tcp.analysis.zero_window" | wc -l          # → 0
tshark -r $P45 -Y "tcp.stream==26" -T fields -e frame.number -e ip.src -e tcp.seq_raw -e tcp.ack_raw -e tcp.len | head -40
```

### 5.4 RTT 与时间戳

```bash
# Wireshark 自算的 RTT 样本
tshark -r $P45 -Y "tcp.stream==26 && tcp.analysis.ack_rtt" -T fields -e frame.number -e tcp.analysis.ack_rtt | sort -t$'\t' -k2 -g | head -3
tshark -r $P45 -Y "tcp.stream==26 && tcp.analysis.ack_rtt>0.01" -T fields -e frame.number -e ip.src -e tcp.len -e tcp.analysis.ack_rtt
# 看：RTT 尾部 40ms 的全是 Len=0 的纯 ACK → Delayed ACK

# 时间戳推进 ≈ 墙上时间差
tshark -r $P45 -Y "frame.number==4857 || frame.number==5176" -T fields -e frame.number -e frame.time_epoch -e tcp.options.timestamp.tsval
# 看：Δepoch=99.035ms，ΔTSval=+99ms

# 没有 Timestamp 的连接（样本三）：确认整条流都没有 TS
tshark -r $PIMS -Y "tcp.flags.syn==1 && tcp.options.timestamp.tsval" -T fields -e ip.src | sort | uniq -c
tshark -r $PIMS -Y "tcp.port==44945 && ip.addr==192.168.220.82" -T fields -e frame.number -e frame.time_epoch -e ip.src -e tcp.len -e tcp.ack_raw
# 看：自己配对"我方数据 → 对端 ACK"求 RTT
```

### 5.5 异常检测

```bash
# 全量扫异常（换个抓包直接复用）
tshark -r $P45 -Y "tcp.analysis.retransmission" | wc -l
tshark -r $P45 -Y "tcp.analysis.duplicate_ack" | wc -l
tshark -r $P45 -Y "tcp.analysis.zero_window" | wc -l
tshark -r $P45 -Y "tcp.analysis.out_of_order" | wc -l
tshark -r $P45 -Y "tcp.analysis.window_full" | wc -l
tshark -r $P45 -Y "tcp.analysis.keep_alive" | wc -l
tshark -r $P45 -Y "tcp.flags.reset==1" | wc -l

# Keepalive 周期（TSval 步进恒定 15040ms）
tshark -r $P45 -Y "tcp.stream==93" -T fields -e frame.number -e tcp.options.timestamp.tsval

# 规律性重复 ACK 先想到 keepalive
tshark -r $P45 -Y "tcp.stream==18" -T fields -e frame.number -e tcp.options.timestamp.tsval -e _ws.col.Info

# FIN 重传与 RTO 退避
tshark -r $PIMS -Y "tcp.port==44945 && ip.addr==192.168.220.82 && tcp.flags.fin==1" -T fields -e frame.number -e frame.time_epoch -e tcp.analysis.retransmission -e _ws.col.Info
# 看：间隔 231.674 / 232.003 / 464.998 ms → 指数退避

# 校验和（全部 Good = 2）
tshark -r $P45 -Y "tcp.stream==137" -T fields -e tcp.checksum.status | sort | uniq -c
```

### 5.6 应用层交叉验证

```bash
# HTTP 响应体长度 vs TCP 分段之和（字节级闭合）
tshark -r $P45 -Y "tcp.stream==137 && http" -T fields -e frame.number -e http.response.code -e http.content_length -e http.server
tshark -r $P45 -Y "tcp.stream==137 && tcp.srcport==8080 && tcp.len>0" -T fields -e frame.number -e tcp.len
# 看：81662 = 22528*3 + 14078，首段 408 字节是响应头

# Diameter 命令
tshark -r $P45 -Y "diameter && tcp" -T fields -e frame.number -e tcp.stream -e diameter.cmd.code -e _ws.col.Info

# SIP 消息
tshark -r $PIMS -Y "tcp.port==44945 && sip" -T fields -e frame.number -e sip.Method -e sip.Status-Code -e sip.CSeq
```

### 5.7 导出与复用

```bash
# 导出过滤后的教学 pcap
tshark -r $P45 -w TCP_teaching_stream137.pcap      -Y "tcp.stream==137"
tshark -r $P45 -w TCP_teaching_diameter_stream26.pcap -Y "tcp.stream==26"
tshark -r $P45 -w TCP_teaching_wscontrol_stream87.pcap -Y "tcp.stream==87"
tshark -r $PIMS -w TCP_teaching_wan_sip_44945.pcap  -Y "ip.addr==90.0.66.149 && tcp.port==44945"
tshark -r $PIMS -w TCP_teaching_wan_all26.pcap      -Y "tcp && ip.addr==90.0.66.149"

# 逐包原始字节（-x）；注意 hex dump 里 ASCII 列会被误读，务必按偏移裁剪
tshark -r $P45 -Y "frame.number==4854" -x

# 逐字段解释（-V）：解 5GMM cause、HTTP 头等
tshark -r $P45 -Y "frame.number==4854" -V

# 查字段是否存在（4.6 版没有 frame.raw / tcp.header_len）
tshark -G fields | grep -i "tcp.window"
```

---

## 附录 A TCP 状态机全表

| 状态 | 含义 | 关键动作 |
|---|---|---|
| CLOSED | 初始/最终 | 发 SYN → SYN-SENT；收到 SYN → SYN-RECEIVED |
| LISTEN | 服务端被动监听 | 收到 SYN → SYN-RECEIVED |
| SYN-SENT | 主动打开已发 SYN | 收到 SYN+ACK → ESTABLISHED；收到 RST → CLOSED |
| SYN-RECEIVED | 已发 SYN+ACK 等 ACK | 收到 ACK → ESTABLISHED |
| ESTABLISHED | 数据传输态 | 发 FIN → FIN-WAIT-1 / CLOSE-WAIT |
| FIN-WAIT-1 | 本端已发 FIN，等 ACK/FIN | 收到 ACK → FIN-WAIT-2；收到 FIN+ACK → TIME-WAIT |
| FIN-WAIT-2 | 已收到对本端 FIN 的 ACK，等对端 FIN | 收到 FIN → TIME-WAIT |
| CLOSE-WAIT | 收到对端 FIN，本端应用还没关闭 | 发 FIN → LAST-ACK |
| CLOSING | 几乎不用（对端 FIN 与本端 FIN 交叉到达） | 收到 ACK → TIME-WAIT |
| TIME-WAIT | 主动关闭方，等 2MSL | 超时 → CLOSED |
| LAST-ACK | 本端已发 FIN，等最终 ACK | 收到 ACK → CLOSED |

**样本一实际路径**

```
C:  CLOSED → SYN-SENT →(收到 SYN+ACK)→ ESTABLISHED →(发FIN)→ FIN-WAIT-1
    →(收到FIN+ACK)→ FIN-WAIT-2 →(收到ACK)→ TIME-WAIT →(2MSL)→ CLOSED
S:  LISTEN →(收到SYN)→ SYN-RECEIVED →(发SYN+ACK)→ ESTABLISHED
    →(收到FIN)→ CLOSE-WAIT →(发FIN)→ LAST-ACK →(收到ACK)→ CLOSED
```

## 附录 B 窗口缩放速算表

```
有效窗口 = 头部原始值 × 2^shift
单连接上限 = 有效窗口 / RTT
需要 shift 时：shift ≥ ceil(log2(目标BDP / 原始窗口值))
```

| shift | 倍数 | 原始值 16384 时 | 原始值 65535 时 |
|---|---|---|---|
| 0 | 1 | 16 KB | 64 KB |
| 5 | 32 | 512 KB | 2 MB |
| 9 | 512 | 8 MB | 32 MB |
| 10 | 1024 | 16 MB | 64 MB |
| 11 | 2048 | 32 MB | 128 MiB |
| 14 | 16384 | 256 MB | 1 GB |

**16 位窗口能撑的单连接带宽**

| RTT | 65535 B 上限 |
|---|---|
| 90 µs | 5.83 Gbps |
| 1 ms | 524 Mbps |
| 10 ms | 52.4 Mbps |
| 21 ms | 25.0 Mbps |
| 40 ms | 13.1 Mbps |

## 附录 C Wireshark TCP 过滤符速查

| 目的 | 过滤表达式 |
|---|---|
| 主动打开（第一次 SYN） | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| 被动打开（第二次 SYN） | `tcp.flags.syn == 1 && tcp.flags.ack == 1` |
| 挥手 | `tcp.flags.fin == 1` |
| 异常中断 | `tcp.flags.reset == 1` |
| 纯 ACK（无数据） | `tcp.len == 0 && tcp.flags.ack == 1` |
| 重传 | `tcp.analysis.retransmission` |
| 快重传 | `tcp.analysis.fast_retransmission` |
| 重复 ACK | `tcp.analysis.duplicate_ack` |
| 零窗口 | `tcp.analysis.zero_window` |
| 窗口耗尽 | `tcp.analysis.window_full` |
| 乱序 | `tcp.analysis.out_of_order` |
| Keepalive 探测 | `tcp.analysis.keep_alive` |
| 校验和错误 | `tcp.checksum.status == 1` |
| 带 TCP 选项 | `tcp.options.mss_val` / `tcp.options.wscale.shift` / `tcp.options.timestamp.tsval` / `tcp.options.sack_perm` |
| SACK 块出现 | `tcp.options.sack.count > 0` |
| RTT | `tcp.analysis.ack_rtt` |
| 握手（找 WS 协商） | `tcp.flags.syn == 1` |

## 附录 D 工程结论清单

1. **抓包规范**：抓 TCP 连接**必须包含握手**，否则窗口缩放状态、MTU/MSS 协商、是否 SACK 全都判不了。
   本系列样本二里，4 个抓包文件的 3868 端口 **0 个 SYN**，是典型反例。
2. **判断"是否小窗口/窗口受限"的三步法**：
   - 第 1 步：`tcp.window_size_scalefactor` 是否为 -1（是 → 先去找 SYN 或同栈其它连接外推）；
   - 第 2 步：算 **in-flight（snd.nxt − peer_ack）** 与 **对端通告窗口** 的比值，比值 ≫1 说明窗口被缩放过；
   - 第 3 步：查 `tcp.analysis.zero_window` 是否为 0 —— 为 0 且 in-flight 大 ⇒ 对端缓冲区远没满 ⇒ 窗口被缩放过。
3. **抓包点的位置决定你看到的"广域网"**：对端 TTL=255、本端 TTL=64 ⇒ 网关内侧路径，不是真实公网。
4. **RTO 下限 200 ms 会在广域链路上放大丢包代价**：一个丢包的代价是 232 ms 起步。
5. **窗口缩放是双边协商，短板决定上限**：同一 21 ms 广域路径上，我方 shift=5（934 KB）、对端 shift=0（16 KB），
   最终上限由对端决定（6.23 Mbps）。与其调本地 `tcp_rmem`，**先确认对端协商了什么**。
6. **通告窗口小的真正含义**：通告窗口小 = 接收端应用慢（或 buffer 配得小），不是 TCP 的毛病。
7. **"关闭卡住 + 多次重传 + 最后 RST"**：先怀疑对端 idle 超时清表项，而不是自己的网络。
8. **与 5G 的关系**：N2 面（NGAP）走的是 **SCTP**（TSN 代替序号、独立拥塞控制），
   本书的 TCP 方法论适用于 N11/N12 的 HTTP2、Cx 的 Diameter、OAM 的 HTTP 这三个面。

---

*本书所有数字均来自对现场抓包的实际解码（tshark 4.6.6），原始字节见配套 hexdump 文件；*
*推导链条（shift 外推 → 窗口换算 → in-flight/零窗口交叉验证 → RTT 配对）可按第 5 部分命令逐条复现。*
