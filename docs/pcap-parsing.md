# pcap 解析与 802.11 帧解码

本文说明从二进制字节到 `PcapFrame` 对象的完整过程，包括文件格式识别、Radiotap 逐 bit 解码、802.11 帧头解析和频段推导。

## 1. 文件格式识别

pcap 家族有两种主流格式，靠文件头魔数区分：

| 魔数（小端读） | 含义 | 处理 |
|---|---|---|
| `0xa1b2c3d4` | 经典 pcap，小端 | `parsePcap` 主循环 |
| `0xd4c3b2a1` | 经典 pcap，大端 | 同上，`le=false` |
| `0x0a0d0d0a` | pcapng | 转 `parsePcapNg` |

魔数不匹配直接抛错，不尝试猜测——猜错会解析出满屏垃圾帧，比明确报错更难排查。

### 经典 pcap 结构

```
[24 字节全局头]
  magic(4) version(4) thiszone(4) sigfigs(4) snaplen(4) network(4)
                                                          └─ linktype

[帧记录 × N]
  ts_sec(4) ts_usec(4) incl_len(4) orig_len(4) data(incl_len)
```

`incl_len < orig_len` 说明帧被 snaplen 截断，标记 `truncated` 状态。

### pcapng 结构

pcapng 是块结构，每块有 `Block Type(4) Block Total Length(4) Body Length(4)`。本项目只处理 EPB（Enhanced Packet Block，type=6），其余块（SHB/IDB/NRB）跳过。

EPB 的数据区偏移不固定（取决于 interface 数量和 options），解析时把实际数据区偏移存到 `f._ngDataOff`，供 `getFrameBytes` 回读时使用。

## 2. linktype 与 Radiotap

`linktype` 决定帧数据的起始格式：

| linktype | 含义 | 处理 |
|---|---|---|
| 0 | 裸 802.11 | 直接从字节 0 解 802.11 帧头 |
| 127 | Radiotap + 802.11 | 先解 Radiotap 头，再解 802.11 |
| 105 | 802.11 + AVS | 同 127，AVS 部分忽略 |
| 147 | Prism Header | 按 Prism 头长度跳过 |

绝大多数 WiFi 抓包是 linktype 127。

## 3. Radiotap 逐 bit 解码

Radiotap 是 WiFi 抓包的事实标准头格式，设计上允许任意字段组合，靠 present bitmap 声明哪些字段存在。

### 3.1 头部结构

```
version(1) pad(1) len(2) present(4) [present_ext(4)...] [字段数据...]
```

`present` 是位图，bit N 置位表示第 N 号字段存在。若 bit 31 置位，说明还有扩展 present 字，继续读下一个 4 字节。

### 3.2 字段对齐规则

**这是最容易出错的地方**。每个字段有自己的对齐要求（1/2/4/8 字节），读取前必须把游标对齐到该字段的边界：

```ts
const align = (p: number, n: number) => (p + n - 1) & ~(n - 1);
```

不对齐会导致后续所有字段错位，解出来的信号强度、信道全是垃圾值。

### 3.3 本项目解析的字段

| bit | 字段 | 对齐 | 用途 |
|---|---|---|---|
| 0 | TSFT | 8 | 忽略 |
| 1 | Flags | 1 | bit2 = FCS 错误 → `bad-fcs` |
| 2 | Rate | 1 | 空口速率 → `rateKbps` |
| 3 | Channel | 2 | 频点 + 信道 → `channelFreqMHz` / `channel` |
| 4 | FHSS | 2 | 忽略 |
| 5 | dBm AntSignal | 1 | 信号强度 → `signalDbmHint` |
| 6 | dBm AntNoise | 1 | 噪声底 → `noiseDbm` |
| 11 | MCS | 1 | MCS 索引 → `mcsIndex` |

### 3.4 信道字段的坑

Radiotap 的 Channel 字段按规范是「中心频点(MHz) + 标志位」，但部分抓包工具会直接写信道号。判定规则：

```ts
// 频点 ≥ 5000 视为 MHz，需换算信道；否则当作信道号原样使用
```

## 4. 频段推导

`freqToBand(mhz)` 按频点划分频段：

| 频段 | 频点范围 | 说明 |
|---|---|---|
| 2.4G | 2400–2500 MHz | 信道 1–14 |
| 5G | 4910–5885 MHz | 信道 32–177 |
| 6G | 5950–7125 MHz | WiFi 6E/7，信道 1–233 |

`freqOfChannel(ch, f?)` 做反向换算，6GHz 的公式是 `5950 + (ch-1)*5`，与 2.4G/5G 完全不同，不能混用。

频段在解析时打标到 `f.band`，后续 `ap-utilization.ts` 按帧投票得出 AP 的主导频段。

## 5. 802.11 帧头解析

### 5.1 Frame Control 字段

2 字节，按位拆：

```
bit 0-1   Protocol Version
bit 2-3   Type      (0=管理 1=控制 2=数据)
bit 4-7   Subtype
bit 8     ToDS
bit 9     FromDS
bit 10    More Fragments
bit 11    Retry
bit 12    Power Management
bit 13    More Data
bit 14    Protected Frame
bit 15    Order
```

### 5.2 帧头长度

帧头长度取决于 ToDS/FromDS 组合：

| ToDS | FromDS | 地址数 | 帧头长度 |
|---|---|---|---|
| 0 | 0 | 3 | 24 |
| 0 | 1 | 3 | 24 |
| 1 | 0 | 3 | 24 |
| 1 | 1 | 4 | 30 |

QoS 数据帧（subtype ≥ 8）额外加 2 字节 QoS Control，但 4 地址帧保持 30 字节不变：

```ts
if (type === 2 && subtype >= 8 && hdr !== 30) hdr = 26;
```

### 5.3 方向判定

`dir` 字段决定后续 CCMP 解密用哪个地址做 AAD：

- `ToDS=1, FromDS=0` → `ul`（STA → AP）
- `ToDS=0, FromDS=1` → `dl`（AP → STA）
- 其他组合 → `unknown`，解密时跳过

### 5.4 管理帧子类型

| subtype | 帧类型 | 本项目用途 |
|---|---|---|
| 0 | Association Request | 关联流程分析 |
| 1 | Association Response | status code ≠ 0 → `assoc-fail` |
| 2 | Reassociation Request | 同上 |
| 3 | Reassociation Response | 同上 |
| 8 | Beacon | 提取 SSID、RSN IE |
| 11 | Authentication | authAlgo 判定（0=Open 3=SAE 4=OWE） |
| 12 | Deauthentication | → `deauth` |
| 13 | Disassociation | → `deauth` |

**注意**：Authentication 是 subtype 11，不是 1。曾因写成 1 导致 TypeScript 窄化冲突，外层分支条件必须覆盖实际判定的所有子类型值。

### 5.5 RSN IE 解析

Beacon 和 AssocReq 里的 RSN Information Element 携带安全能力：

- **MFPC**（Management Frame Protection Capable）：支持 PMF
- **MFPR**（Management Frame Protection Required）：强制 PMF，WPA3 标志

解析结果写入 `f.pmfCapable` / `f.pmfRequired`，供 AP 利用率面板展示安全等级。

## 6. 流聚合

解析完成后，`buildFlows()` 按 `(staMac, apMac)` 聚合出 `StaApFlow`：

- 帧数、上下行帧数、上下行字节数
- 首末时间戳、持续时长
- 重传次数、异常数
- 健康分（0–100，由异常密度和重传率加权）
- 主导服务（出现最多的 `serviceHint`）
- 平均信号强度

流 ID 格式为 `${staMac}|${apMac}`，全局唯一且可逆。

## 7. 容错设计

解析器对畸形数据采取「跳过并记录」而非「整体失败」：

- 帧记录头不完整 → 停止解析，warnings 记录「文件尾部存在不完整帧」
- 单帧解码抛错 → 跳过该帧，`skippedFrames` 计数 +1
- 错误按消息聚合，`parseErrors` 保留 Top10

这样即使文件尾部损坏，前面 99% 的数据仍可用。UI 的 `ParseDiagnostics` 组件会展示这些统计。
