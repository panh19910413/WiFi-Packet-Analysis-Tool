# 协议依据总表

本文回答一个问题：**应用里每一条分析结论，凭什么说是异常？**

每条结论都必须能追到具体规范条款与判定阈值。代码侧的唯一事实来源是 `src/lib/protocol-basis.ts` 的 `PROTOCOL_BASIS` 表，异常详情卡直接展示该表内容；`tests/protocol-basis.test.ts` 保证它覆盖全部 37 类异常且每条都带可定位的条款号。

## 1. 为什么需要这张表

诊断引擎的结论卡原本只有「为什么」（`CONCLUSION` 表）。但白盒测试和客户评审会追问：

- 这个阈值 30ms 是哪来的？
- 凭什么说 Retry 位就是重传？
- 邻区抢占 12% 的线怎么定的？

只给结论不给依据，等于要求对方相信实现。因此把「规范条款 → 机制 → 本应用判定口径」三段式固化下来，UI 与文档共用同一份数据。

## 2. 空口层（radio）

| 类型 | 规范条款 | 判定口径 |
|---|---|---|
| `weak-signal` | IEEE 802.11-2020 §17.3.10.1（OFDM 接收灵敏度）+ §10.3.2（速率自适应） | Radiotap Antenna Signal < -70dBm；-120dBm 以下视为无效读数 |
| `retry-bit` | IEEE 802.11-2020 §9.2.4.1.1（Frame Control Retry 位）+ §10.22（重传过程） | Frame Control 高字节 bit3（0x08）置位 |
| `bad-fcs` | IEEE 802.11-2020 §9.2.4.8（FCS）+ Radiotap Flags bit6 | Flags bit6 置位 |
| `truncated` | pcap snaplen 规范 + IEEE 802.11-2020 §9.2.4 | `capturedLen < originalLen` |

## 3. 管理帧层（mgmt）

| 类型 | 规范条款 | 判定口径 |
|---|---|---|
| `deauth` | IEEE 802.11-2020 §9.3.3.3 / §9.3.3.5 | subtype 12 / 13 |
| `sae-reject` | IEEE 802.11-2020 §12.4（SAE）+ §9.3.3.7（Status Code） | Auth 帧 authAlgo=3/4 且 status≠0 |
| `assoc-fail` | IEEE 802.11-2020 §9.3.3.6 + §9.4.1.7 | AssocResp status≠0 |
| `eapol-retry` | IEEE 802.1X-2020 §8 + IEEE 802.11-2020 §12.7.6 | 同对 EAPOL >8 且 3s 内连续 5 帧 |
| `gtk-rekey-fail` | IEEE 802.11-2020 §12.7.7（Group Key Handshake） | 组播 EAPOL 后 5s 无下行数据恢复 |
| `ps-poll-timeout` | IEEE 802.11-2020 §11.2.1.2 + §9.3.1.8（TIM） | PS-Poll 后 1s 无下行帧 |
| `unknown-mgmt` | IEEE 802.11-2020 §9.2.4.1.3（Type/Subtype 编码表） | subtype 不在已定义集合 |

## 4. 传输层（transport）

| 类型 | 规范条款 | 判定口径 |
|---|---|---|
| `retransmit` | RFC 9293 §3.4 / §3.8.1 | seq < 期望值 |
| `dup-ack` | RFC 9293 §3.8.1 / §3.7.1 | 连续 ≥3 个相同 ack 的纯 ACK |
| `fast-retransmit` | RFC 9293 §3.7.1 | dup-ack 累积后的重传帧 |
| `out-of-order` | RFC 9293 §3.4 + IEEE 802.11-2020 §10.25（A-MPDU 重排） | seq > 期望值 |
| `zero-window` | RFC 9293 §3.8.6.1 / §3.8.6.2 | Window=0 且非 SYN/RST |
| `window-update-stall` | RFC 9293 §3.8.6.2.1 | 连续 ≥3 次窗口值不变（非零） |
| `rst` | RFC 9293 §3.5.2 | Flags RST 置位 |
| `fin-wait` | RFC 9293 §3.5 / §3.6 | 同方向重复 FIN |
| `keepalive` | RFC 1122 §4.2.3.6 | 纯 ACK 且空闲 45–75s |
| `frag` | RFC 791 §3.1 / §3.2 | MF 位或 offset≠0 |
| `slow-resp` | RFC 9293 §3.7（RTO 估计） | 请求→响应 > 200ms |
| `timeout` | RFC 9293 §3.8.3 + RFC 4787 §4.3（NAT 老化） | 同连接间隔 > 5s |
| `no-response` | RFC 826（ARP）+ RFC 1035 §4.1.1（DNS 配对） | 请求后 1s 无配对响应 |
| `icmp-unreachable` | RFC 792（Type 3/11） | ICMP Type=3 或 11 |

## 5. 应用层（app）

| 类型 | 规范条款 | 判定口径 |
|---|---|---|
| `tls-alert` | RFC 8446 §6（Alert Protocol） | Content Type=21 |
| `tls-handshake-fail` | RFC 8446 §4（Handshake Protocol） | 有 ClientHello 无 ServerHello |
| `http-error` | RFC 9110 §15 | 状态码 ≥400 |
| `dns-error` | RFC 1035 §4.1.1 + RFC 2308 | RCODE ≠ 0 |
| `dhcp-nak` | RFC 2131 §4.3.2 | Message Type=6 |
| `radius-reject` | RFC 2865 §4.2 + IEEE 802.1X-2020 §7 | RADIUS Code=3 |
| `amsdu-anomaly` | IEEE 802.11-2020 §9.3.2.2 + §9.2.4.1.1（Order 位） | Order 置位且帧长 > 2304+8+26 |

## 6. 空口竞争与实时流（本应用扩展结论）

这四类不是「协议规定必须报错」，而是**协议机制推导出的性能结论**，因此依据写的是机制条款 + 本应用的量化口径。

### 6.1 `co-channel-contention`（邻区抢占）

- **条款**：IEEE 802.11-2020 §10.3.2（DCF/EDCA 信道接入）+ §11.1（BSS 与同信道共存）
- **机制**：同信道或部分重叠的 BSS 共享同一段介质时间。本 BSS 每次发送前都要监听介质，邻区占用期间本 BSS 只能退避等待，DIFS 与退避窗口被系统性拉长。
- **口径**：可见邻区占统计窗口 ≥12%（`PREEMPT_FOREIGN_PCT`）。占频重叠按**中心频点 + 带宽**计算（`channel-overlap.ts`），不只看信道号——40/80MHz 宽信道覆盖相邻窄信道、2.4G 相邻信道频谱重叠，都属于真实竞争。

### 6.2 `medium-saturated`（介质饱和）

- **条款**：IEEE 802.11-2020 §10.3.2 + §10.22（重传与 CW 翻倍）
- **机制**：介质时间被本 AP 与邻区合计占满后，新增帧只能排队；同时 ACK 更容易丢失，触发重传，CW 逐次翻倍进一步拉长等待，形成正反馈。
- **口径**：本 AP 空口利用率 + 邻区占用 ≥85%（`SATURATION_TOTAL_PCT`）。空口时长按 `airtime.ts` 折算：前导 + 载荷/实测速率 + SIFS + ACK/BA，重传帧按 2 倍计。

### 6.3 `rtp-loss`（RTP 丢包）

- **条款**：RFC 3550 §5.1（序列号）+ §6.4.1（丢包率估算）
- **机制**：序列号不连续表示包未到达接收端。UDP 不重传，接收端直接表现为断音或杂音。
- **口径**：按 16 位序列号回绕展开成扩展序号，`expected = max - min + 1`，丢包率 ≥1% 告警、≥5% 判严重（`RTP_LOSS_WARN_PCT` / `RTP_LOSS_CRIT_PCT`）。

### 6.4 `rtp-jitter`（RTP 抖动）

- **条款**：RFC 3550 §6.4.1（Interarrival Jitter）
- **机制**：`J += (|D| - J) / 16`，`D = |到达间隔 - 时间戳间隔|`。抖动反映的是介质排队波动，不是带宽不足。
- **口径**：J ≥30ms 告警（`RTP_JITTER_WARN_MS`）。时钟频率由「时间戳增量 / 到达间隔」中位数吸附到规范值（8000/16000/22050/24000/32000/44100/48000/90000）。

**量级说明**：单帧重传的退避窗口（CWmin=15 → 135µs）远小于音频包间隔（10–20ms），即使 CW 翻倍到 CWmax=1023 并连续重传 5–6 次，累计也只有 3–5ms，经 1/16 平滑后不足 1ms。因此**单条小包流靠重传在协议上不可能产生 30ms 级抖动**；真实 30ms+ 抖动来自队列积压、邻区长时间占用或 AP 缓存溢出。详见 [diagnostics.md §9](./diagnostics.md)。

### 6.5 `ampdu-disabled`（A-MPDU 聚合关闭）

- **条款**：IEEE 802.11-2020 §10.25（A-MPDU 聚合）+ §9.7（Block Ack）
- **机制**：未走 A-MPDU 时，每个小包都要独占一次信道竞争、一次前导和一次 ACK。多路音频小包场景下，空口开销成倍放大，是「带宽够但就是卡」的常见根因。
- **口径**：同 STA-AP 对数据帧 ≥30 且聚合率 <20% 标记，锚定该流最短帧（小包不聚合最费空口）。

## 7. 维护约定

新增异常类型时必须同步三处，否则 `tests/protocol-basis.test.ts` 会失败：

1. `src/types/pcap.ts`：`FrameStatus` + `FRAME_STATUS_META` + `STATUS_GROUPS`
2. `src/lib/diagnostics.ts`：`SEV` + `CONCLUSION`
3. `src/lib/protocol-basis.ts`：`PROTOCOL_BASIS`

`spec` 字段必须能定位到条款（含 `§` 或 `RFC 编号`），`criterion` 必须写清实际使用的字段与阈值，不允许出现「经验值」「调参得到」这类无法复核的表述。
