# 异常诊断引擎

本文说明 `diagnostics.ts` 如何从帧流中识别 37 类异常，如何分级，以及如何生成用户能看懂的结论。

## 1. 设计目标

诊断引擎要解决的核心问题不是「检测到异常」，而是「让用户知道问题出在哪一层、下一步该查什么」。

因此每个异常点必须携带四类信息：

| 字段 | 作用 |
|---|---|
| `type` | 异常类型（37 类之一） |
| `severity` | 严重度（critical / warning / info） |
| `conclusion` | 问题原因，一句话说清 |
| `evidence` | 映射证据，指出具体是哪个字段/哪几帧支撑这个结论 |

`contextStart` / `contextEnd` 给出上下文窗口，用户点击异常点能看到前后若干帧，直接定位现场。

## 2. 四层分组

37 类异常按 OSI 层次归入四组，对应 UI 的过滤维度：

### radio（空口层，4 类）

| 类型 | 判定依据 |
|---|---|
| `weak-signal` | Radiotap 信号强度 < -75 dBm |
| `retry-bit` | 802.11 Retry 位置位 |
| `bad-fcs` | Radiotap Flags bit2 置位 |
| `truncated` | `capturedLen < originalLen` |

### mgmt（管理帧层，7 类）

| 类型 | 判定依据 |
|---|---|
| `deauth` | Deauth/Disassoc 帧 |
| `sae-reject` | Auth 帧 authAlgo=3 且 status ≠ 0 |
| `assoc-fail` | AssocResp status code ≠ 0 |
| `eapol-retry` | 同一 STA-AP 对 3 秒内出现 4 次以上 EAPOL |
| `gtk-rekey-fail` | GTK 更新后无确认 |
| `ps-poll-timeout` | PS-Poll 后无数据响应 |
| `unknown-mgmt` | 未识别的管理帧子类型 |

### transport（传输层，14 类）

| 类型 | 判定依据 |
|---|---|
| `retransmit` | 相同 seq 重复出现 |
| `dup-ack` | 相同 ack 连续出现 |
| `fast-retransmit` | 3 个 dup-ack 后重传 |
| `out-of-order` | seq 跳跃 |
| `zero-window` | window=0 |
| `window-update-stall` | 窗口长时间不增长 |
| `rst` | RST 位置位 |
| `fin-wait` | 四次挥手不完整 |
| `keepalive` | 1 字节 payload + seq-1 |
| `frag` | IP MF 位或 fragment offset ≠ 0 |
| `slow-resp` | 请求到响应 > 500ms |
| `timeout` | 流中断 |
| `no-response` | 请求后 1 秒内无对应响应 |
| `icmp-unreachable` | ICMP type 3/11 |

### app（应用层，7 类）

| 类型 | 判定依据 |
|---|---|
| `tls-alert` | TLS Content Type = 21 |
| `tls-handshake-fail` | TLS 版本降级或握手异常 |
| `http-error` | HTTP 状态码 4xx/5xx |
| `dns-error` | DNS RCODE = 3(NXDOMAIN) / 2(SERVFAIL) |
| `dhcp-nak` | DHCP Message Type = 6 |
| `radius-reject` | RADIUS Code = 3 |
| `amsdu-anomaly` | QoS Order 位置位但结构不符 |

## 3. 检测流程

```
detectCore(frames, flows, byIdx)
  ├─ annotateTcp()         TCP 层：重传/乱序/窗口/RST/挥手
  ├─ annotateIcmpRadius()  ICMP 不可达 + RADIUS 拒绝
  ├─ annotatePsPoll()      PS-Poll 超时
  ├─ annotateSlowResp()    响应缓慢
  ├─ annotateNoResponse()  请求无响应
  ├─ annotateEapol()       EAPOL 重传 + GTK 更新
  ├─ annotateSae()         SAE 认证拒绝
  ├─ annotateAmsdu()       A-MSDU 结构异常
  ├─ annotateSignal()      弱信号
  └─ annotateApp()         HTTP/DNS/DHCP/TLS 应用层
       ↓
  按帧聚合 status → 生成 AnomalyPoint[]
```

每个 `annotateXxx` 只负责一类检测，把结果 push 到 `f.status`。最后统一遍历帧，把带 status 的帧转成 `AnomalyPoint`。

**这种设计的好处**：新增一类检测只需加一个 `annotateXxx` 函数，不影响其他检测；单测可以针对单个 annotate 函数写。

## 4. 两种执行模式

### 4.1 内存模式 `detectAnomalies`

```ts
export function detectAnomalies(frames, flows, byIdx, source?) {
  if (source) {
    const read = (f) => getFrameBytes(source, f);
    for (const f of frames) if (f.fcType === 2 && !f.dissect) ensureDissect(f, read);
  }
  return detectCore(frames, flows, byIdx);
}
```

有 `source` 时先补齐数据帧的 dissect，再跑检测。应用层检测依赖 dissect 结果。

### 4.2 流式模式 `detectAnomaliesAsync`

```ts
export async function detectAnomaliesAsync(frames, flows, byIdx, readBytes, onProgress?) {
  const need = frames.filter((f) => !f.dissect && (f.ipProto !== undefined || f.ethertype === 0x0806 || f.fcType === 2));
  for (const f of need) {
    const bytes = await readBytes(f);
    if (bytes) ensureDissect(f, () => bytes);
    if (onProgress && done % 2000 === 0) onProgress(done, total);
  }
  return detectCore(frames, flows, byIdx);
}
```

流式模式下 `source` 为 null，必须按需读盘。每 2000 帧上报一次进度，避免 UI 假死。

**两种模式共用 `detectCore`**，保证检测口径完全一致——这是刻意的设计，避免出现「小文件能检出、大文件检不出」的诡异现象。

## 5. 性能优化记录

诊断引擎曾有三处 O(n²) 热点，均已修复：

### 5.1 无响应检测

**原实现**：对每个待响应请求，遍历全部帧找响应 → O(pending × n)。

**现实现**：单次线性扫描，记录每个请求之后是否还存在「时间差 > 1s」的帧：

```ts
const lastTs = frames.length ? frames[frames.length - 1].tsMs : 0;
for (const p of pendingReq) {
  if (answered.has(p.key)) continue;
  if (lastTs - p.f.tsMs > 1000) p.f.status.push('no-response');
}
```

### 5.2 EAPOL 重传检测

**原实现**：对每个 EAPOL 帧，用 `frames.find` 找 4 帧前的帧 → O(k × n)。

**现实现**：先按 `staMac|apMac` 分组到 Map，再在组内滑动窗口：

```ts
const eapolByPair = new Map<string, Ext[]>();
for (const f of frames) {
  if (!f.eapol) continue;
  const k = `${f.staMac}|${f.apMac}`;
  if (!eapolByPair.has(k)) eapolByPair.set(k, []);
  eapolByPair.get(k)!.push(f);
}
```

### 5.3 ARP 无响应检测

**原实现**：`f.dissect?.fields.find((x) => x.name === 'Op')` —— 永不命中，因为 dissect 里字段名是「操作」。

**现实现**：

```ts
const arpOp = f.ethertype === 0x0806 ? f.dissect?.fields.find((x) => x.name === '操作')?.value : undefined;
const isArpReq = arpOp !== undefined && arpOp.startsWith('who-has');
const isArpRep = arpOp !== undefined && arpOp.startsWith('reply');
```

这是一个真实的静默失效 bug——代码不报错，但 ARP 无响应永远检测不出来。

## 6. 严重度分级

| 级别 | 判定原则 | 典型类型 |
|---|---|---|
| critical | 连接中断或安全事件 | `deauth`、`rst`、`assoc-fail`、`radius-reject`、`dhcp-nak` |
| warning | 性能劣化或重试 | `retransmit`、`slow-resp`、`no-response`、`weak-signal` |
| info | 可观测但无害 | `keepalive`、`frag`、`retry-bit` |

分级表在 `SEV` 常量里，必须覆盖全部 37 类。漏掉会触发 TypeScript 的 `Record<FrameStatus, ...>` 检查。

## 7. 结论生成

`CONCLUSION` 表为每类异常提供结论模板，支持插值：

```ts
'no-response': (f) => `请求发出后 1 秒内未收到响应，目标 ${f.dstIP ?? '未知'} 可能不可达或已被防火墙丢弃`
```

结论要回答「为什么」，不是复述「是什么」。对比：

- 差：`检测到请求无响应`
- 好：`请求发出后 1 秒内未收到响应，目标 192.168.1.1 可能不可达或已被防火墙丢弃`

## 8. 输出上限

`ANOMALY_CAP = 5000`。超过后截断，避免上亿帧文件生成几十万个异常点撑爆内存。

**注意**：批量导出侧不受此上限约束——导出走的是 `STATUS_GROUPS` 四层过滤后的全量帧，不是 `anomalies` 数组。这个区分很重要，否则用户会以为导出也丢了数据。

## 9. 新增异常类型的完整步骤

1. `src/types/pcap.ts`：`FrameStatus` 加类型
2. `src/types/pcap.ts`：`FRAME_STATUS_META` 加标签和配色
3. `src/types/pcap.ts`：`STATUS_GROUPS` 归入对应层
4. `src/lib/diagnostics.ts`：`SEV` 加严重度
5. `src/lib/diagnostics.ts`：`CONCLUSION` 加结论模板
6. `src/lib/diagnostics.ts`：写 `annotateXxx` 或在现有函数里加判定
7. `tests/engine.test.ts`：加用例，构造能触发该异常的帧序列

漏掉 1–5 任一步，TypeScript 会报错。这是类型系统在帮你兜底。
