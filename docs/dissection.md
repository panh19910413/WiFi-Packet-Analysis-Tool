# 协议树解码器

本文说明 `dissect.ts` 如何把一帧原始字节解码成 Wireshark 风格的协议树，以及懒解码机制的设计。

## 1. 与解析层的分工

| 层 | 文件 | 解到哪一层 | 何时执行 |
|---|---|---|---|
| 解析层 | `pcap-parser.ts` | 802.11 帧头 | 载入时全量 |
| 解码层 | `dissect.ts` | 应用层 | 按需懒解码 |

解析层只解到 802.11 帧头，因为流聚合和大部分异常检测只需要 MAC 地址、帧类型、时间戳。深入解到应用层代价高（每帧要读几十到上千字节），几十万帧全量解码会让首屏卡死。

## 2. 懒解码机制

```ts
export function ensureDissect(f: PcapFrame, readBytes: (f: PcapFrame) => Uint8Array | null): void {
  if (f.dissect) return;              // 已解码，直接返回
  const bytes = readBytes(f);
  if (!bytes) return;
  f.dissect = dissectFrame(bytes, f);
}
```

三个要点：

1. **幂等**：`f.dissect` 有值就跳过，重复调用无副作用。
2. **读字节的方式由调用方决定**：内存模式传 `getFrameBytes(source, f)`，流式模式传 `makeAsyncFrameReader(handle)`。解码器本身不关心数据从哪来。
3. **结果缓存在帧对象上**：同一帧多次查看协议树只解码一次。

## 3. 解码链路

```
802.11 帧头（已由解析层解出）
  ↓ 数据帧且未加密
LLC/SNAP
  ↓ EtherType
┌──────────┬──────────┬──────────┐
│ IPv4     │ IPv6     │ ARP      │
└────┬─────┴────┬─────┴──────────┘
     ↓          ↓
  TCP / UDP / ICMP
     ↓
┌────────┬────────┬────────┬────────┬────────┬────────┐
│ DNS    │ DHCP   │ TLS    │ HTTP   │ RADIUS │ MQTT   │
└────────┴────────┴────────┴────────┴────────┴────────┘
```

### 3.1 LLC/SNAP

数据帧的 payload 以 LLC/SNAP 头开始：

```
DSAP(1) SSAP(1) Control(1) OUI(3) EtherType(2)
```

`DSAP=0xAA, SSAP=0xAA, Control=0x03` 是 SNAP 标志，后面 2 字节是 EtherType。EtherType 决定上层协议：

| EtherType | 协议 |
|---|---|
| 0x0800 | IPv4 |
| 0x86DD | IPv6 |
| 0x0806 | ARP |
| 0x888E | EAPOL（WPA 握手） |

### 3.2 IPv4

```
version/IHL(1) TOS(1) total_len(2) id(2) flags/frag(2)
ttl(1) proto(1) checksum(2) src(4) dst(4) [options]
```

`IHL` 决定头部长度（`IHL × 4` 字节），options 存在时不能假设固定 20 字节。

`flags/frag` 字段的 MF 位和 fragment offset 用于识别 IP 分片，标记 `frag` 状态。

### 3.3 TCP

```
src_port(2) dst_port(2) seq(4) ack(4)
data_offset/flags(2) window(2) checksum(2) urgent(2) [options]
```

`data_offset` 决定头部长度（`data_offset × 4` 字节）。flags 位图用于识别 SYN/ACK/RST/FIN/PSH/URG。

### 3.4 应用层识别

按端口 + 内容双重判定，避免非标准端口漏识别：

| 协议 | 端口 | 内容特征 |
|---|---|---|
| DNS | 53 | 事务 ID + flags + QDCOUNT |
| DHCP | 67/68 | magic cookie `0x63825363` |
| TLS | 443/8443 | Content Type + Version |
| HTTP | 80/8080 | 方法名（GET/POST/…） |
| RADIUS | 1812/1813 | Code + Identifier + Length |
| MQTT | 1883/8883 | 固定头 + 可变头 |

### 3.5 TLS SNI 提取

TLS ClientHello 里携带 SNI（Server Name Indication），是判断访问目标的关键信息。解析路径：

```
TLS Record Header(5)
  → Handshake Header(4)
    → ClientHello
      → Extensions
        → server_name (type=0)
          → hostname
```

需要逐层校验长度字段，任何一层越界就停止，不硬解。

## 4. 输出结构

```ts
interface DissectInfo {
  layers: string[];                              // 协议链
  fields: Array<{ name: string; value: string }>; // 逐字段明细
}
```

`layers` 用于 UI 顶部的协议链展示，例如：

```
["Radio", "802.11 Data", "LLC/SNAP", "IPv4", "TCP", "TLS"]
```

`fields` 是扁平的 name/value 列表，值已格式化为可读字符串（MAC 带冒号大写、IP 点分十进制、端口十进制）。UI 直接渲染，不做二次加工。

## 5. 字段命名约定

**字段名用中文，值用标准格式**。这是为了让非协议专家的用户也能读懂：

| 字段名 | 值示例 |
|---|---|
| `源 MAC` | `AA:BB:CC:DD:EE:FF` |
| `目的 IP` | `192.168.1.1` |
| `源端口` | `54321` |
| `操作` | `who-has 192.168.1.1` / `reply 192.168.1.1 is AA:BB:...` |
| `查询名` | `example.com` |
| `SNI` | `www.example.com` |

**注意 ARP 的字段名是「操作」不是「Op」**。诊断层曾因写成 `name === 'Op'` 导致 ARP 无响应检测永不触发，这是一个真实踩过的坑。

## 6. 加密帧的处理

`Protected Frame` 位置位的帧，payload 是 CCMP 密文，无法直接解码。处理策略：

1. 未解密时：只展示 802.11 帧头字段，协议链止于 `802.11 Data (Protected)`。
2. 解密成功后：`ccmp-run.ts` 把明文写回 `f.decSummary` / `f.decHex` / `f.decAscii`，UI 在「解密明文」视图展示。

解密后的明文**不重新走 dissect 链路**，因为解密视图只需要摘要和 hex dump，不需要完整协议树。这是有意的取舍——避免为解密帧再维护一套解码路径。

## 7. 扩展新协议

新增协议解码的步骤：

1. 在 `dissectFrame` 的对应分支加判定（端口或内容特征）。
2. 写一个 `dissectXxx(bytes, offset, fields)` 函数，把字段 push 进 `fields`。
3. 在 `layers` 里 push 协议名。
4. 在 `tests/dissect.test.ts` 加用例，构造最小合法报文验证字段解析。

**必须做长度校验**。任何 `bytes[offset + n]` 访问前都要确认 `offset + n < bytes.length`，否则畸形帧会让整个解码器抛错。
