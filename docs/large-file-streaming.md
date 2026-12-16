# 大文件流式处理

本文说明如何在不把整个文件读进内存的前提下，分析数十 GB 的 pcap 文件。

## 1. 问题定义

一个 10 GB 的 pcap 文件，如果按内存模式处理：

- `File.arrayBuffer()` 需要 10 GB 连续内存 → 浏览器直接 OOM
- 解析出的 `PcapFrame[]` 假设 3000 万帧，每帧约 200 字节 → 6 GB → 再次 OOM

所以必须做两件事：**分块读盘** + **元数据与 payload 分离**。

## 2. 核心策略

```
┌──────────────────────────────────────────┐
│  内存：PcapFrame[]（仅元数据）             │
│  index / offset / len / ts / mac / status │
│  约 200 字节/帧                            │
└──────────────────────────────────────────┘
                  ↕ 按 offset 区间回读
┌──────────────────────────────────────────┐
│  磁盘：原始 pcap 文件                      │
│  payload 常驻，不载入内存                  │
└──────────────────────────────────────────┘
```

`PcapFrame` 里只保留 `offset` 和 `capturedLen`，需要原始字节时按这两个值回磁盘读。

## 3. 分块扫描

### 3.1 参数

| 常量 | 值 | 理由 |
|---|---|---|
| `CHUNK_SIZE` | 32 MB | 兼顾顺序读吞吐与峰值内存 |
| `MAX_INDEX_FRAMES` | 3000 万 | 元数据上限约 6 GB，再高会 OOM |
| `STREAM_THRESHOLD` | 512 MB | 小于此值走内存模式，体验更好 |

### 3.2 扫描循环

```ts
let pos = 0;
let carry = new Uint8Array(0);
while (pos < fileSize) {
  const buf = await readChunk(pos, CHUNK_SIZE);
  const data = carry.length ? concat(carry, buf) : buf;
  let p = 0;
  while (p + 16 <= data.length) {
    const capLen = readU32(data, p + 8);
    if (p + 16 + capLen > data.length) break;  // 半截帧，留到下一块
    // 解析这一帧
    p += 16 + capLen;
  }
  carry = data.subarray(p).slice();  // 关键：只保留未消费部分
  pos += CHUNK_SIZE;
}
```

### 3.3 跨块半截帧

**这是最容易写错的地方**。块尾部可能出现两种情况：

1. 帧记录头不完整（不足 16 字节）
2. 帧数据不完整（`p + 16 + capLen > data.length`）

两种情况都要把残余字节 carry 到下一块头部。**关键约束**：

```ts
carry = data.subarray(p).slice();  // 必须 slice() 拷贝
pos += CHUNK_SIZE;                  // pos 推进整块
```

`subarray` 返回的是视图，底层 buffer 会被下一块覆盖，必须 `slice()` 拷贝。

**曾经踩过的坑**：早期实现把 `pos` 推进到 `p`（已消费位置）而不是整块末尾，导致 carry 被重复计数。3 GB 样本只索引出 245 万帧，实际有 3362 万帧——丢了 93% 的数据，而且不报错。

### 3.4 pcapng 的额外处理

pcapng 是块结构，一个 EPB 块可能跨越 chunk 边界。处理方式：

```ts
if (blockLen > data.length - p) {
  carry = data.subarray(p).slice();
  continue outer;  // 回主循环读下一块
}
```

用 `continue outer` 跳出内层循环，避免在块不完整时继续解析。

## 4. 按需读盘

### 4.1 异步帧读取器

```ts
export function makeAsyncFrameReader(handle: FsaFileHandle) {
  return async (f: PcapFrame): Promise<Uint8Array | null> => {
    const start = f._ngDataOff ?? f.offset + 16;
    return readRawRange(handle, start, f.capturedLen);
  };
}
```

每次读一帧的字节，不缓存——缓存会让内存重新膨胀。

### 4.2 三个消费点

| 消费点 | 触发时机 | 读盘量 |
|---|---|---|
| 协议树懒解码 | 用户点击某帧 | 单帧 |
| CCMP 解密 | 密钥生效后 | 全部加密帧 |
| 上下文导出 | 用户导出异常点 | 窗口内帧 |

只有解密会读大量帧，所以解密走分片泵，每拍 1200 帧。

## 5. 流式状态机

```
PARSE_DONE_STREAM
  → withDerivedStream()
      ├─ extractHandshakesAsync → MERGE_HANDSHAKES
      │     → 重放 ADD_KEY → runKeysStream → APPLY_KEYS_STREAM
      │           → DECRYPT_CONTINUE → ccmpDecryptFramesAsync → MERGE_DECRYPTED
      └─ detectStreamingAsync → MERGE_ANOMALIES
```

三条支线并行，各自完成后 dispatch 回写。reducer 保持纯函数，异步操作通过 `decryptPump` 注入的回调续跑。

### 5.1 解密泵

```ts
case 'DECRYPT_CONTINUE': {
  if (decryptRunning) return s;  // 互斥，避免重复起批
  decryptRunning = true;
  void ccmpDecryptFramesAsync(s.frames, reader, s.decryption.installed, 1200)
    .then(({ added, done }) => pump({ type: 'MERGE_DECRYPTED', added, done }));
  return s;
}
```

`decryptRunning` 是模块级标志，防止异步读盘期间重复起批。

## 6. 导出

流式模式下导出子 pcap 有两种路径：

### 6.1 连续区间

如果上下文帧在文件里是连续的（绝大多数情况），直接读一个连续区间：

```ts
const bytes = await readRawRange(handle, startOffset, totalLen);
buildSubPcapFromSegments(base, [{ offset: 0, len: totalLen }]);
```

### 6.2 离散区间

如果帧不连续，逐帧读并拼接：

```ts
const segments = frames.map((f) => ({ offset: f.offset, len: f.capturedLen + 16 }));
buildSubPcapFromSegments(base, segments);
```

`buildSubPcapFromSegments` 负责重写 pcap 全局头 + 逐帧记录头，保证导出的文件能被 Wireshark 打开。

## 7. 浏览器兼容性

流式模式依赖 **File System Access API**：

```ts
export function supportsStreaming(): boolean {
  return typeof window !== 'undefined' && 'showOpenFilePicker' in window;
}
```

| 浏览器 | 支持 |
|---|---|
| Chrome / Edge 86+ | ✅ |
| Firefox | ❌ |
| Safari | ❌ |

不支持的浏览器下，大文件入口隐藏，小文件仍可拖入（走内存模式）。

## 8. 已知限制

| 限制 | 说明 |
|---|---|
| 索引帧数上限 3000 万 | 超出后停止索引，warnings 标注，不假装无限 |
| 解密需全量读盘 | 加密帧必须逐帧读才能解密，无法避免 |
| 不支持追加写入 | 文件在分析期间被修改会导致 offset 失效 |
| 无断点续传 | 刷新页面需重新扫描 |

## 9. 测试方案

`tests/giant-pcap.test.ts` 用虚拟句柄模拟 GB 级文件，零磁盘占用：

```ts
const handle = makeGiantPcapHandle({ frames: 3_000_000, ... });
```

虚拟句柄实现 `getFile()` 返回一个按需生成字节的 `File` 对象，扫描器读到的数据是实时合成的。这样可以在几秒内验证跨块逻辑，不需要真的准备 3 GB 文件。

9 项用例覆盖：合成器自洽性、流式扫描、跨块帧完整性、截断处理、取消信号。
