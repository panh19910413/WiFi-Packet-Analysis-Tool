# 架构设计

本文说明 PACKETSCOPE 的整体分层、数据流走向、状态机设计，以及各模块的职责边界。读完后应能回答：一个 pcap 文件从拖入到出结论，中间经过了哪些环节。

## 1. 设计前提

三个约束决定了整个架构：

1. **纯前端、零后端**。抓包文件含敏感信息（MAC、IP、SSID、明文业务数据），不上传任何服务器。所有解析、解密、导出都在浏览器内存或本地磁盘完成。
2. **无第三方协议库**。pcap 解析、Radiotap 解码、802.11 帧解析、协议 dissect、WPA2 密码学全部手写。原因是现成库要么体积过大，要么无法按需懒解码，要么不支持流式。
3. **要能吃下数十 GB 文件**。浏览器内存装不下，必须走「元数据常驻内存 + payload 常驻磁盘」的分离策略。

## 2. 分层结构

```
┌─────────────────────────────────────────────────────────┐
│  表现层  src/routes/index.tsx + src/components/*.tsx     │
│  三视图工作台：流列表 / 异常表 / 上下文检查器             │
└────────────────────────┬────────────────────────────────┘
                         │ useAnalysis() 读写
┌────────────────────────▼────────────────────────────────┐
│  状态层  src/lib/analysis-store.tsx                      │
│  Context + useReducer，唯一事实源，含异步管线编排         │
└────────────────────────┬────────────────────────────────┘
                         │ 纯函数调用
┌────────────────────────▼────────────────────────────────┐
│  引擎层  src/lib/*.ts                                    │
│  ┌──────────┬──────────┬──────────┬──────────┐          │
│  │ 解析      │ 解码      │ 诊断      │ 解密      │          │
│  │ pcap-    │ dissect  │ diagnostics│ wpa-     │          │
│  │ parser   │          │           │ crypto   │          │
│  │ pcap-    │          │ ap-       │ ccmp-run │          │
│  │ index    │          │ utilization│ eapol-   │          │
│  │          │          │ anomaly-  │ extract  │          │
│  │          │          │ filter    │          │          │
│  └──────────┴──────────┴──────────┴──────────┘          │
└────────────────────────┬────────────────────────────────┘
                         │
┌────────────────────────▼────────────────────────────────┐
│  契约层  src/types/pcap.ts                               │
│  PcapFrame / FrameStatus / StaApFlow / AnomalyPoint …    │
└─────────────────────────────────────────────────────────┘
```

**依赖方向严格单向**：表现层 → 状态层 → 引擎层 → 契约层。引擎层内部模块之间只允许「解析 → 解码 → 诊断」这一条链，不允许反向依赖。

## 3. 模块职责

### 契约层 `src/types/pcap.ts`

全项目共享的类型定义。核心是 `PcapFrame`——单帧的完整解析结果，既是解析器的输出，也是诊断器的输入，还是 UI 渲染的数据源。

`FrameStatus` 是 32 个异常标签的联合类型。新增异常类型时必须同时补三处：

- `FrameStatus` 联合类型
- `FRAME_STATUS_META`（标签文案 + 前景色 + 背景色）
- `STATUS_GROUPS`（归入 radio / mgmt / transport / app 四层之一）

漏掉任何一处，TypeScript 的 `Record<FrameStatus, ...>` 会直接报错，这是刻意的设计——用类型系统强制三表同步。

### 解析层 `pcap-parser.ts` / `pcap-index.ts`

`pcap-parser.ts` 负责内存模式：整个文件读进 `ArrayBuffer`，顺序解析出 `PcapFrame[]`。支持经典 pcap（大小端魔数）和 pcapng（EPB 块）。

`pcap-index.ts` 负责流式模式：通过 File System Access API 拿文件句柄，32MB 分块扫描，只保留帧元数据。两者共用 `decodeFrame()`，保证解析口径一致。

### 解码层 `dissect.ts`

Wireshark 风格的协议树解码器。与解析层的区别：解析层只解到 802.11 帧头（够做流聚合和异常检测），解码层才深入 LLC/SNAP → IPv4/IPv6/ARP → TCP/UDP → 应用协议。

**懒解码**是这里的关键设计：`ensureDissect(f, readBytes)` 只在 UI 真正需要展示某帧协议树时才解码，结果缓存到 `f.dissect`。几十万帧的文件如果全量解码，首屏要等几十秒。

### 诊断层 `diagnostics.ts`

异常检测引擎。输入是标注后的帧列表和流列表，输出是 `AnomalyPoint[]`。内部拆成多个 `annotateXxx` 函数，每个负责一类检测，最后统一生成结论。

`detectAnomalies`（内存模式，同步）和 `detectAnomaliesAsync`（流式模式，异步读盘补 dissect）共用 `detectCore`，保证两种模式检测口径完全一致。

### 解密层 `wpa-crypto.ts` / `eapol-extract.ts` / `ccmp-run.ts`

- `wpa-crypto.ts`：纯密码学原语。SHA1、HMAC-SHA1、PBKDF2、PRF-X、AES-128、CCMP。
- `eapol-extract.ts`：从帧流中提取四次握手，配对 ANonce/SNonce/MIC。
- `ccmp-run.ts`：用推导出的 PTK 批量解密数据帧，带 TK 缓存。

### 状态层 `analysis-store.tsx`

全局唯一事实源。用 `Context + useReducer` 而非 Redux/Zustand，原因是状态转换逻辑复杂且需要严格可追溯——reducer 是纯函数，每个 action 的输入输出都能单测。

**异步管线编排**也在这里。reducer 本身保持纯函数，异步操作通过 `decryptPump` 注入的 dispatch 回调续跑，避免在 reducer 里写副作用。

## 4. 数据流

### 4.1 内存模式（≤512MB）

```
用户拖入文件
  → DropZone 读 File.arrayBuffer()
  → dispatch PARSE_START
  → parsePcap(buf) 解析出 frames
  → detectAnomalies(frames, flows, byIdx, source) 标注异常
  → analyzeApUtilization(frames) 算 AP 利用率
  → dispatch PARSE_DONE
  → reducer 构建 byIdx Map，选中第一条流
  → withDerived() 提取握手 → 若有口令则推导密钥 → 解密
```

### 4.2 流式模式（>512MB）

```
拖入/选择文件时 file.size > STREAM_THRESHOLD 自动改走流式链路（DropZone.handleFiles），无需用户区分入口
  → parseFileStreaming({ getFile: async () => file }) 建索引，原始数据常驻磁盘
  → scanPcapIndex(handle) 32MB 分块扫描，只留元数据
  → dispatch PARSE_DONE_STREAM
  → withDerivedStream() 启动三条异步支线：
      ① extractHandshakesAsync → MERGE_HANDSHAKES → 重放 ADD_KEY → runKeysStream
      ② detectStreamingAsync → MERGE_ANOMALIES
      ③ 解密泵 DECRYPT_CONTINUE → ccmpDecryptFramesAsync → MERGE_DECRYPTED
```

三条支线并行，各自完成后通过 dispatch 回写。UI 在等待期间显示进度，不阻塞交互。

### 4.3 按需读盘

流式模式下 `state.source` 为 `null`，任何需要原始字节的操作都走 `makeAsyncFrameReader(handle)`：

```ts
const read = makeAsyncFrameReader(handle);
const bytes = await read(frame);  // 按 offset 区间从磁盘读
```

消费点有三处：协议树懒解码、CCMP 解密、上下文子 pcap 导出。

## 5. 状态机

`AppState` 的字段与转换关系：

```
初始态
  summary=null, frames=[], source=null, fileHandle=null

  ├─ PARSE_START ──────────→ parsing=true
  ├─ PARSE_DONE ───────────→ 内存模式就绪（source 有值）
  ├─ PARSE_DONE_STREAM ────→ 流式模式就绪（fileHandle 有值，source=null）
  └─ PARSE_ERROR ──────────→ parseError 有值

就绪态
  ├─ SELECT_FLOW ──────────→ selectedFlowId
  ├─ SELECT_ANOMALY ───────→ selectedAnomalyId，清空 selectedFrameIndex
  ├─ SELECT_FRAME ─────────→ selectedFrameIndex
  ├─ ADD_KEY ──────────────→ 有数据则立即 runKeys，否则暂存
  ├─ MERGE_HANDSHAKES ─────→ 合并握手，流式下重放口令
  ├─ APPLY_KEYS_STREAM ────→ 密钥生效，启动解密泵
  ├─ DECRYPT_CONTINUE ─────→ 每拍解 1200 帧
  ├─ MERGE_DECRYPTED ──────→ 回写解密结果
  └─ MERGE_ANOMALIES ──────→ 回写流式补检结果
```

**关键约束**：`ADD_KEY` 在数据未就绪时只暂存不执行。这是为了处理「URL 带口令参数但 pcap 还没载入」的时序竞争——口令先到，等 `PARSE_DONE` 后的 `withDerived` 再补跑。

## 6. 性能设计

| 场景 | 策略 | 位置 |
|---|---|---|
| 几十万帧列表渲染 | 虚拟滚动，只渲染可视区 | `VirtualList.tsx` |
| 协议树解码 | 懒解码 + 缓存到 `f.dissect` | `dissect.ts` |
| 异常点上下文查找 | 二分定位（帧按 index 升序） | `BatchExportBar.tsx` |
| 无响应检测 | 单次线性扫描，避免 O(pending×n) | `diagnostics.ts` |
| EAPOL 重传检测 | Map 分组，避免内层 O(k·n) | `diagnostics.ts` |
| AP 利用率 | 单次遍历分桶，避免二次全帧扫描 | `ap-utilization.ts` |
| 大文件解析 | 32MB 分块 + 元数据/payload 分离 | `pcap-index.ts` |
| 批量导出 | 流式追加 ZIP，每 16 个异常点让出主线程 | `pcap-export.ts` |

## 7. 已知边界

- **流式模式依赖 File System Access API**，仅 Chrome/Edge 系支持。Firefox/Safari 下大文件入口不可用，小文件仍可拖入。
- **索引帧数上限 3000 万**（`MAX_INDEX_FRAMES`）。超出后停止索引并在 warnings 标注，不假装无限。
- **只支持 WPA2-PSK**。WPA3-SAE 的握手无法用口令离线推导，仅做异常检测不做解密。
- **不解析加密帧的应用层**。未提供口令时，加密数据帧只能看到 802.11 帧头。
