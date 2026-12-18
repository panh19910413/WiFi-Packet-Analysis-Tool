# 数据契约与状态机

本文说明 PACKETSCOPE 的共享类型契约、全局状态机与数据流约定。**改任何跨模块数据结构前先读本文**，否则容易出现「类型改了但某个消费点没跟上」的静默失效。

## 1. 契约文件的分层

| 文件 | 职责 | 谁能改 |
|---|---|---|
| `src/types/pcap.ts` | 全部共享类型：`PcapFrame`、`FrameStatus`、`STATUS_GROUPS`、`FRAME_STATUS_META`、`DissectInfo`、`AnalysisSummary`、`PcapSourceInfo`、`AnomalyPoint`、`FlowStat` | 仅维护者 |
| `src/lib/analysis-store.tsx` | 全局状态机：`AppState`、`Action`、reducer、派生管线 | 仅维护者 |
| `src/lib/*.ts` | 纯函数模块，输入输出都用上面的类型 | 按 CONTRIBUTING 分区 |

**原则**：类型只在 `types/pcap.ts` 定义一次，其他模块一律 `import type`，禁止在组件里内联自创同名字段。

## 2. 核心类型

### 2.1 `PcapFrame` — 单帧元数据

解析阶段产出的最小帧描述，**不含 payload**（payload 留在原始 buffer 或磁盘上，按需回读）。

关键字段：

| 字段 | 含义 | 注意 |
|---|---|---|
| `index` | 全局帧序号 | **从 1 开始**，不是 0 |
| `offset` | 帧在源文件中的字节偏移 | 经典 pcap 的 payload 起点是 `offset + 16` |
| `capturedLen` | 实际捕获长度 | 回读时用它切片 |
| `tsMs` | 时间戳（毫秒） | 多文件拼接的排序键 |
| `linktype` | 链路层类型 | 0=802.11、127=Radiotap、1=Ethernet |
| `sourceFileId` | 所属源文件 id | **多文件会话才有**，单文件为 `undefined` |
| `band` | 频段（2.4G/5G/6G） | 解析时打标，由 `freqToBand` 计算 |
| `encrypted` | 是否加密数据帧 | 决定是否进入解密管线 |
| `dissect` | 协议树缓存 | 懒解码后回填，**不要手动构造** |

内部扩展字段（不在公开契约里，用 `as unknown as` 访问）：

- `_ngDataOff` — pcapng EPB 的绝对数据偏移
- `_ngBlockLen` — pcapng 块长度

`getFrameBytes(source, f)` 内部会优先用 `_ngDataOff`，否则用 `f.offset + 16`。**任何新的字节回读实现都必须遵守这个分支**，否则 pcapng 会读错位置。

### 2.2 `FrameStatus` — 异常类型枚举

31 类异常，分四层（`STATUS_GROUPS`）：`radio` / `mgmt` / `transport` / `app`。

**新增异常类型时必须同时补三处**，缺一处类型检查就失败：

1. `FrameStatus` 联合类型
2. `FRAME_STATUS_META`（标签、颜色、说明）
3. `STATUS_GROUPS`（归到哪一层）

另外 `diagnostics.ts` 的 `SEV` / `CONCLUSION` 表也要覆盖，否则该异常没有结论文案。

### 2.3 `AnalysisSummary` — 一次会话的汇总

`analyzePcap` / `buildMultiSummary` 的产物，UI 全部从这里读。

| 字段 | 说明 |
|---|---|
| `frames` | 全部帧（已排序、已重编号） |
| `flows` | STA↔AP 流聚合 |
| `anomalies` | 异常点列表（上限见 `ANOMALY_CAP`） |
| `sources` | **多文件会话才有**：`PcapSourceInfo[]` |
| `fileName` / `fileSize` / `linktype` | 会话元信息 |

### 2.4 `PcapSourceInfo` — 多文件会话的源文件描述

```ts
interface PcapSourceInfo {
  id: string;          // 与 PcapFrame.sourceFileId 对应
  name: string;
  size: number;
  linktype: number;
  startMs: number;     // 该文件在全局时间线上的起点
  endMs: number;
  frames: number;
  firstIndex: number;  // 全局序号区间
  lastIndex: number;
  warnings: string[];
}
```

`SourceFilesPanel` 直接消费这个数组渲染时间线占比条。**`sources` 为空数组时面板不渲染**，不要用 `sources || []` 之外的兜底逻辑。

## 3. 状态机

### 3.1 `AppState` 关键字段

| 字段 | 何时有值 | 说明 |
|---|---|---|
| `source` | 内存单文件会话 | 整个文件的 `ArrayBuffer` |
| `fileHandle` | 流式会话（>512MB） | 按需读盘句柄，`source` 为 `null` |
| `sourceFiles` | 多文件会话 | `SourceFile[]`，每项含自己的 `bytes` |
| `summary` | 解析完成后 | 汇总数据 |
| `frames` / `byIdx` | 解析完成后 | 帧数组 + 序号索引 |
| `decryption` | 始终存在 | 握手、密钥、解密计数 |

**三种会话互斥**：`source` / `fileHandle` / `sourceFiles` 同一时刻只有一个非空。任何新代码判断「有没有数据」时必须三个都判：

```ts
if (!state.source && !state.fileHandle && !state.sourceFiles.length) return;
```

只判 `state.source` 会在流式和多文件会话下静默失效——这是本项目最容易踩的坑。

### 3.2 Action 与派生管线

解析完成有三个入口，最终汇到同一个 reducer 分支：

```
PARSE_DONE        → withDerived        （内存单文件）
PARSE_DONE_STREAM → withDerivedStream  （流式，异步提取握手）
PARSE_DONE_MULTI  → withDerivedMulti   （多文件，按 sourceFileId 路由）
```

三者都做同一件事：提取握手 → 跑密钥 → 派生 P0 指标。区别只在**字节从哪读**：

| 会话类型 | 字节读取器 |
|---|---|
| 内存单文件 | `frameReader(state.source)` |
| 流式 | `frameReaderAsync(state)` → `makeAsyncFrameReader(fileHandle)` |
| 多文件 | `frameReaderMulti(state.sourceFiles)` → `makeMultiFileReader(files)` |

**新增任何需要读帧字节的功能，必须按会话类型选读取器**，不能硬编码 `state.source`。

### 3.3 解密管线

```
extractHandshakes → derivePmk/derivePtk → verifyEapolMic → cacheTemporalKey → ccmpDecryptFrames
```

- MIC 校验通过后才 `cacheTemporalKey`，失败不缓存
- 帧内容变化（重新解密、换密钥）时必须**先清旧 `decrypted` 标记再重跑**，否则 UI 显示陈旧明文
- 流式会话走 `ccmpDecryptFramesAsync` 分片泵 + `MERGE_DECRYPTED` 回写

## 4. 多文件会话的数据流

```
用户选文件夹（webkitdirectory）
  → loadPcapFolder(files)
      ├─ 按文件名自然序排序（localeCompare numeric）
      ├─ 逐文件 parsePcap，帧打 sourceFileId
      ├─ 按 tsMs 稳定排序（相同时间戳保持文件顺序）
      ├─ 全局 index 重编号 1..N
      └─ 产出 PcapSourceInfo[]
  → dispatch PARSE_DONE_MULTI
  → withDerivedMulti：makeMultiFileReader 按 sourceFileId 路由取字节
```

**排序稳定性很重要**：`sort((a,b) => a.tsMs - b.tsMs || a.order - b.order)`，第二项保证同一毫秒内的帧不会因排序算法实现而乱序。

**字节不复制**：每个 `File` 的 `ArrayBuffer` 原样保留在 `SourceFile.bytes`，回读时 `subarray` 切片。所以多文件会话的内存占用 ≈ 所有文件大小之和，适合「多个中小文件」，不适合「单个几十 GB 文件」（那种走流式）。

## 5. 导出链路契约

所有分析产物必须走 `outputArtifact(blob, name, kind)`（`src/lib/output-store.ts`），**禁止散调 `downloadBlob`**。

`buildContextPcap(state, list)` 按会话类型分三条路：

| 会话 | 实现 |
|---|---|
| 内存单文件 | `buildSubPcapFromSegments(state.source, ...)` |
| 多文件 | `buildMultiContextPcap`：按 `sourceFileId` 分组切片后合并 |
| 流式 | 读连续区间 → `buildSubPcapFromSegments(base)` |

返回 `null` 表示无可导出数据，调用方必须处理（当前实现是 `throw new Error('无可导出的帧数据')`）。

## 6. 改契约的检查清单

改 `types/pcap.ts` 或 `AppState` 前逐条确认：

- [ ] 新字段是否所有构造点都赋值？（`parsePcap`、`parsePcapNg`、`scanPcapIndex`、`loadPcapFolder`）
- [ ] 新字段是否所有消费点都判空？（尤其 `source` / `fileHandle` / `sourceFiles` 三态）
- [ ] 新增 `FrameStatus` 是否补了 `FRAME_STATUS_META` + `STATUS_GROUPS` + `SEV` + `CONCLUSION`？
- [ ] 涉及字节回读的，是否按会话类型选了正确读取器？
- [ ] 涉及导出的，是否走了 `outputArtifact`？
- [ ] `pnpm run typecheck` 与 `pnpm test` 是否全绿？

## 7. 相关文档

- [architecture.md](./architecture.md) — 分层与模块依赖
- [pcap-parsing.md](./pcap-parsing.md) — 帧元数据怎么来的
- [large-file-streaming.md](./large-file-streaming.md) — 流式会话的字节读取
- [wpa2-decryption.md](./wpa2-decryption.md) — 解密管线细节
