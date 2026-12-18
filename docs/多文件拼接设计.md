# 多文件会话：文件夹多 pcap 时间线拼接

本文说明「用户传入一个文件夹，把目录下多个 pcap 按时间线拼成一条会话来分析」的设计、数据流与硬性约束。

## 1. 本文解决什么问题

单次抓包往往被切分成多个文件（按小时滚动、按信道分文件、抓包机重启）。分析时希望把它们当成**一条连续时间线**看待：帧序号连续、流统计跨文件合并、异常诊断覆盖全时段。

本文回答三件事：

- 多个文件如何合并成一条时间线（排序口径、序号重排）
- 合并后帧的原始字节从哪里读（多文件下没有单一连续 buffer）
- 哪些能力在多文件会话下会降级，为什么

## 2. 入口

| 入口 | 触发方式 | 说明 |
|---|---|---|
| 选择文件夹 | DropZone 的「选择文件夹」按钮 | `<input type="file" multiple webkitdirectory directory>`，`e.target.files` 含目录下全部文件（递归） |
| 拖入多个文件 | 把文件夹拖到拖放区 | 浏览器会把目录展开成多个 `File`，`files.length > 1` 即走拼接链路 |

两个入口最终都调用 `loadFolder(files, dispatch, onProgress, signal)`。

**单文件不走这条链路**：`files.length === 1` 时仍走原有 `parseFile` / `parseFileStreaming`，行为不变。

## 3. 数据流

```
File[]  ──过滤扩展名──▶ 按文件名自然序排序 ──▶ 逐文件 parsePcap(bytes)
                                                      │
                                                      ▼
                              帧打标 sourceFileId + 记录文件内顺序 order
                                                      │
                                                      ▼
                          稳定排序：tsMs 升序，tsMs 相同按 order 保持文件内原序
                                                      │
                                                      ▼
                          全局 index 重排为 1..N，统计每个源文件的全局区间
                                                      │
                                                      ▼
                    buildMultiSummary → AnalysisSummary{ sources: PcapSourceInfo[] }
                                                      │
                                                      ▼
                          dispatch PARSE_DONE_MULTI → withDerivedMulti
```

### 3.1 文件筛选与排序

- 只接受 `.pcap` / `.pcapng` / `.cap` / `.dmp`，其余文件静默跳过。
- 排序用 `localeCompare(b.name, 'zh-CN', { numeric: true })`，让 `capture_2.pcap` 排在 `capture_10.pcap` 之前。
- 文件名顺序只决定**解析顺序**，不决定最终帧顺序——最终顺序由 `tsMs` 决定。

### 3.2 排序口径

```ts
tagged.sort((a, b) => a.f.tsMs - b.f.tsMs || a.order - b.order);
```

- 主键 `tsMs`：跨文件按绝对时间归并。
- 次键 `order`：`tsMs` 完全相同时保持「先解析的文件在前、文件内原序不变」，保证结果稳定可复现。
- **不能用 `index` 做次键**：各文件的 `index` 都从 1 开始，跨文件比较无意义。

### 3.3 序号重排

合并后必须把 `f.index` 重写为全局序号 `1..N`。原因：

- 异常点的 `frameIndex`、上下文窗口的 `contextStart/contextEnd`、`byIdx` 映射全部以全局 `index` 为键。
- 若保留各文件自己的序号，会出现多个帧共用同一 `index`，`byIdx` 覆盖、上下文窗口错位。

同时记录每个源文件在全局时间线中的区间（`firstIndex` / `lastIndex` / `startMs` / `endMs` / `frames`），写入 `PcapSourceInfo`，供「源文件时间线」面板展示。

## 4. 字节回读：按 sourceFileId 路由

多文件会话**没有单一连续 buffer**，`state.source` 为 `null`。所有需要帧原始字节的地方必须走 `makeMultiFileReader(files)`：

```ts
const read = makeMultiFileReader(state.sourceFiles);
const bytes = read(frame); // 按 frame.sourceFileId 找到对应文件，再按帧偏移切片
```

偏移口径与单文件一致：

- pcapng 帧用 `_ngDataOff`（EPB 数据区绝对偏移）
- 经典 pcap 帧用 `f.offset + 16`（跳过 16 字节 record header）
- 越界返回 `null`，调用方必须处理

### 4.1 必须走多文件读取器的位置

| 位置 | 用途 |
|---|---|
| `withDerivedMulti` | 提取四次握手（`extractHandshakes`） |
| `eapolBodyOfMulti` | MIC 校验时取 EAPOL body |
| `frameReaderMulti` | ContextInspector 懒解码协议树 |
| `buildMultiContextPcap` | 上下文窗口导出小 pcap |

**漏掉任何一处都会静默失效**：协议树空白、握手提取为 0、导出空文件，且不报错。

## 5. 内存模型与边界

| 项 | 多文件会话 | 单文件流式会话 |
|---|---|---|
| 原始字节 | 全部读入内存（每个 `File.arrayBuffer()`） | 常驻磁盘，按需读盘 |
| 帧元数据 | 常驻内存 | 常驻内存 |
| 适用规模 | 多个中小文件（典型：按小时滚动的抓包） | 单个数十 GB 文件 |

**这是有意的取舍**：文件夹场景通常是「很多个小文件」，总量可控；单个巨型文件应先用流式索引单独打开，不要塞进文件夹链路。

若目录下存在超大文件，`loadPcapFolder` 会因内存压力变慢甚至失败——这是已知边界，不是缺陷。

## 6. 能力降级

多文件会话下 `detectAnomalies(frames, flows, byIdx, null)` 传入 `source = null`，与流式模式同口径：

- **跳过依赖 dissect 的注解**（应用层协议相关异常）。
- 保留不依赖原始字节的检测：重传、无响应、EAPOL、AMSDU、信号强度等。

原因：`detectAnomalies` 的同步签名只接受单一 `ArrayBuffer`，多文件下无法提供。若需要完整注解，应改为异步读取器版本。

## 7. 导出

`buildContextPcap(state, list)` 的分支顺序：

```ts
if (state.source) return buildSubPcapFromSegments(state.source, linktype, list);
if (state.sourceFiles.length) return buildMultiContextPcap(state.sourceFiles, linktype, list);
if (!state.fileHandle) return null;
// 流式：按需读盘取连续区间
```

`buildMultiContextPcap` 的做法：按 `sourceFileId` 把待导出帧分组，每组用该文件的 `bytes` 切片重建子 pcap，最后把多个 Blob 顺序拼成一个 pcap。

**已知限制**：拼接后的 pcap 使用 `state.summary.linktype`（取首个文件的链路层类型）。若目录内文件链路层不一致（如混入 Ethernet 抓包），导出结果对非首个文件可能无法正确解析。`buildMultiSummary` 会在 `warnings` 中提示链路层不一致。

## 8. 硬性约束清单

新增或修改多文件相关代码时逐条核对：

1. **帧必须打 `sourceFileId`**，否则字节回读找不到文件。
2. **排序次键用文件内 `order`，不用 `index`**。
3. **合并后必须重排全局 `index`**，并同步更新 `byIdx`。
4. **任何取帧字节的代码都要判断 `state.sourceFiles.length`**，不能假设 `state.source` 存在。
5. **`runKeys` 的守卫条件必须包含 `sourceFiles.length`**，否则多文件会话下密钥应用会被提前 return 掉。
6. **导出入口的守卫条件同样要包含 `sourceFiles.length`**（ContextInspector、BatchExportBar）。
7. **不要因 `utilization` 单独建 AP 行**——沿用 `ap-overview.ts` 的既有约束。

## 9. 相关文件

| 文件 | 职责 |
|---|---|
| `src/lib/multi-file.ts` | `loadPcapFolder` / `makeMultiFileReader` / `buildMultiSummary` |
| `src/lib/analysis-store.tsx` | `sourceFiles` 状态、`PARSE_DONE_MULTI`、`withDerivedMulti`、`loadFolder`、`frameReaderMulti`、`buildMultiContextPcap` |
| `src/components/DropZone.tsx` | 文件夹入口、拖入多文件识别、拼接进度条 |
| `src/components/SourceFilesPanel.tsx` | 源文件时间线面板（仅多文件会话渲染） |
| `src/types/pcap.ts` | `PcapSourceInfo`、`PcapFrame.sourceFileId` |
