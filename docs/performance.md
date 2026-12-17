# 性能规范

本文说明 PACKETSCOPE 的性能预算、渲染优化手段与分包策略。所有数值均标注来源文件与常量名，便于核对。

## 1. 性能预算

| 指标 | 预算 | 说明 |
|---|---|---|
| 首屏可交互 | < 2s（本地） | 首页 DropZone 渲染完成，无抓包文件时 |
| 主包体积 | < 600 kB（gzip < 200 kB） | 超过 500 kB 会触发 Vite chunk 警告，属已知情况 |
| 内存会话帧数 | < 200 万帧 | 超过后建议走流式索引 |
| 流式索引帧上限 | 3000 万帧 | `pcap-index.ts` 的 `MAX_INDEX_FRAMES` |
| 单次分块大小 | 32 MB | `pcap-index.ts` 的 `CHUNK_SIZE` |
| 流式触发阈值 | 512 MB | `pcap-index.ts` 的 `STREAM_THRESHOLD` |
| 异常点检测上限 | 5000 条 | `diagnostics.ts` 的 `ANOMALY_CAP` |
| 批量导出让出间隔 | 每 16 个异常点 | `BatchExportBar` 的 `YIELD_EVERY` |

**预算不是硬性红线，而是「超出就要说明理由」的阈值。** 新增功能若突破预算，PR 描述里必须写清为什么可以接受。

## 2. 两条解析链路的选择

| 链路 | 触发条件 | 内存占用 | 字节读取方式 |
|---|---|---|---|
| 内存解析 | 文件 < 512 MB | 整个文件常驻内存 | `getFrameBytes(source, f)` 直接切片 |
| 流式索引 | 文件 ≥ 512 MB | 仅帧元数据常驻，payload 留磁盘 | `makeAsyncFrameReader(handle)` 按需读盘 |
| 多文件拼接 | 用户选文件夹 | 各文件字节常驻内存 | `makeMultiFileReader(files)` 按 `sourceFileId` 路由 |

**关键约束**：流式模式下 `state.source` 为 `null`。任何假设「有整块内存 buffer」的代码都会静默失效，必须走异步读取器。这是本项目最容易踩的性能相关坑。

## 3. 渲染优化

### 3.1 长列表必须虚拟化

帧列表、异常表、流列表都可能上万行。统一使用 `src/components/VirtualList.tsx`，不要直接 `map` 渲染全量数据。

```tsx
// 正确：只渲染可视区
<VirtualList items={rows} itemHeight={28} renderItem={(r) => <Row {...r} />} />

// 错误：上万行一次性挂载，首帧卡死
{rows.map((r) => <Row key={r.id} {...r} />)}
```

### 3.2 协议树懒解码

`dissect.ts` 的 `ensureDissect(f, readBytes)` 只在用户展开协议树时才解码，结果缓存在 `f.dissect`。**不要在解析阶段批量解码所有帧**——这是本项目最大的性能陷阱，会让 10 万帧的会话直接卡死。

### 3.3 重计算用 useMemo 收敛

流聚合、异常检测、AP 利用率都是 O(n) 以上的计算。组件内派生数据必须 `useMemo`，依赖数组写全，避免每次渲染重算。

```tsx
const flows = useMemo(() => buildFlows(state.frames), [state.frames]);
```

### 3.4 状态更新避免整树重渲染

`analysis-store.tsx` 用 Context + useReducer。**Context value 变化会让所有消费组件重渲染**，因此：

- 大对象（`frames`、`byIdx`）只在解析完成时整体替换，不做逐帧 dispatch。
- 高频交互（拖拽调宽、滚动）用组件内部 state，不要进全局 store。
- 需要局部订阅时，把消费组件拆细，让变化只影响真正依赖它的子树。

### 3.5 批量任务主动让出主线程

超过 100ms 的同步循环必须分片，每片之间 `await new Promise((r) => setTimeout(r, 0))` 让出主线程，否则 UI 冻结、进度条不刷新。

参考 `BatchExportBar` 的 `YIELD_EVERY` 模式：每处理 16 个异常点更新一次进度并让出。

## 4. 分包策略

### 4.1 演示场景按需加载

`src/lib/demo-scenarios/*.ts` 通过动态 `import()` 分包，主包不含场景数据。新增场景时保持这个模式，不要静态 import 进主包。

```ts
// 正确：按需加载
const mod = await import('./demo-scenarios/six-ghz');

// 错误：静态引入会把场景数据打进主包
import { sixGhzScenario } from './demo-scenarios/six-ghz';
```

### 4.2 大依赖拆分

主包超过 500 kB 时，可用 `manualChunks` 把以下依赖拆出：

| 依赖 | 体积 | 是否首屏必需 |
|---|---|---|
| `recharts` | 大 | 否（仅图表视图） |
| `framer-motion` | 中 | 否（仅动效） |
| `@radix-ui/*` | 中 | 部分（按组件实际引用） |

### 4.3 清理未使用的 shadcn 组件

`src/components/ui/` 预置了 46 个组件，实际引用可能远少于此。定期统计引用情况，删除未使用的组件可减小构建体积。

## 5. 大文件专项

### 5.1 分块扫描的游标推进

`pcap-index.ts` 跨块处理半截帧时，`carry` 必须用 `buf.subarray(p).slice()` 拷贝，且 **`pos` 只推进到 `p`**。推进整块会丢 carry 并重复计数——历史上曾导致 3 GB 样本只索引出 245 万帧（实际 3362 万帧）。

### 5.2 按需读盘而非全量加载

流式会话导出上下文 pcap 时，`buildContextPcap` 用 `readRawRange` 读取连续区间，而不是把整个文件读进内存。新增导出功能必须沿用这个模式。

### 5.3 多文件拼接的内存边界

`loadPcapFolder` 把每个文件的 `ArrayBuffer` 常驻内存。适合「多个中小文件」场景；若单个文件本身就有几十 GB，应先单独用流式索引打开。

## 6. 性能问题排查路径

| 现象 | 优先排查 |
|---|---|
| 解析后页面卡死 | 是否在解析阶段批量解码协议树（应懒解码） |
| 滚动掉帧 | 长列表是否漏了虚拟化 |
| 进度条不动 | 同步循环是否没让出主线程 |
| 内存暴涨 | 是否把 payload 全量读进内存（应走流式） |
| 首屏慢 | 主包是否混入了场景数据或大依赖 |
| 切换视图卡顿 | Context 是否因高频 state 变化导致整树重渲染 |

## 7. 新增功能的性能自查清单

- [ ] 长列表用了 `VirtualList`，没有全量 `map`
- [ ] 协议树走 `ensureDissect` 懒解码，没有批量预解码
- [ ] 派生数据用 `useMemo`，依赖数组写全
- [ ] 超过 100ms 的同步循环分片并让出主线程
- [ ] 大文件路径走流式索引，没有假设 `state.source` 存在
- [ ] 演示场景用动态 `import()`，没有静态引入主包
- [ ] 新增依赖评估过体积，必要时配置 `manualChunks`
