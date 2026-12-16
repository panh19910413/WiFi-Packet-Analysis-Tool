# 开发指南

本文说明本地开发环境、调试技巧和项目里踩过的坑。

## 1. 环境准备

```bash
pnpm install
pnpm run dev
```

开发服务固定端口 3015，`strictPort` 开启——端口被占用会直接报错而不是静默换端口，避免你打开的是旧实例。

## 2. 命令

| 命令 | 作用 |
|---|---|
| `pnpm run dev` | 开发服务（HMR 关闭，改代码后需刷新） |
| `pnpm run build` | 生产构建 |
| `pnpm run typecheck` | 仅类型检查 |
| `pnpm test` | 单元测试（vitest，Node 环境） |
| `pnpm run preview` | 预览构建产物 |

**提交前必须跑通 `pnpm test` 和 `pnpm run build`**，CI 会做同样的检查。

## 3. 调试技巧

### 3.1 用 URL 参数快速复现

| 参数 | 作用 |
|---|---|
| `?autoDemo=1` | 自动载入演示抓包 |
| `?demo=<场景id>` | 载入指定演示场景 |
| `?sel=<异常ID>` | 自动选中该异常点 |
| `?view=utilization` | 直接打开指定视图 |
| `?ssid=<SSID>&pass=<口令>` | 自动应用解密口令 |

这些参数让你不用每次手动拖文件、点异常，直接跳到要调试的状态。

### 3.2 演示场景库

`src/lib/demo-scenarios/` 下有 13 个场景，每个文件一个场景，手工构造 Radiotap + 802.11 字节流：

| 文件 | 场景 |
|---|---|
| `rf.ts` | 弱信号、FCS 错误 |
| `air-mgmt.ts` | Deauth、关联失败 |
| `mgmt-ext.ts` | PS-Poll 超时、未知管理帧 |
| `transport.ts` | TCP 重传、乱序 |
| `transport-ext.ts` | 零窗口、快重传、挥手异常 |
| `app-layer.ts` | HTTP 错误、DNS 失败、DHCP NAK |
| `eapol-decrypt.ts` | 完整四次握手（可解密） |
| `wpa3.ts` | SAE 认证拒绝 |
| `six-ghz.ts` | 6GHz WiFi 6E/7 |

新增场景时，在 `demo-library.ts` 的 `DEMO_SCENARIOS` 里声明 `highlights`（该场景应产出的异常类型），`tests/engine.test.ts` 会校验声明的类型是否真的产出。

### 3.3 大文件测试

不需要真的准备 GB 级文件。`giant-pcap-synth.ts` 提供虚拟句柄：

```ts
const handle = makeGiantPcapHandle({ frames: 3_000_000 });
```

它实现 `getFile()` 返回一个按需生成字节的 `File` 对象，扫描器读到的数据是实时合成的，零磁盘占用。

## 4. 常见坑

### 4.1 EAPOL 合成与校验必须同口径

三处偏移必须完全一致，任一不一致都会导致 MIC 校验失败：

1. **描述符偏移**：key descriptor 从 SNAP+4 起写入
2. **MIC 清零**：计算前必须 `fill(0, descStart+80, descStart+96)`
3. **SNAP/EtherType 定位**：EtherType 在 `d[hdr+6..7]`，不是 `d[hdr+8..9]`

`findEapolOff` 和 `findEapol` 统一返回 SNAP 起点 `hdr+8`。

### 4.2 BlobPart 类型

TS5+ 的 `BlobPart` 不接受 `Uint8Array<ArrayBufferLike>`：

```ts
// 错误
new Blob([bytes])
// 正确
new Blob([bytes.slice().buffer as ArrayBuffer])
```

类内部字段声明用 `Uint8Array<ArrayBuffer>[]` 收窄。

### 4.3 流式模式下 source 为 null

任何假设有整内存 buffer 的代码在流式模式下会静默失效。需要原始字节时走：

```ts
const read = makeAsyncFrameReader(handle);
const bytes = await read(frame);
```

### 4.4 帧序号从 1 开始

`PcapFrame.index` 从 1 开始，不是 0。数组下标和帧序号不能混用。

### 4.5 VirtualList 行高必须精确

`itemHeight` 必须与 CSS 实际高度完全一致，差 1px 都会导致滚动定位逐渐错位。

### 4.6 802.11 管理帧子类型

| subtype | 帧类型 |
|---|---|
| 0 | AssocReq |
| 1 | AssocResp |
| 2 | ReassocReq |
| 3 | ReassocResp |
| 11 | **Authentication** |
| 12 | Deauth |
| 13 | Disassoc |

Authentication 是 11 不是 1。曾因写成 1 导致 TypeScript 窄化冲突。

### 4.7 Radiotap 字段对齐

每个字段有自己的对齐要求，读取前必须对齐游标：

```ts
const align = (p: number, n: number) => (p + n - 1) & ~(n - 1);
```

不对齐会导致后续所有字段错位。

### 4.8 跨块半截帧

`pcap-index.ts` 里 carry 必须 `slice()` 拷贝，且 `pos` 推进整块而非已消费位置。写错会静默丢帧。

### 4.9 解密缓存失效

重新解密或换密钥时必须 `clearTkCache()`，否则 UI 显示陈旧明文。

## 5. 代码规范

- **组件具名导出**：`export function Xxx`，禁止 `export default`
- **含 JSX 的文件必须 `.tsx`**，`.ts` 只放纯逻辑
- **单文件软上限约 260 行**，超过考虑拆分
- **共享类型放 `src/types/`**，组件不各自定义跨组件 Props
- **禁止修改 `src/components/ui/**`**（shadcn 预置）和 `src/routeTree.gen.ts`（自动生成）

## 6. 新增异常类型的检查清单

1. `src/types/pcap.ts` — `FrameStatus` 加类型
2. `src/types/pcap.ts` — `FRAME_STATUS_META` 加标签和配色
3. `src/types/pcap.ts` — `STATUS_GROUPS` 归入对应层
4. `src/lib/diagnostics.ts` — `SEV` 加严重度
5. `src/lib/diagnostics.ts` — `CONCLUSION` 加结论模板
6. `src/lib/diagnostics.ts` — 写检测逻辑
7. `tests/engine.test.ts` — 加用例

漏掉 1–5 任一步，TypeScript 的 `Record<FrameStatus, ...>` 会直接报错。
