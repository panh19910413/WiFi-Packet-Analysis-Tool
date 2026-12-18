# 编码规范

本文解决什么问题：统一 TypeScript / React 的写法与命名，让代码在多人协作和长期迭代中保持可读、可改、可测。规范以「能被工具检查的优先交给工具，工具管不到的写在这里」为原则。

## 1. 语言与类型

### 1.1 严格模式

`tsconfig.json` 已开启 `strict`。不要用 `any` 绕过类型检查：

```ts
// ❌ 关闭类型检查，错误被推迟到运行时
function parse(bytes: any) { ... }

// ✅ 用具体类型或 unknown + 收窄
function parse(bytes: Uint8Array): PcapFrame[] { ... }
function handle(e: unknown) {
  if (e instanceof Error) console.error(e.message);
}
```

`as never` 只允许出现在「类型系统无法表达、但运行时确实成立」的边界处（如把 `PcapFrame[]` 传给只读签名），且必须紧跟一行注释说明原因。禁止用它消除本可以正常修复的类型错误。

### 1.2 类型定义位置

| 类型性质 | 放置位置 |
|---|---|
| 跨模块共享的领域类型（`PcapFrame`、`FrameStatus`、`AnalysisSummary`） | `src/types/pcap.ts` |
| 单个模块内部的中间结构 | 该模块文件内，不导出 |
| 组件 Props | 组件文件内，`interface XxxProps` |

**共享契约改动必须同步全部消费方**。例如新增 `FrameStatus` 成员时，必须同时补 `FRAME_STATUS_META` 与 `STATUS_GROUPS`，否则类型检查失败——这是刻意设计的编译期保护，不要用 `as` 绕过。

### 1.3 类型收窄

联合类型分支里优先用判别字段收窄，而不是断言：

```ts
// ✅ 判别联合
type Action =
  | { type: 'PARSE_DONE'; summary: AnalysisSummary }
  | { type: 'PARSE_ERROR'; message: string };

function reduce(a: Action) {
  if (a.type === 'PARSE_ERROR') return a.message; // 此处 a 已收窄
  return a.summary.fileName;
}
```

## 2. 命名约定

| 对象 | 规则 | 示例 |
|---|---|---|
| 类型 / 接口 / 枚举 | PascalCase | `PcapFrame`、`DissectInfo` |
| 函数 / 变量 | camelCase | `parsePcap`、`frameReader` |
| 常量（模块级不可变） | UPPER_SNAKE_CASE | `STREAM_THRESHOLD`、`ANOMALY_CAP` |
| React 组件 | PascalCase，文件名同组件名 | `AnomalyTable.tsx` → `AnomalyTable` |
| Hook | `use` 前缀 | `useAnalysis` |
| 布尔值 | `is` / `has` / `can` / `should` 前缀 | `isStreaming`、`hasKey` |
| 事件回调 Props | `on` 前缀 | `onPick`、`onDownload` |
| 内部私有字段 | `_` 前缀（仅用于扩展第三方结构） | `_ngDataOff` |

**领域缩写保持全大写**：`AP`、`STA`、`BSSID`、`SSID`、`EAPOL`、`CCMP`、`PMK`、`PTK`、`TK`、`MIC`。不要写成 `Ap`、`Sta`、`Bssid`。

**中文注释，英文标识符**。注释解释「为什么」，不复述「做了什么」：

```ts
// ❌ 复述代码
// 遍历 frames 并累加
for (const f of frames) total += f.len;

// ✅ 解释原因
// 流式会话下 source 为 null，只能按帧偏移累加，不能整块切片
for (const f of frames) total += f.len;
```

## 3. React 组件

### 3.1 导出形式

自建组件一律**具名导出**，禁止 `export default`：

```tsx
// ✅
export function AnomalyTable() { ... }
// import { AnomalyTable } from '@/components/AnomalyTable';

// ❌
export default function AnomalyTable() { ... }
```

原因：具名导出在重构改名时能被编辑器可靠追踪，且与 `src/components/ui/` 下 shadcn 预置组件的风格一致。

### 3.2 文件与职责

- 单文件软上限约 260 行；内联了紧耦合父子组件（如拖拽容器 + 子项）可放宽到约 320 行。
- 一个文件只做一件事。列表渲染、数据聚合、导出逻辑分属不同模块。
- 紧耦合父子组件（共享 pointer 捕获、ref、focus、选中态）**写在同一个文件内**，子组件用 `function Child(){}` 内联，不拆文件、不跨文件传回调。

### 3.3 Hooks 规则

**Hooks 必须无条件调用**，不能放在 early return 之后：

```tsx
// ❌ 未选择 → 已选择 切换时 hook 数量变化，触发 Rendered more hooks 崩溃
if (!anomaly) return <Empty />;
const [open, setOpen] = useState(false);

// ✅ 先声明全部 hook，再分支渲染
const [open, setOpen] = useState(false);
const centerFrame = anomaly ? state.byIdx.get(anomaly.frameIndex) : undefined;
if (!anomaly) return <Empty />;
```

`useMemo` / `useEffect` 的依赖数组必须完整。若确实需要「只在某字段变化时重算」，把该字段单独列进依赖，而不是省略依赖或加 `eslint-disable`。

### 3.4 状态管理

- 全局会话状态统一走 `src/lib/analysis-store.tsx` 的 Context + `useReducer`，组件通过 `useAnalysis()` 读取。
- 组件内部 UI 状态（展开/收起、输入草稿）用 `useState`，不要塞进全局 store。
- 派生数据用 `useMemo` 计算，不要在 reducer 里存冗余副本。

## 4. 样式

- 统一用 Tailwind v4 utility，样式入口固定为 `src/styles.css`。
- 颜色使用语义 token：`bg-background`、`text-foreground`、`text-muted-foreground`、`border-border`、`bg-card`、`bg-primary`。不要写死十六进制色值。
- 需要主题外的颜色时，用任意值语法 `bg-[ghostwhite]`，或先在 `src/styles.css` 用 `@theme` 定义 `--color-*` 再使用对应类。**禁止**直接拼出未定义的 `bg-ghostwhite`。
- 数字、MAC、时间戳等需要等宽对齐的内容加 `font-hex`。
- 浮层（下拉、弹层）必须显式声明 `z-index`，且其祖先容器要建立层叠上下文，否则会被后续兄弟节点覆盖。

## 5. 异步与错误处理

```ts
// ✅ 异步函数显式标注返回类型，错误在边界处收敛
async function loadFolder(files: File[]): Promise<void> {
  try {
    const { summary } = await loadPcapFolder(files);
    dispatch({ type: 'PARSE_DONE_MULTI', summary, frames: summary.frames, sourceFiles: [] });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') return; // 用户取消不是错误
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}
```

- 用户取消（`AbortError`）与真实失败必须区分处理，不要把取消当成错误弹 toast。
- 只在系统边界（文件输入、网络响应、用户输入）做校验；内部模块之间信任类型契约，不重复防御。
- 不要吞掉异常。要么处理，要么向上抛，禁止空 `catch {}`。

## 6. 二进制与字节处理

本项目大量处理原始字节，以下规则来自实际踩坑：

- `Uint8Array<ArrayBufferLike>` **不能**直接传给 `new Blob([...])`，需先拷贝：`bytes.slice().buffer as ArrayBuffer`。
- 类内部持有字节数组时，字段类型收窄为 `Uint8Array<ArrayBuffer>[]`。
- 浏览器端读 Blob 用 `arrayBuffer()`，不要用 `array()`。
- 多字节整数一律显式指定字节序，不要依赖平台默认：

```ts
const len = (b[off] << 8) | b[off + 1]; // 大端，显式写出
```

- 偏移量计算必须写清基准（帧起点 / SNAP 起点 / 描述符起点），并在注释里标注。EAPOL 相关偏移尤其容易错位，改动前先读 `docs/wpa2-decryption.md`。

## 7. 导入顺序

按以下分组，组间空一行：

```ts
// 1. React / 框架
import { useEffect, useMemo, useState } from 'react';
import { createFileRoute } from '@tanstack/react-router';

// 2. 第三方库
import { ChevronDown } from 'lucide-react';
import { toast } from 'sonner';

// 3. 项目内部（@/ 别名）
import { useAnalysis } from '@/lib/analysis-store';
import { FRAME_STATUS_META } from '@/types/pcap';

// 4. 同目录相对导入
import { DemoLibraryPanel } from './DemoLibraryPanel';
```

路径别名 `@/*` → `src/*`，跨目录引用一律用别名，不用 `../../`。

## 8. 提交前自检

```bash
pnpm run typecheck   # 类型检查
pnpm test            # 单元测试
pnpm run build       # 生产构建
```

三项全绿才能提交。CI 会执行同样的检查，见 `.github/workflows/ci.yml`。

## 9. 相关文档

- [architecture.md](./architecture.md) — 分层与模块职责
- [development.md](./development.md) — 本地调试与常见坑
- [testing.md](./testing.md) — 测试分层与新增用例
- [../CONTRIBUTING.md](../CONTRIBUTING.md) — 文件归属、提交规范、PR 要求
