# PacketScope 桌面版技术上下文

## Dependencies
- 无额外第三方运行时依赖：解析、解密、导出均使用浏览器原生能力（WebCrypto、TextEncoder、Blob）。
- 图标使用模板自带的 `lucide-react`，UI 复用 `src/components/ui/**` 的 shadcn 组件。

## Architecture
- 状态管理为自建极简 store（`src/lib/store.ts`），通过 `useSyncExternalStore` 暴露 `useWorkbench()` 与 `workbenchActions`，不引入 Redux/Zustand。
- 类型契约集中在 `src/lib/types.ts`，所有模块（解析、分析、导出、UI）都从该文件取类型和中文标签映射，避免接口漂移。
- 数据流：文件/演示数据 → `parseCapture()` 得到 `ParseResult` → `buildStreams()` / `detectAnomalies()` / `analyzeChannels()` 派生分析结果 → store 统一保存 → 各面板与编辑区订阅渲染。
- 解密是增量流程：`installWpaKey()` 只返回解密后的帧，由 store 合并回原帧列表后重新派生分析结果。
- 外壳沿用 VSCode 分区：`AppShell` 装配 TopBar / ActivityBar / Sidebar / EditorArea / BottomPanel / StatusBar；侧边栏只做视图切换，具体面板在 `src/components/panels/`。

## What Didn't Work
- ❌ 侧边栏内联实现五个面板 → 文件膨胀且与 `src/components/panels/` 重复 → 改为侧边栏只 import 独立面板组件。

## Lessons
- TypeScript 5.7 起 `Uint8Array` 是 `Uint8Array<ArrayBufferLike>`，不能直接作为 WebCrypto 的 `BufferSource`；需要拷贝成独立 `ArrayBuffer`（见 `decrypt.ts` 的 `buf()`）后再传入 `importKey` / `decrypt`。
- 演示抓包为本地合成的随机密文字节，没有真实握手密钥，解密面板在演示数据下必然显示 0 解密帧；这是预期行为，不要当 bug 修。
- 组件内不能把 `useMemo` 放在提前 `return` 之后，否则违反 Hooks 顺序。
