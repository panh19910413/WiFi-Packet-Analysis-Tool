# 故障排查手册

本文解决什么问题：把「页面不对了 / 解析没结果 / 解密失败 / 导出空文件」这类现象，快速映射到具体代码位置和修复动作。按现象查，不要按文件查。

## 0. 通用定位顺序

遇到任何异常，先按这个顺序走一遍，能覆盖八成问题：

1. **看控制台**：`pageerror` 与 `console.error` 优先于界面表现。本项目大量逻辑在 `src/lib/`，出错往往只打日志不弹提示。
2. **看解析诊断条**：`ParseDiagnostics` 组件只在存在跳过帧、错误聚合或警告时出现，它汇总了 `summary.warnings`。
3. **确认会话类型**：`state.source`（内存单文件）/ `state.fileHandle`（流式大文件）/ `state.sourceFiles`（多文件拼接）三者互斥，走错分支的代码会静默返回 `null`。
4. **确认帧序号口径**：`PcapFrame.index` 从 **1** 开始，`byIdx` 是 `Map<number, PcapFrame>`。用 0 起算去查必然查不到。

## 1. 页面白屏 / 整页不渲染

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 打开就白屏，控制台有 `Rendered more hooks than during the previous render` | `src/components/ContextInspector.tsx`：hook 必须无条件调用，`if (!anomaly) return` 之类的 early-return 不能放在 `useState` / `useMemo` 之前 | 把所有 hook 提到 early-return 之上，用 `anomaly ? ... : undefined` 做空值分支 |
| 白屏且无报错 | `src/routes/index.tsx` 的 `WorkbenchInner`；`src/router.tsx` | 检查 `routeTree.gen.ts` 是否过期（`pnpm run build` 会重新生成），不要手改生成文件 |
| 刷新非根路径 404 | 部署侧 history fallback | 静态托管需把未知路径回退到 `index.html`，见 `docs/release.md` |

## 2. 拖入文件后没有反应

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 拖入无任何反馈 | `src/components/DropZone.tsx` 的 `onDrop` / `handleFiles` | 确认 `onDragOver` 里调用了 `e.preventDefault()`，否则浏览器禁止放置，`onDrop` 永不触发 |
| 拖入多个文件被当成单文件 | `handleFiles` 中 `files.length > 1` 分支 | 多文件应走 `handleFolder`（文件夹拼接），单文件才走 `parseFile` |
| 选文件夹没反应 | `dirRef` 对应的 `<input webkitdirectory>` | `webkitdirectory` 需通过 `{...({ webkitdirectory: '', directory: '' } as Record<string, string>)}` 透传，React 不认这个属性名 |
| 按钮全部点不动 | `busy` 计算 | `busy = state.parsing \|\| scanning \|\| !!folder`，任一为真时容器带 `pointer-events-none`；确认没有卡在未清理的进度态 |

## 3. 解析出 0 帧 / 帧数明显偏少

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 0 帧 | `src/lib/pcap-parser.ts` 的 `parsePcap` / `parsePcapNg` 魔数判定 | 确认文件头是 `d4c3b2a1` / `a1b2c3d4`（pcap）或 `0a0d0d0a`（pcapng）；扩展名对但内容不是 pcap 会直接抛错 |
| 帧数只有预期的一小部分 | `src/lib/pcap-index.ts` 的跨块 carry 逻辑 | 跨块半截帧必须 `carry = buf.subarray(p).slice()` 且 **pos 只推进到 p**；推进整块会丢 carry 并重复计数 |
| pcapng 只解析出第一块 | `parsePcapNg` 的巨型块分支 | 处理完巨型块后要 `continue outer` 回主循环，否则后续块被跳过 |
| 多文件拼接后帧数对不上 | `src/lib/multi-file.ts` 的 `loadPcapFolder` | 只收 `.pcap/.pcapng/.cap/.dmp`；确认每个文件都成功 `parsePcap`，失败文件会被跳过 |

## 4. 协议树空白 / 字段缺失

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 协议树整块不显示 | `ContextInspector` 的 `syncDissect` / `asyncDissect` | 内存会话走 `frameReader(state.source)`；流式走 `frameReaderAsync(state)`；多文件必须走 `frameReaderMulti(state.sourceFiles)`，三者选错就返回 `null` |
| 树能展开但字段为空 | `src/lib/dissect.ts` 的 `dissectFrame` | 确认该帧 `linktype` 分支存在；Radiotap 帧需先剥 radiotap 头再进 802.11 解析 |
| 改了帧内容但树还是旧的 | `ensureDissect` 的缓存 | `f.dissect` 是懒解码缓存，帧内容变化（重新解密/换密钥）时必须先清 `decrypted` 标记再重跑 |

## 5. WPA2 解密失败

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 握手提取不到 | `src/lib/eapol-extract.ts` 的 `findEapol` | 返回的是 **SNAP 起点 `hdr+8`**，EtherType 在 `d[hdr+6..7]`；偏移写错就永远匹配不到 |
| MIC 校验失败 | `src/lib/analysis-store.tsx` 的 `eapolBodyOf` / `eapolBodyOfMulti` | 计算 MIC 前必须把描述符 MIC 占位区清零；合成侧与校验侧偏移口径必须完全一致 |
| 解密后明文是乱码 | `src/lib/ccmp-run.ts` | 确认 TK 来自同一组握手（`cacheTemporalKey` 之后才有效）；会话失效需重新应用密钥 |
| 单测全绿但浏览器里解不开 | `tests/decrypt.test.ts` | 该用例绕过 MIC 校验直接取 TK，**不能证明合成侧 MIC 有效**；浏览器端必须走 `runKeys → verifyEapolMic` 链路验证 |
| 密钥面板输入后无变化 | `src/components/KeyPanel.tsx` | `ADD_KEY` 在 `source` 未就绪时只暂存不执行，由 `PARSE_DONE → withDerived → runKeys` 补跑；`?ssid=&pass=` 自动应用需等 `state.summary` 就绪 |

## 6. 导出为空 / 导出内容不对

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 点导出没反应 | `ContextInspector.handleExport` / `BatchExportBar.exportAll` 的守卫 | 守卫是 `!state.source && !state.fileHandle && !state.sourceFiles.length`，多文件会话漏判会直接 return |
| 导出文件打不开 | `src/lib/pcap-export.ts` 的 `buildSubPcapFromSegments` | 子 pcap 必须重写全局头（linktype 与原文件一致），不能直接拼原始记录 |
| 多文件会话导出缺帧 | `analysis-store.tsx` 的 `buildMultiContextPcap` | 按 `sourceFileId` 分组切片，找不到对应源文件的帧会被跳过；确认 `sourceFileId` 已打标 |
| 解密明文导出后 Wireshark 不认 | `src/lib/decrypted-export.ts` | 必须剥 CCMP 头、LLC/SNAP 转 Ethernet II，`linktype=1` |
| 导出没进「结果输出目录」 | `src/lib/output-store.ts` 的 `outputArtifact` | 所有导出点必须走这个统一出口，禁止散调 `downloadBlob`；目录权限被拒会清配置并回退下载 |

## 7. 界面遮挡 / 布局错乱

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 顶栏下拉面板被主体盖住 | `src/routes/index.tsx` 的 `<header>` | `header` 与 `main` 是兄弟节点，`main` 在 DOM 中靠后；`header` 必须带 `relative z-40` 建立层叠上下文，否则内部 `absolute z-50` 面板会被主体内的 `relative` 元素压住 |
| 窄屏左栏流列表被裁掉 | `src/routes/index.tsx` 的 grid 容器 | `xl` 以下用 `grid-cols-1` + `main` 的 `overflow-y-auto` + grid 的 `min-h-full`（不能用 `h-full`） |
| 异常表被压成几十像素高 | 中列 `<section>` | `xl` 及以上必须给 `h-full`，否则 flex 子项按内容收缩 |
| 面板宽度拖拽后不记忆 | `src/components/ResizablePane.tsx` | 宽度存 localStorage（`packetscope-left-col`），双击复位；确认 storageKey 未变 |

## 8. 视觉白盒审计报异常

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| 审计等不到页面就绪 | `tests/visual/run-audit.ts` 的 `waitReady` / `waitStreamReady` | 不要依赖响应式隐藏元素（如顶栏「帧数」在窄视口被 `lg:flex` 隐藏）；改用始终可见的文案判定，如「AP 网络总览」 |
| 报 `overlap` 但肉眼看不出 | `tests/visual/audit.ts` 的判定阈值 | 重叠判定是「交集 > 较小矩形 30%」且排除嵌套；先看 `clip` 字段确认祖先裁切盒是否算错 |
| 批量连跑偶发 1 条告警、单独复跑为 0 | 采集时序 | 属于采集抖动，先用单视口脚本复跑确认；能稳定复现才按真实缺陷处理 |
| 审计跑不完 | 用例矩阵规模 | 5 视图 × 4 视口 × N 场景，单次执行会超时；按 `VIEWPORTS` / `LOADERS` 环境变量分批跑 |

## 9. 构建与类型检查

| 现象 | 定位路径 | 修复方法 |
|---|---|---|
| `TS5+ BlobPart` 类型报错 | 向 `new Blob([...])` 传 `Uint8Array<ArrayBufferLike>` | 先 `bytes.slice().buffer as ArrayBuffer` 拷贝；类字段声明用 `Uint8Array<ArrayBuffer>[]` 收窄 |
| `Conflicting configuration paths` | `src/routes/` 文件命名 | 两个文件映射到同一 URL（如 `index.tsx` 与无路径布局的 `index`）；改文件名或父布局，不要手改 `routeTree.gen.ts` |
| 新增异常类型后类型检查失败 | `src/types/pcap.ts` | 新增 `FrameStatus` 必须同时补 `FRAME_STATUS_META` 与 `STATUS_GROUPS`，并让 `diagnostics.ts` 的 SEV/CONCLUSION 表覆盖 |
| 主包体积告警 | `vite.config.ts` | 已知情况，不影响功能；优化方向见 `docs/performance.md` |

## 10. 排查时不要做的事

- **不要靠猜改代码**：先确认会话类型（`source` / `fileHandle` / `sourceFiles`）和帧序号口径，这两处错判会让人在错误的分支里反复打补丁。
- **不要用 `@ts-ignore` 掩盖类型错误**：本项目类型契约是跨模块的唯一约定，压掉报错等于放弃契约。
- **不要为单次现象加全局兜底**：例如给 `html` / `body` 加 `pointer-events: none`，会让整棵应用树不可交互。
- **不要跳过复测**：构建通过只说明编译没问题，界面/交互类修复必须在浏览器里实际复现原路径确认消失。
