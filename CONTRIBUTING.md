# 协作开发指南

PACKETSCOPE 是纯前端项目（React 19 + Vite + TanStack Router + Tailwind v4），不依赖任何后端服务。任何人 clone 下来执行 `pnpm install` 即可完整运行，这是本项目协同开发的基础。

## 环境要求

- Node.js 20+
- pnpm 10+（**禁止使用 npm / yarn**，仓库只维护 `pnpm-lock.yaml`）

```bash
pnpm install
pnpm run dev      # 本地开发
pnpm test         # 单元测试（vitest，Node 环境）
pnpm run build    # 生产构建 + 类型检查
```

提交前必须本地跑通 `pnpm test` 和 `pnpm run build`，CI 会做同样的检查。

## 文件归属与分工

为避免冲突，以下区域有明确的修改权限。认领任务时请在 Issue 中写明要改的文件，同一时间不要两人改同一个文件。

### 核心区（仅维护者修改）

| 文件 | 说明 |
|---|---|
| `src/lib/pcap-parser.ts` | pcap/pcapng 二进制解析、Radiotap 逐 bit 解码、802.11 帧头解析 |
| `src/lib/dissect.ts` | Wireshark 风格协议树解码器 |
| `src/lib/wpa-crypto.ts` | WPA2 密码学（PBKDF2 / PRF-X / HMAC-MD5 / CCMP） |
| `src/lib/diagnostics.ts` | 异常检测引擎，SEV/CONCLUSION 表须覆盖全部 FrameStatus |
| `src/lib/analysis-store.tsx` | 全局会话状态机，含流式解析与解密管线 |
| `src/lib/pcap-index.ts` | 大文件分块扫描与索引 |
| `src/types/pcap.ts` | 共享类型契约 |

这些文件改动牵一发动全身，需要维护者评审。**新增异常类型时必须同时补 `FRAME_STATUS_META` 与 `STATUS_GROUPS`**，否则类型检查会失败。

### 开放区（欢迎贡献）

| 路径 | 说明 |
|---|---|
| `src/components/*.tsx` | 业务组件（不含 `ui/` 子目录） |
| `src/lib/demo-scenarios/*.ts` | 演示场景合成器，每个场景一个文件，天然隔离 |
| `tests/**` | 新增测试用例 |
| `src/styles.css` | 主题 token 与全局样式 |

### 禁止修改

- `src/components/ui/**` — shadcn/ui 预置组件，改动会与模板冲突
- `src/routeTree.gen.ts` — 由 Vite 插件自动生成
- `vite.config.ts` 中的 `server.port` / `strictPort` / `host` / `build.outDir` / `build.assetsDir`
- `package.json` / `index.html` 中的 `meoo-app-name` 占位符

## 提交规范

提交信息使用 Conventional Commits 前缀：

```
feat: 新增 6GHz 频段识别
fix: 修正 ARP 无响应检测的字段名匹配
perf: 流式补检跳过加密帧读盘
test: 补充导出链路区间偏移用例
docs: 更新协作指南
refactor: 收敛导出链路为单一实现
```

## Pull Request 要求

1. **小步提交**：单个 PR 控制在 3–5 个文件内，避免大 PR 冲突。
2. **CI 必须通过**：`pnpm test` 与 `pnpm run build` 全绿才能合并。
3. **说明改动动机**：PR 描述写清「解决什么问题」，而不只是「改了什么」。
4. **涉及协议解析的改动**：必须附带对应的测试用例，说明覆盖了哪种帧格式或异常类型。

## 测试约定

- 测试文件放 `tests/`，命名 `*.test.ts`，由 `vitest.config.ts` 的 `include` 匹配。
- 测试环境是 Node，**不能依赖浏览器 API**（`window`、`File`、`FileSystemFileHandle` 等需自行 mock）。
- 大文件场景用 `src/lib/giant-pcap-synth.ts` 的虚拟句柄方案，零磁盘占用模拟 GB 级 pcap。
- 演示场景回归在 `tests/engine.test.ts`，新增场景需同步在 `demo-library.ts` 声明 `highlights`，测试会校验声明的异常类型是否真的产出。

## 常见坑

- **EAPOL 合成与校验必须同口径**：描述符偏移、MIC 清零占位区、SNAP/EtherType 定位三处任一不一致，都会导致 MIC 校验失败。
- **`Uint8Array<ArrayBufferLike>` 不能直接传给 `new Blob([...])`**：需先 `bytes.slice().buffer as ArrayBuffer` 拷贝。
- **流式模式下 `state.source` 为 null**：任何假设有整内存 buffer 的代码都会静默失效，需走 `makeAsyncFrameReader` 按需读盘。
- **`pcap-parser` 的帧序号从 1 开始**，不是 0。
