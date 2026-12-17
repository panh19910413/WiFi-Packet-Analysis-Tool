# 依赖管理规范

本文说明 PACKETSCOPE 的依赖引入、升级、锁文件与清理规则。项目是纯前端应用，**没有后端、没有第三方协议库**——pcap 解析、Radiotap 解码、802.11 帧解析、协议 dissect、WPA2 密码学全部手写在 `src/lib/`。这条底线决定了本项目的依赖策略：**能自己写的核心能力不引库，能少引一个就少引一个**。

## 1. 包管理器

| 项 | 规定 |
|---|---|
| 包管理器 | **pnpm 10+**，禁止 npm / yarn / bun |
| 锁文件 | 只维护 `pnpm-lock.yaml`，必须提交 |
| 安装命令 | `pnpm install`（禁止 `pnpm i <pkg>` 单装，见 §3） |
| 镜像 | `.npmrc` 固定 `registry=https://registry.npmmirror.com/`；镜像超时可临时加 `--registry=https://registry.npmjs.org` 重试一次 |
| Node 版本 | 20+（CI 与本地一致） |

**为什么只认 pnpm**：pnpm 的硬链接存储让 `node_modules` 体积可控，且 `pnpm-lock.yaml` 的完整性校验比 `package-lock.json` 更严格。混用包管理器会产生两套锁文件，CI 的 `--frozen-lockfile` 会直接失败。

## 2. 依赖分层

`package.json` 中依赖分三类，引入前先判断属于哪一层：

| 层 | 位置 | 判定标准 | 示例 |
|---|---|---|---|
| 运行时依赖 | `dependencies` | 打包进 `dist/`，用户浏览器会执行 | `react`、`@tanstack/react-router`、`lucide-react` |
| 构建/工具依赖 | `devDependencies` | 只在开发、构建、测试阶段使用 | `vite`、`typescript`、`vitest`、`tsx` |
| 禁止引入 | — | 见 §4 | 任何后端框架、协议解析库 |

**判断口诀**：这个包会不会出现在 `dist/assets/*.js` 里？会 → `dependencies`；不会 → `devDependencies`。放错层会导致生产包体积虚增或构建期缺包。

## 3. 引入新依赖的流程

### 3.1 先问三个问题

1. **能不能自己写？** 核心能力（协议解析、密码学、二进制处理）必须手写，不引库。理由：这些逻辑是本项目的价值所在，引库等于把核心能力外包，且第三方库的字段口径与我们的 `PcapFrame` 契约未必一致，适配成本往往高于自写。
2. **现有依赖能不能覆盖？** 引入前先查 `package.json`。例如日期格式化已有 `date-fns`，不要再引 `dayjs`；图标已有 `lucide-react`，不要再引 `react-icons`。
3. **体积代价是多少？** 用 `pnpm why <pkg>` 看它是否已被间接引入；用 bundlephobia 类工具估算 gzip 体积。**单个依赖 gzip 超过 50 kB 需要说明理由**，超过 150 kB 原则上拒绝。

### 3.2 正确的安装方式

```bash
# 1. 先改 package.json，把依赖写进对应层
# 2. 再统一安装
pnpm install
```

**禁止 `pnpm i <pkg>` 单装**。单装会绕过 `package.json` 的显式声明，容易把依赖装进错误的层，且不会触发完整的锁文件重算。改 `package.json` 后 `pnpm install` 是唯一正确路径。

### 3.3 引入后必须做的事

- 确认 `pnpm-lock.yaml` 已更新并一起提交。
- 若依赖只在某个页面/场景使用，用**动态 `import()`** 分包，不要进主包。演示场景合成器（`src/lib/demo-scenarios/*`）就是按此规则分包的。
- 在 PR 描述里写清：为什么需要它、替代方案是什么、体积影响多少。

## 4. 禁止引入的依赖

| 类别 | 原因 |
|---|---|
| 后端框架（express / koa / fastify / Nest / Flask / Django 等） | 项目是纯前端，无服务端进程 |
| 协议解析库（如现成的 pcap / 802.11 / WPA 解析库） | 核心能力必须手写，见 §3.1 |
| 状态管理库（redux / zustand / jotai / mobx） | 已有 `Context + useReducer`（`analysis-store.tsx`），再引一套会产生双状态源 |
| 动画库（framer-motion 等） | 动效用 CSS keyframes 或 `tw-animate-css`；`framer-motion` 虽在依赖中，但新代码不应再依赖它 |
| 重复的 UI 组件库（antd / MUI / chakra） | 已有 shadcn/ui 预置组件，重复引入会导致样式体系冲突 |
| 重复的工具库（lodash / ramda / dayjs / moment） | 原生 ES2022 已覆盖大部分场景；日期用 `date-fns` |
| 任何需要原生编译的包 | 沙箱与 CI 均无 C/C++ 编译环境 |

## 5. 升级规范

### 5.1 版本号写法

| 写法 | 含义 | 本项目用法 |
|---|---|---|
| `^1.2.3` | 允许次版本与补丁升级 | **默认写法**，用于绝大多数依赖 |
| `~1.2.3` | 只允许补丁升级 | 用于对次版本变更敏感的核心依赖 |
| `1.2.3` | 锁定精确版本 | 仅用于已知有破坏性次版本发布的包（如 `esbuild`） |

**禁止使用 `*`、`latest`、`>=x`**——这些写法让构建结果不可复现。

### 5.2 升级节奏

- **补丁版本**（`1.2.3 → 1.2.4`）：可随时升级，`pnpm update` 后跑 `pnpm test` + `pnpm run build`。
- **次版本**（`1.2 → 1.3`）：单独一个 PR，说明变更点，重点回归受影响功能。
- **主版本**（`1.x → 2.x`）：必须单独 PR，附迁移说明与回归清单。React、Vite、TanStack Router 的主版本升级需要维护者评审。

### 5.3 升级后必须验证

```bash
pnpm install
pnpm run typecheck   # 类型契约是否被破坏
pnpm test            # 77 项单测
pnpm run build       # 生产构建
```

四项全绿才算升级完成。**类型检查通过不代表运行时正确**——涉及协议解析或密码学的依赖升级，必须额外跑一次浏览器端验收（载入演示场景，确认异常点与解密结果不变）。

## 6. 锁文件规范

- `pnpm-lock.yaml` **必须提交**，且与 `package.json` 保持同步。
- CI 使用 `pnpm install --frozen-lockfile`：锁文件与 `package.json` 不一致时直接失败，这是有意的——防止「本地能跑、CI 装出另一套版本」。
- **禁止手工编辑锁文件**。需要调整时改 `package.json` 后重新 `pnpm install`。
- 合并冲突时**不要手工解冲突**：以目标分支的锁文件为准，重新 `pnpm install` 生成。
- 锁文件变更必须与 `package.json` 变更在同一个提交里，不允许分开提交。

## 7. 依赖清理

每季度做一次依赖体检：

```bash
pnpm outdated          # 列出可升级项
pnpm why <pkg>         # 查某个包被谁引入
```

清理规则：

- **未被引用的直接依赖**：`grep` 全仓确认无 import 后从 `package.json` 删除，再 `pnpm install`。
- **`src/components/ui/` 中未使用的 shadcn 组件**：可删除对应文件，但**不要**因此卸载 `@radix-ui/*` 依赖——其他组件可能仍在用，先 `pnpm why` 确认。
- **重复能力的依赖**：保留一个，删除其余，并同步改所有 import。

## 8. 安全相关

- 引入依赖前检查是否有已知漏洞（`pnpm audit`）。
- **禁止引入会发起网络请求的依赖**（统计、埋点、CDN 加载器）。本项目承诺「数据不出本机」，任何外发请求都违背这一承诺。
- 依赖的 `postinstall` 脚本需要人工确认——`pnpm` 默认不执行未在 `onlyBuiltDependencies` 中声明的构建脚本，这是保护机制，不要为了省事全局放开。

## 9. 常见错误

| 现象 | 原因 | 处理 |
|---|---|---|
| CI 报 `ERR_PNPM_OUTDATED_LOCKFILE` | 改了 `package.json` 没更新锁文件 | 本地 `pnpm install` 后提交锁文件 |
| 本地能跑、CI 报模块找不到 | 依赖装进了 `devDependencies` 但生产构建需要 | 移到 `dependencies` |
| 构建产物突然变大 | 新依赖进了主包 | 改用动态 `import()` 分包 |
| `pnpm install` 卡住 | 镜像源超时 | 加 `--registry=https://registry.npmjs.org` 重试一次 |
| 两个包版本冲突 | 间接依赖版本不一致 | `pnpm why <pkg>` 定位，必要时用 `pnpm.overrides` 统一 |
