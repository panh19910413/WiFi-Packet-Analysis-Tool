# 同伴上手清单（PACKETSCOPE）

面向第一次参与本仓库的协作者，按顺序做完即可提交第一个 PR。规则细节见根目录 `CONTRIBUTING.md`，这里只列操作路径。

## 0. 前置条件

- Git + Node.js 20+ + pnpm 10+（`corepack enable` 即可启用 pnpm）
- 一个 GitHub 账号，且已被维护者加入仓库协作者（Settings → Collaborators）；未受邀则先 fork

## 1. Clone 与本地跑通

```bash
git clone https://github.com/panh19910413/WiFi-.git packetscope
cd packetscope
pnpm install
pnpm run dev        # 启动开发服务，浏览器打开提示的本地地址
pnpm test           # 77 项单元测试应全绿
pnpm run build      # 类型检查 + 生产构建应通过
```

验证功能最快的方式：页面上载入演示场景（内置 13 个典型异常抓包，含 WPA2 解密演示），无需自备 pcap 文件。

## 2. 开分支

主干是 `main`，**禁止直接 push**。每个任务一条分支，命名带类型前缀：

```bash
git checkout main && git pull          # 先同步最新基线
git checkout -b feat/ap-channel-chart  # 或 fix/ perf/ test/ docs/
```

一条分支只做一件事，对应一个 Issue。

## 3. 认领任务前先核对文件边界

| 区域 | 你能不能改 |
|---|---|
| `src/components/*.tsx`（业务组件，不含 ui/） | ✅ 可改 |
| `src/lib/demo-scenarios/*.ts`（演示场景） | ✅ 可改，一场景一文件天然隔离 |
| `tests/**`（新增用例） | ✅ 可加 |
| `src/styles.css`（主题 token） | ✅ 小范围可改 |
| `src/lib/pcap-parser.ts` / `dissect.ts` / `wpa-crypto.ts` / `diagnostics.ts` / `analysis-store.tsx` / `pcap-index.ts` / `src/types/pcap.ts` | ⛔ 核心区，先在 Issue 里讨论，由维护者改或评审后改 |
| `src/components/ui/**`、`src/routeTree.gen.ts`、`vite.config.ts` 锁定字段 | 🚫 禁改 |

在 Issue 中写明「要改哪些文件」再动手，避免和另一人撞同一文件。

## 4. 开发与自测

- 改完必须本地跑 `pnpm test && pnpm run build`，这是 CI 的镜像检查，本地不过 = PR 必红
- 涉及协议解析/异常类型的改动要补测试用例（放 `tests/`，Node 环境，不能依赖浏览器 API）
- 提交信息用 Conventional Commits：`feat: ...` / `fix: ...` / `perf: ...` / `test: ...`

```bash
git add <你改的文件>
git commit -m "feat: 新增 AP 信道占用柱状图"
```

## 5. 推送与发 PR

```bash
git push -u origin feat/ap-channel-chart
```

然后在 GitHub 上发起 Pull Request，目标分支 `main`。PR 描述写清三件事：

1. **解决什么问题**（动机，不只是改了什么）
2. **改了哪些文件**
3. **怎么验证的**（跑了哪些测试 / 载入了哪个演示场景看效果）

CI 会自动跑 typecheck / test / build 三项，全绿才允许合并；红了点进 Actions 看日志修复后 push，CI 会自动重跑。

## 6. 评审与合并

- 至少一名维护者 approve 后由维护者合并（squash merge）
- 合并后删掉自己的远端分支：`git push origin --delete feat/ap-channel-chart`

## 7. 保持同步

每次开工前拉取新基线，避免落后太多产生大冲突：

```bash
git checkout main && git pull
git rebase main   # 或在自己分支上 git merge main
```

## 常见问题

- **`pnpm install` 慢/超时**：换镜像 `pnpm install --registry=https://registry.npmmirror.com`
- **push 要密码**：GitHub 不接受账户密码，需用 Personal Access Token（细粒度 token 必须勾 `Contents: Read and write`）
- **CI 报 lockfile 不一致**：不要手改 `pnpm-lock.yaml`，用 `pnpm install` 重新生成后一并提交
- **不确定某段逻辑为什么这样写**：先读 `docs/` 下对应设计文档（架构、诊断引擎、WPA2 解密、大文件流式），仍不清楚就在 Issue 里问
