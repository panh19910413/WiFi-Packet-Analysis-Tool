# 发布与 GitHub 推送

本文说明构建产物、发布流程，以及如何把工程推送到 GitHub。

## 1. 构建

```bash
pnpm run build
```

产物在 `dist/`：

```
dist/
├── index.html
└── assets/
    ├── index-*.js          主包（约 526 kB / gzip 172 kB）
    ├── demo-synth-*.js     演示场景合成器（按需加载）
    ├── eapol-decrypt-*.js  解密场景（按需加载）
    └── ...                 其余场景分包
```

演示场景通过动态 import 分包，主包不含场景数据。

### 1.1 构建警告

主包超过 500 kB 会触发 Vite 的 chunk 大小警告。这是已知情况，不影响功能。如需优化，可考虑：

- 用 `manualChunks` 把 `recharts`、`framer-motion` 等大依赖拆出
- 统计 `src/components/ui/` 的实际引用，删除未使用的 shadcn 组件

## 2. 部署

纯静态站点，`dist/` 可直接部署到任意静态托管：

- GitHub Pages
- Vercel / Netlify
- Nginx / Apache

**注意**：应用使用 TanStack Router 的 history 模式，部署到子路径时需要配置 fallback 到 `index.html`，否则刷新非根路径会 404。

## 3. 推送到 GitHub

### 3.1 前置：创建仓库

在 GitHub 网页端新建一个空仓库（**不要**勾选初始化 README / .gitignore / license，否则会和本地历史冲突）。

假设仓库地址为 `https://github.com/<你的用户名>/packetscope.git`。

### 3.2 前置：创建 Personal Access Token

GitHub 从 2021 年起**不再支持用账户密码做 git 推送**，必须用 Token。

1. 打开 GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic)
2. Generate new token (classic)
3. 勾选 `repo` 权限（私有仓库必需）
4. 设置过期时间，生成后**立即复制**（页面关闭后无法再查看）

### 3.3 执行推送

在项目根目录执行：

```bash
# 1. 添加 GitHub 远程（保留原有的 nas 远程不动）
git remote add github https://github.com/<你的用户名>/packetscope.git

# 2. 确认当前分支
git branch --show-current

# 3. 推送（会提示输入用户名和密码）
git push -u github <当前分支名>
```

**密码处填 Token，不是账户密码**。

### 3.4 如果推送被拒绝

| 错误 | 原因 | 解决 |
|---|---|---|
| `Authentication failed` | 用了账户密码 | 改用 Token |
| `remote: Repository not found` | 仓库名或用户名错，或 Token 无 repo 权限 | 核对地址，检查 Token 权限 |
| `Updates were rejected` | 远程有本地没有的提交 | `git pull github <分支> --rebase` 后重推 |
| `src refspec does not match any` | 分支名写错 | `git branch --show-current` 确认 |

### 3.5 推送后

1. 在 GitHub 仓库 Settings → Branches 把主分支设为默认
2. 确认 Actions 页面出现 CI 运行记录
3. 在 Settings → Collaborators 邀请同伴（或让同伴 fork 后提 PR）

## 4. 安全提醒

- **不要把 Token 写进任何文件**，包括 `.gitignore` 之外的脚本、`.env`、README
- **不要把 Token 提交到仓库**，一旦泄露立即在 GitHub 撤销
- `.gitignore` 已排除 `.env`、`*.pcap`、`node_modules`、`dist`
- 抓包文件含敏感信息（MAC、IP、SSID、明文业务数据），**禁止提交到仓库**

## 5. 版本管理

当前版本 `1.0.0`（`package.json`）。发布新版本时：

1. 更新 `package.json` 的 `version`
2. 在 GitHub 创建对应 tag：`git tag v1.0.0 && git push github v1.0.0`
3. 在 Releases 页面写变更说明

## 6. 回滚

```bash
# 查看历史
git log --oneline -10

# 回退到指定提交（保留改动在工作区）
git reset --soft <commit>

# 完全回退（丢弃改动）
git reset --hard <commit>
```

**注意**：`--hard` 会丢弃未提交的改动，执行前确认工作区干净。
