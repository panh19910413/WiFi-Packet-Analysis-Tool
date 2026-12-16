#!/usr/bin/env bash
# ============================================================
# PACKETSCOPE 推送到 GitHub
#
# 用法：
#   bash scripts/push-to-github.sh <你的GitHub用户名> <仓库名>
#
# 示例：
#   bash scripts/push-to-github.sh peterhao packetscope
#
# 前置条件：
#   1. 已在 GitHub 网页端创建空仓库（不要初始化 README/.gitignore）
#   2. 已创建 Personal Access Token（Settings → Developer settings → Tokens）
#      GitHub 已不支持账户密码推送，密码处必须填 Token
# ============================================================
set -euo pipefail

USER_NAME="${1:-}"
REPO_NAME="${2:-}"

if [ -z "$USER_NAME" ] || [ -z "$REPO_NAME" ]; then
  echo "用法: bash scripts/push-to-github.sh <GitHub用户名> <仓库名>"
  echo "示例: bash scripts/push-to-github.sh peterhao packetscope"
  exit 1
fi

REMOTE_URL="https://github.com/${USER_NAME}/${REPO_NAME}.git"
BRANCH="$(git branch --show-current)"

echo "==> 目标仓库: ${REMOTE_URL}"
echo "==> 当前分支: ${BRANCH}"

# 1. 检查工作区是否干净
if [ -n "$(git status --porcelain)" ]; then
  echo ""
  echo "!! 工作区有未提交的改动："
  git status --short
  echo ""
  echo "请先提交或暂存后再推送。"
  exit 1
fi

# 2. 检查是否已有 github 远程
if git remote get-url github >/dev/null 2>&1; then
  echo "==> 已存在 github 远程，更新地址"
  git remote set-url github "$REMOTE_URL"
else
  echo "==> 添加 github 远程"
  git remote add github "$REMOTE_URL"
fi

# 3. 推送
echo ""
echo "==> 开始推送（提示输入密码时请填 Personal Access Token，不是账户密码）"
echo ""
git push -u github "$BRANCH"

echo ""
echo "==> 推送完成"
echo "    仓库地址: https://github.com/${USER_NAME}/${REPO_NAME}"
echo ""
echo "后续步骤："
echo "  1. 在仓库 Settings → Branches 把 ${BRANCH} 设为默认分支"
echo "  2. 确认 Actions 页面出现 CI 运行记录"
echo "  3. 在 Settings → Collaborators 邀请同伴，或让同伴 fork 后提 PR"
