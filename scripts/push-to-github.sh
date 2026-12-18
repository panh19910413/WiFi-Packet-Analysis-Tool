#!/usr/bin/env bash
# ============================================================
# PACKETSCOPE 推送到 GitHub
#
# 用法：
#   bash scripts/push-to-github.sh [分支名]
#
# 凭据来源（按优先级自动探测，无需改脚本）：
#   1. 环境变量 GITHUB_TOKEN —— 有写权限的 Personal Access Token
#   2. SSH 私钥 —— 已配置 ~/.ssh/id_* 且公钥已加到 GitHub 账户
#   3. 交互式输入 —— 提示时填 Token（不是账户密码）
#
# 示例：
#   GITHUB_TOKEN=github_pat_xxx bash scripts/push-to-github.sh main
#   bash scripts/push-to-github.sh main          # 走 SSH 或交互输入
#
# 前置条件：
#   1. 仓库已存在（https://github.com/panh19910413/WiFi-Packet-Analysis-Tool）
#   2. 凭据对该仓库有写权限
#      - classic token 勾选 repo
#      - fine-grained token 选 Contents: Read and write
# ============================================================
set -euo pipefail

OWNER="panh19910413"
REPO="WiFi-Packet-Analysis-Tool"
BRANCH="${1:-main}"

HTTPS_URL="https://github.com/${OWNER}/${REPO}.git"
SSH_URL="git@github.com:${OWNER}/${REPO}.git"

echo "==> 目标仓库: ${OWNER}/${REPO}"
echo "==> 目标分支: ${BRANCH}"

# 1. 工作区必须干净，避免把半成品推上去
if [ -n "$(git status --porcelain)" ]; then
  echo ""
  echo "!! 工作区有未提交的改动："
  git status --short
  echo ""
  echo "请先提交或暂存后再推送。"
  exit 1
fi

# 2. 选择通道：有 token 走 HTTPS，否则优先 SSH
if [ -n "${GITHUB_TOKEN:-}" ]; then
  echo "==> 凭据: 环境变量 GITHUB_TOKEN（HTTPS）"
  PUSH_URL="https://x-access-token:${GITHUB_TOKEN}@github.com/${OWNER}/${REPO}.git"
elif [ -f "$HOME/.ssh/id_ed25519" ] || [ -f "$HOME/.ssh/id_rsa" ]; then
  echo "==> 凭据: SSH 私钥"
  PUSH_URL="$SSH_URL"
else
  echo "==> 凭据: 未检测到 token 或 SSH 私钥，将走 HTTPS 交互输入"
  echo "    提示输入密码时请填 Personal Access Token，不是账户密码"
  PUSH_URL="$HTTPS_URL"
fi

# 3. 同步 github 远程地址（便于后续 git push github 直接可用）
if git remote get-url github >/dev/null 2>&1; then
  git remote set-url github "$HTTPS_URL"
else
  git remote add github "$HTTPS_URL"
fi

# 4. 推送
echo ""
echo "==> 开始推送"
echo ""
GIT_TERMINAL_PROMPT=1 git push "$PUSH_URL" "HEAD:refs/heads/${BRANCH}"

# 5. 校验远端确实更新了（git push 在部分环境下会静默失败）
echo ""
echo "==> 校验远端状态"
LOCAL_SHA="$(git rev-parse HEAD)"
REMOTE_SHA="$(git ls-remote "$PUSH_URL" "refs/heads/${BRANCH}" | cut -f1)"

echo "    本地: ${LOCAL_SHA}"
echo "    远端: ${REMOTE_SHA:-<读取失败>}"

if [ "$LOCAL_SHA" = "$REMOTE_SHA" ]; then
  echo ""
  echo "==> 推送成功"
  echo "    仓库地址: https://github.com/${OWNER}/${REPO}"
else
  echo ""
  echo "!! 远端未更新，推送未生效"
  echo "   常见原因：凭据无写权限、网络中间层拦截认证头"
  exit 1
fi
