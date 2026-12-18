#!/usr/bin/env bash
# ============================================================
# PACKETSCOPE 推送到 GitHub（沙箱重建免重输 token 版）
#
# 用法：
#   bash scripts/push-to-github.sh [分支名]      # 默认 main
#
# 凭据来源（按优先级自动探测，无需改脚本）：
#   1. 环境变量 GITHUB_TOKEN
#   2. 持久化凭据文件（沙箱重建后仍保留，首次由 Agent 写入）：
#        /home/user-files/.github/pat   ← 跨重建保留，首选
#        $HOME/.github/pat
#        /home/project/.github-token    ← 已 gitignore，兜底
#   3. SSH 私钥 ~/.ssh/id_ed25519 / id_rsa
#   无凭据时直接报错退出，不会挂起等待输入。
#
# 安全约定：
#   token 只存沙箱文件系统，绝不写入 git 跟踪的源码；
#   推送用 credential.helper 注入，远端 URL 与日志均不含 token。
#   /home/user-files 跨沙箱重建保留，故重建后本脚本仍能自动取到凭据。
# ============================================================
set -euo pipefail

OWNER="panh19910413"
REPO="WiFi-Packet-Analysis-Tool"
BRANCH="${1:-main}"
HTTPS_URL="https://github.com/${OWNER}/${REPO}.git"
SSH_URL="git@github.com:${OWNER}/${REPO}.git"

echo "==> 目标仓库: ${OWNER}/${REPO}  分支: ${BRANCH}"

# 1. 工作区干净检查（忽略平台 .todo 噪声，避免误拦）
if [ -n "$(git status --porcelain -- . ':(exclude).todo')" ]; then
  echo "!! 工作区有未提交的代码改动，请先提交："
  git status --short -- . ':(exclude).todo'
  exit 1
fi

# 2. 探测 token：环境变量 → 持久化文件
TOKEN="${GITHUB_TOKEN:-}"
CRED_SRC="环境变量 GITHUB_TOKEN"
if [ -z "$TOKEN" ]; then
  for f in /home/user-files/.github/pat "$HOME/.github/pat" /home/project/.github-token; do
    if [ -f "$f" ]; then
      TOKEN="$(tr -d '[:space:]' < "$f")"
      CRED_SRC="$f"
      break
    fi
  done
fi

# 3. 同步 github 远程地址（干净 URL，不含 token）
if git remote get-url github >/dev/null 2>&1; then
  git remote set-url github "$HTTPS_URL"
else
  git remote add github "$HTTPS_URL"
fi

# 4. 推送 + 回读校验（凭据经 helper 注入，URL/日志不含 token）
echo "==> 开始推送"
if [ -n "$TOKEN" ]; then
  echo "==> 凭据: PAT（${CRED_SRC}）"
  CRED_HELPER='!f() { echo username=x-access-token; echo password='"$TOKEN"'; }; f'
  GIT_TERMINAL_PROMPT=0 git -c http.version=HTTP/1.1 -c credential.helper="$CRED_HELPER" push "$HTTPS_URL" "HEAD:refs/heads/${BRANCH}"
  REMOTE_SHA="$(GIT_TERMINAL_PROMPT=0 git -c http.version=HTTP/1.1 -c credential.helper="$CRED_HELPER" ls-remote "$HTTPS_URL" "refs/heads/${BRANCH}" | cut -f1)"
elif [ -f "$HOME/.ssh/id_ed25519" ] || [ -f "$HOME/.ssh/id_rsa" ]; then
  echo "==> 凭据: SSH 私钥"
  GIT_TERMINAL_PROMPT=0 git push "$SSH_URL" "HEAD:refs/heads/${BRANCH}"
  REMOTE_SHA="$(GIT_TERMINAL_PROMPT=0 git ls-remote "$SSH_URL" "refs/heads/${BRANCH}" | cut -f1)"
else
  echo "!! 未检测到 token 或 SSH 私钥。"
  echo "   沙箱内请由 Agent 写入持久化凭据文件后重试；人工终端可设 GITHUB_TOKEN。"
  exit 1
fi

LOCAL_SHA="$(git rev-parse HEAD)"
echo "    本地: ${LOCAL_SHA}"
echo "    远端: ${REMOTE_SHA:-<读取失败>}"
if [ "$LOCAL_SHA" = "$REMOTE_SHA" ]; then
  echo "==> 推送成功: https://github.com/${OWNER}/${REPO}"
else
  echo "!! 远端未更新，推送未生效（检查凭据写权限）"
  exit 1
fi
