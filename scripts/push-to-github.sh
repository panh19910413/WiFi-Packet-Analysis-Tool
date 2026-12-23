#!/usr/bin/env bash
# ============================================================
# PACKETSCOPE 推送到 GitHub（沙箱重建免重输 token 版）
#
# 用法：
#   bash scripts/push-to-github.sh [分支名]      # 默认 main
#
# 凭据来源（按优先级自动探测，无需改脚本）：
#   1. 环境变量 GITHUB_TOKEN
#   2. 凭据文件（首次由 Agent 写入；沙箱重建后必须重新写入）：
#        /home/user-files/.github/pat   ← 首选
#        $HOME/.github/pat
#        /home/project/.github-token    ← 已 gitignore，兜底
#   3. SSH 私钥 ~/.ssh/id_ed25519 / id_rsa
#   无凭据时直接报错退出，不会挂起等待输入。
#
# 安全约定：
#   token 只存沙箱文件系统，绝不写入 git 跟踪的源码；
#   推送用 credential.helper 注入，远端 URL 与日志均不含 token。
#
# 关于「沙箱重建后凭据消失」：
#   /home/user-files 在沙箱内只是普通目录（与项目目录同属一个新容器），
#   重建会把它连同内容一起清空；平台未提供跨重建的密钥托管，所以
#   「重建后自动免输」并不存在——重建后需重新写入一次 token。
#   重建后自检：bash scripts/push-to-github.sh 会明确报告「未检测到 token」。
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
  # 回读带重试：沙箱网络偶发 GnuTLS 抖动（push 已成功却让回读失败、脚本误报未生效）
  REMOTE_SHA=""
  for _try in 1 2 3; do
    REMOTE_SHA="$(GIT_TERMINAL_PROMPT=0 git -c http.version=HTTP/1.1 -c credential.helper="$CRED_HELPER" ls-remote "$HTTPS_URL" "refs/heads/${BRANCH}" 2>/dev/null | cut -f1)" || true
    [ -n "$REMOTE_SHA" ] && break
    sleep 2
  done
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
