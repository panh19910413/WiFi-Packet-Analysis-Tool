#!/usr/bin/env bash
# ============================================================
# PACKETSCOPE 推送到 GitHub（容器重建后免人工提供 token）
#
# 用法：
#   bash scripts/push-to-github.sh [分支名]      # 默认 main
#
# 凭据探测顺序（保持有效，无需改脚本）：
#   1. 环境变量 GITHUB_TOKEN
#   2. 凭据文件：
#        /home/user-files/.github/pat   ← 首选
#        $HOME/.github/pat
#        /home/project/.github-token    ← 已 gitignore，兜底
#   3. 自愈：以上全缺失时，从平台素材库取回 bootstrap 副本并落盘
#   4. SSH 私钥 ~/.ssh/id_ed25519 / id_rsa
#   无凭据且自愈失败时直接报错退出，不会挂起等待输入。
#
# 安全约定：
#   token 只存沙箱文件系统与平台素材库，绝不写入 git 跟踪的源码；
#   推送用 credential.helper 注入，远端 URL 与日志均不含 token。
#
# 为什么需要自愈：
#   /proc/mounts 显示只有 /、/home/nas、/home/build-result 是挂载点，
#   /home/user-files 在 overlay 根文件系统里，容器重建会连同
#   .github/pat 与项目 .github-token 一起清空。平台素材库（cdn）是
#   跨重建持久的，故把凭据登记为素材 packetscope-push-credential，
#   重建后由本脚本自动取回，无需人工再贴一次 token。
#   素材 URL 带时效 auth_key，必须每次用 meoo-cli cdn list 现查。
# ============================================================
set -euo pipefail

OWNER="panh19910413"
REPO="WiFi-Packet-Analysis-Tool"
BRANCH="${1:-main}"
HTTPS_URL="https://github.com/${OWNER}/${REPO}.git"
SSH_URL="git@github.com:${OWNER}/${REPO}.git"
ASSET_NAME="packetscope-push-credential"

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

# 2.5 自愈：本地凭据随容器重建一起消失时，从平台素材库取回并落盘
#   沙箱内普通脚本调用的 meoo-cli 只暴露 cloud/util 域（cdn 域仅对顶层调用开放），
#   因此主通道是 PUSH_CREDENTIAL_URL：由 Agent 顶层执行 `meoo-cli cdn list`
#   查到时效 URL 后传入，脚本负责下载、校验、落盘，无需人工提供 token。
recover_from_asset_library() {
  local url tmp tok
  url="${PUSH_CREDENTIAL_URL:-}"
  if [ -z "$url" ]; then
    # 兜底：CLI 完整可用时直接自查（当前沙箱会失败，属预期）
    url="$(meoo-cli cdn list 2>/dev/null \
      | awk -F'|' -v n="$ASSET_NAME" '$0 ~ n { gsub(/^[ \t]+|[ \t]+$/, "", $6); print $6; exit }')" || true
  fi
  if [ -z "$url" ]; then
    echo "!! 未提供 PUSH_CREDENTIAL_URL，且无法直接查询素材库"
    echo "   自愈方式：顶层执行 meoo-cli cdn list 取 ${ASSET_NAME} 的完整 URL，"
    echo "   再以 PUSH_CREDENTIAL_URL='<url>' bash scripts/push-to-github.sh 重跑"
    return 1
  fi
  tmp="$(mktemp)"
  if ! curl -fsSL --max-time 60 "$url" -o "$tmp"; then
    echo "!! 素材库下载失败（URL 的 auth_key 可能已过期，重新 cdn list 取新的）"
    rm -f "$tmp"
    return 1
  fi
  tok="$(tr -d '[:space:]' < "$tmp")"
  rm -f "$tmp"
  case "$tok" in
    ghp_*|github_pat_*) ;;
    *)
      echo "!! 素材内容不是 GitHub token，拒绝使用"
      return 1
      ;;
  esac
  umask 077
  mkdir -p /home/user-files/.github
  printf '%s' "$tok" > /home/user-files/.github/pat
  chmod 600 /home/user-files/.github/pat
  printf '%s' "$tok" > /home/project/.github-token
  chmod 600 /home/project/.github-token
  TOKEN="$tok"
  CRED_SRC="素材库自愈（${ASSET_NAME}）"
  return 0
}

if [ -z "$TOKEN" ]; then
  echo "==> 本地凭据缺失（容器重建后属正常），尝试从平台素材库自愈…"
  if recover_from_asset_library; then
    echo "==> 已恢复凭据并落盘（无需人工提供 token）"
  fi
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
  # 推送带重试：沙箱网络偶发 GnuTLS recv error (-110)，单次失败不代表无权限
  PUSH_OK=0
  for _try in 1 2 3; do
    if GIT_TERMINAL_PROMPT=0 git -c http.version=HTTP/1.1 -c credential.helper="$CRED_HELPER" push "$HTTPS_URL" "HEAD:refs/heads/${BRANCH}"; then
      PUSH_OK=1
      break
    fi
    echo "   推送第 ${_try} 次失败（网络抖动），2 秒后重试…"
    sleep 2
  done
  if [ "$PUSH_OK" -ne 1 ]; then
    echo "!! 推送连续 3 次失败，检查凭据写权限或网络"
    exit 1
  fi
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
  echo "!! 未检测到 token 或 SSH 私钥，且素材库自愈失败。"
  echo "   人工终端可设 GITHUB_TOKEN；沙箱内需把 ${ASSET_NAME} 重新登记到素材库。"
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
