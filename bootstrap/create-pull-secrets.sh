#!/usr/bin/env bash
# Tạo/cập nhật Secret docker-registry "ghcr-pull" trong namespace <env>-<service> của MỌI service
# trong services.yaml (và <env>-database), để kubelet kéo được image private từ GHCR.
#
# Chạy trên máy có kubectl trỏ vào cluster:
#   GHCR_USER=<github-user> ./bootstrap/create-pull-secrets.sh           # mặc định: dev
#   GHCR_USER=<github-user> ./bootstrap/create-pull-secrets.sh dev stg   # nhiều env
#
# Token: classic PAT scope read:packages (fine-grained PAT không dùng được với GHCR).
# Chạy lại khi thêm service mới hoặc khi token hết hạn — script idempotent.
# Namespace chưa có thì tạo trước (ArgoCD CreateNamespace=true vẫn chạy bình thường với namespace có sẵn).
set -euo pipefail

SECRET_NAME=ghcr-pull
if [ $# -gt 0 ]; then ENVS=("$@"); else ENVS=(dev); fi

: "${GHCR_USER:?Set GHCR_USER=<github-user>}"
if [ -z "${GHCR_TOKEN:-}" ]; then
  read -rsp "GHCR token (read:packages): " GHCR_TOKEN; echo
fi

cd "$(dirname "$0")/.."
mapfile -t SERVICES < <(sed -n 's/^[[:space:]]*-[[:space:]]*\([a-z0-9-]*\).*/\1/p' services.yaml)

for env in "${ENVS[@]}"; do
  # "database" = namespace <env>-database của chart database/ (Job terraform-platform, database-migration)
  for svc in "${SERVICES[@]}" database; do
    ns="${env}-${svc}"
    kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    kubectl create secret docker-registry "$SECRET_NAME" -n "$ns" \
      --docker-server=ghcr.io \
      --docker-username="$GHCR_USER" \
      --docker-password="$GHCR_TOKEN" \
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    echo "ok: $ns/$SECRET_NAME"
  done
done
