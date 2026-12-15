#!/usr/bin/env bash
# Tạo / bổ sung Secret riêng của từng service (giá trị nhạy cảm KHÔNG nằm trong git).
#
# Chạy trên VPS (kubectl trỏ vào cluster):
#   ./bootstrap/create-service-secrets.sh            # env dev
#   ./bootstrap/create-service-secrets.sh dev stg    # nhiều env (mỗi env 1 bộ giá trị riêng)
#   ./bootstrap/create-service-secrets.sh --moderation-lookups-only dev
#                                                   # chỉ đồng bộ các khóa tra cứu của moderation
#   ./bootstrap/create-service-secrets.sh --campaign-notification-only dev
#                                                   # chỉ đồng bộ khóa cho thông báo campaign
#
# AN TOÀN KHI CHẠY LẠI: key đã có thì GIỮ NGUYÊN, chỉ sinh key còn thiếu.
#   → Không bao giờ đổi PII_ENCRYPTION_KEY / OAUTH_TOKEN_KEY / KYC_DOCUMENT_HMAC_KEY / JWT_* đã có
#     (đổi = mất khả năng giải mã CCCD, token OAuth; đăng xuất mọi người dùng).
#
# INTERNAL SECRET: MỘT giá trị duy nhất cho mọi API nội bộ giữa các service (header X-Internal-Secret).
#   Code mỗi service đọc tên biến riêng (KOC_/KYC_/BUSINESS_/IDENTITY_/CONTENT_/NOTIFICATION_INTERNAL_SECRET)
#   → script ghi CÙNG 1 giá trị vào mọi biến đó, ở mọi Secret. Website không dùng (gọi API công khai bằng JWT;
#   /api/v1/internal/** bị Traefik chặn từ internet).
#   Lấy giá trị đã có (nếu có ở bất kỳ đâu), chưa có mới sinh. Muốn đổi: INTERNAL_SECRET_ROTATE=1.
#
# KYC_DOCUMENT_HMAC_KEY: dùng chung koc + kyc (cùng key để so hash CCCD).
#
# Key của bên thứ ba không tự sinh được — truyền bằng biến môi trường khi chạy (có thì ghi/ghi đè):
#   DIDIT_API_KEY, PAYOS_CLIENT_ID, PAYOS_API_KEY, PAYOS_CHECKSUM_KEY,
#   PAYOS_PAYOUT_CLIENT_ID, PAYOS_PAYOUT_API_KEY, PAYOS_PAYOUT_CHECKSUM_KEY (kênh chi, tuỳ chọn — đủ 3 hoặc không),
#   CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, CLOUDINARY_API_SECRET (upload-service), TIKTOK_CLIENT_KEY, TIKTOK_CLIENT_SECRET, FACEBOOK_CLIENT_ID, FACEBOOK_CLIENT_SECRET,
#   INSTAGRAM_CLIENT_ID, INSTAGRAM_CLIENT_SECRET
#   vd: read -rs TIKTOK_CLIENT_SECRET; export TIKTOK_CLIENT_SECRET; ./bootstrap/create-service-secrets.sh
#
# Danh sách đầy đủ + ý nghĩa từng key: HUONG-DAN-TRIEN-KHAI-K8S.md mục A6.4.
# Script không in giá trị nào ra màn hình.
set -euo pipefail

MODERATION_LOOKUPS_ONLY=false
CAMPAIGN_NOTIFICATION_ONLY=false
if [[ ${1:-} == --moderation-lookups-only ]]; then
  MODERATION_LOOKUPS_ONLY=true
  shift
elif [[ ${1:-} == --campaign-notification-only ]]; then
  CAMPAIGN_NOTIFICATION_ONLY=true
  shift
fi
if [ $# -gt 0 ]; then ENVS=("$@"); else ENVS=(dev); fi
BOOTSTRAP_ADMIN_EMAIL="${BOOTSTRAP_ADMIN_EMAIL:-admin@example.com}"

TMP=$(mktemp -d)
chmod 700 "$TMP"
trap 'find "$TMP" -type f -exec shred -u {} + 2>/dev/null; rm -rf "$TMP"' EXIT

rand_hex()    { openssl rand -hex 32; }
rand_base64() { openssl rand -base64 32; }

# get <ns> <secret> <key> → giá trị (rỗng nếu chưa có)
# KHÔNG dùng -o go-template: Secret rỗng (chưa có .data) làm kubectl in "Error executing template" ra STDOUT
# → bị hiểu nhầm là giá trị. jsonpath trả rỗng khi thiếu key. Giữ dạng if…fi: với set -e, `[ -n ] && …`
# trả mã 1 khi rỗng và làm `value=$(get …)` thoát cả script.
get() {
  local b64
  local value=""
  b64=$(kubectl -n "$1" get secret "$2" -o "jsonpath={.data.$3}" 2>/dev/null) || true
  if [ -n "$b64" ]; then value=$(printf '%s' "$b64" | base64 -d); fi
  # Bản script cũ (go-template) có thể đã GHI chuỗi lỗi vào Secret làm giá trị → coi như chưa có để sinh lại
  case "$value" in
    *"executing template"*|*"error executing"*)
      echo "  ⚠ $1/$2 $3 đang chứa chuỗi lỗi của bản script cũ — sinh lại" >&2
      value="" ;;
  esac
  printf '%s' "$value"
}

ensure_secret() {
  kubectl create namespace "$1" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n "$1" get secret "$2" >/dev/null 2>&1 || kubectl -n "$1" create secret generic "$2" >/dev/null
}

# put <ns> <secret> <key> <value> — ghi 1 key (qua file tạm, không đưa giá trị vào tham số dòng lệnh)
put() {
  local v="$TMP/value" f="$TMP/patch.json"
  printf '%s' "$4" > "$v"
  # kubectl tự base64 + escape JSON: {"KEY":"<base64>"}
  printf '{"data":%s}' "$(kubectl create secret generic tmp --from-file="$3=$v" \
    --dry-run=client -o jsonpath='{.data}')" > "$f"
  kubectl -n "$1" patch secret "$2" --type merge --patch-file "$f" >/dev/null
  shred -u "$v" "$f"
}

# keep_or <ns> <secret> <key> <generator> — có rồi thì giữ, chưa có thì sinh
keep_or() {
  ensure_secret "$1" "$2"
  if [ -n "$(get "$1" "$2" "$3")" ]; then
    echo "  giữ    $1/$2 $3"
  else
    put "$1" "$2" "$3" "$($4)"
    echo "  tạo    $1/$2 $3"
  fi
}

# shared <key> <generator> <ns/secret>... — 1 giá trị cho mọi nơi; ưu tiên giá trị đã có
shared() {
  local key=$1 gen=$2 value="" target ns secret
  shift 2
  for target in "$@"; do
    ns=${target%%/*}; secret=${target#*/}
    value=$(get "$ns" "$secret" "$key")
    [ -n "$value" ] && break
  done
  [ -n "$value" ] || value=$($gen)
  for target in "$@"; do
    ns=${target%%/*}; secret=${target#*/}
    ensure_secret "$ns" "$secret"
    if [ "$(get "$ns" "$secret" "$key")" = "$value" ]; then
      echo "  giữ    $ns/$secret $key (dùng chung)"
    else
      [ -n "$(get "$ns" "$secret" "$key")" ] && echo "  ⚠ $ns/$secret $key khác giá trị chung — ghi đè cho khớp"
      put "$ns" "$secret" "$key" "$value"
      echo "  ghi    $ns/$secret $key (dùng chung)"
    fi
  done
}

# external <ns> <secret> <ENV_VAR>... — key bên thứ ba: chỉ ghi khi biến môi trường được truyền vào
external() {
  local ns=$1 secret=$2 var
  shift 2
  for var in "$@"; do
    if [ -n "${!var:-}" ]; then
      ensure_secret "$ns" "$secret"; put "$ns" "$secret" "$var" "${!var}"; echo "  ghi    $ns/$secret $var"
    elif [ -z "$(get "$ns" "$secret" "$var")" ]; then
      echo "  thiếu  $ns/$secret $var (bên thứ ba — truyền biến $var khi cần dùng)"
    fi
  done
}

# internal_secret <ns/secret:KEY>... — 1 giá trị cho mọi đích; ưu tiên giá trị đã có ở đích đầu tiên có
internal_secret() {
  local value="" t ns secret key current
  if [ "${INTERNAL_SECRET_ROTATE:-}" != "1" ]; then
    for t in "$@"; do
      ns=${t%%/*}; secret=${t#*/}; key=${secret#*:}; secret=${secret%%:*}
      value=$(get "$ns" "$secret" "$key")
      [ -n "$value" ] && break
    done
  fi
  [ -n "$value" ] || value=$(rand_hex)
  for t in "$@"; do
    ns=${t%%/*}; secret=${t#*/}; key=${secret#*:}; secret=${secret%%:*}
    ensure_secret "$ns" "$secret"
    current=$(get "$ns" "$secret" "$key")
    if [ "$current" = "$value" ]; then
      echo "  giữ    $ns/$secret $key"
    else
      [ -n "$current" ] && echo "  ⚠ $ns/$secret $key khác giá trị chung — ghi đè cho khớp"
      put "$ns" "$secret" "$key" "$value"
      echo "  ghi    $ns/$secret $key"
    fi
  done
}

jwt_keypair() {
  local ns=$1
  ensure_secret "$ns" identity-secrets
  if [ -n "$(get "$ns" identity-secrets JWT_PRIVATE_KEY)" ]; then
    echo "  giữ    $ns/identity-secrets JWT_PRIVATE_KEY, JWT_PUBLIC_KEY"
    return
  fi
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TMP/private.pem" 2>/dev/null
  openssl rsa -in "$TMP/private.pem" -pubout -out "$TMP/public.pem" 2>/dev/null
  put "$ns" identity-secrets JWT_PRIVATE_KEY "$(cat "$TMP/private.pem")"
  put "$ns" identity-secrets JWT_PUBLIC_KEY "$(cat "$TMP/public.pem")"
  shred -u "$TMP/private.pem" "$TMP/public.pem"
  echo "  tạo    $ns/identity-secrets JWT_PRIVATE_KEY, JWT_PUBLIC_KEY"
}

admin_email() { echo "$BOOTSTRAP_ADMIN_EMAIL"; }
admin_password() { openssl rand -base64 18; }

sync_moderation_lookups() {
  local env=$1 ns="$1-moderation-service"
  local koc_secret identity_secret business_secret
  koc_secret=$(get "$env-koc-service" koc-secrets KOC_INTERNAL_SECRET)
  identity_secret=$(get "$env-identity-service" identity-secrets IDENTITY_INTERNAL_SECRET)
  business_secret=$(get "$env-business-service" business-secrets BUSINESS_INTERNAL_SECRET)
  if [[ -z $koc_secret || -z $identity_secret || -z $business_secret ]]; then
    echo "  thiếu khóa nội bộ nguồn của KOC, identity hoặc business ở môi trường $env" >&2
    return 1
  fi

  kubectl -n "$ns" get secret moderation-secrets >/dev/null
  put "$ns" moderation-secrets KOC_INTERNAL_SECRET "$koc_secret"
  put "$ns" moderation-secrets IDENTITY_INTERNAL_SECRET "$identity_secret"
  put "$ns" moderation-secrets BUSINESS_INTERNAL_SECRET "$business_secret"
  echo "  đã đồng bộ khóa tra cứu vào $ns/moderation-secrets"
}

sync_campaign_notification() {
  local env=$1 ns="$1-campaign-service"
  local identity_secret notification_secret
  identity_secret=$(get "$env-identity-service" identity-secrets IDENTITY_INTERNAL_SECRET)
  notification_secret=$(get "$env-notification-service" notification-secrets NOTIFICATION_INTERNAL_SECRET)
  if [[ -z $identity_secret || -z $notification_secret ]]; then
    echo "  thiếu khóa nội bộ nguồn của identity hoặc notification ở môi trường $env" >&2
    return 1
  fi
  ensure_secret "$ns" campaign-secrets
  put "$ns" campaign-secrets IDENTITY_INTERNAL_SECRET "$identity_secret"
  put "$ns" campaign-secrets NOTIFICATION_INTERNAL_SECRET "$notification_secret"
  echo "  đã đồng bộ khóa thông báo vào $ns/campaign-secrets"
}

for env in "${ENVS[@]}"; do
  echo "== env: $env"
  if "$MODERATION_LOOKUPS_ONLY"; then
    sync_moderation_lookups "$env"
    continue
  fi
  if "$CAMPAIGN_NOTIFICATION_ONLY"; then
    sync_campaign_notification "$env"
    continue
  fi
  identity="$env-identity-service"
  koc="$env-koc-service"
  business="$env-business-service"
  kyc="$env-kyc-service"
  content="$env-content-service"

  echo "-- identity-service"
  jwt_keypair "$identity"
  keep_or "$identity" identity-secrets BOOTSTRAP_ADMIN_EMAIL admin_email
  keep_or "$identity" identity-secrets BOOTSTRAP_ADMIN_PASSWORD admin_password

  echo "-- koc-service"
  keep_or "$koc" koc-secrets PII_ENCRYPTION_KEY rand_base64
  keep_or "$koc" koc-secrets OAUTH_TOKEN_KEY rand_base64
  external "$koc" koc-secrets TIKTOK_CLIENT_KEY TIKTOK_CLIENT_SECRET \
    FACEBOOK_CLIENT_ID FACEBOOK_CLIENT_SECRET INSTAGRAM_CLIENT_ID INSTAGRAM_CLIENT_SECRET

  echo "-- business-service"
  keep_or "$business" business-secrets STORAGE_SIGNED_URL_SECRET rand_hex

  echo "-- kyc-service"
  external "$kyc" kyc-secrets DIDIT_API_KEY

  echo "-- content-service"
  keep_or "$content" content-secrets CONTENT_WEBHOOK_MASTER_KEY rand_hex

  echo "-- payment-service"
  external "$env-payment-service" payment-secrets PAYOS_CLIENT_ID PAYOS_API_KEY PAYOS_CHECKSUM_KEY
  # Kênh CHI hộ PayOS (tuỳ chọn, Secret riêng): truyền đủ 3 key hoặc không truyền key nào
  external "$env-payment-service" payout-secrets PAYOS_PAYOUT_CLIENT_ID PAYOS_PAYOUT_API_KEY PAYOS_PAYOUT_CHECKSUM_KEY

  echo "-- upload-service"
  # Cloudinary console → Settings → API Keys. Thiếu thì service vẫn chạy, API upload trả 503.
  external "$env-upload-service" upload-secrets CLOUDINARY_CLOUD_NAME CLOUDINARY_API_KEY CLOUDINARY_API_SECRET

  echo "-- dung chung"
  shared KYC_DOCUMENT_HMAC_KEY rand_base64 "$koc/koc-secrets" "$kyc/kyc-secrets"

  echo "-- internal secret (1 giá trị cho mọi service)"
  # Thêm service mới có API internal / gọi internal: thêm "<ns>/<secret>:<TÊN_BIẾN>" vào đây
  internal_secret \
    "$koc/koc-secrets:KOC_INTERNAL_SECRET" \
    "$koc/koc-secrets:KYC_INTERNAL_SECRET" \
    "$koc/koc-secrets:CONTENT_INTERNAL_SECRET" \
    "$koc/koc-secrets:IDENTITY_INTERNAL_SECRET" \
    "$env-campaign-service/campaign-secrets:BUSINESS_INTERNAL_SECRET" \
    "$env-campaign-service/campaign-secrets:KOC_INTERNAL_SECRET" \
    "$env-campaign-service/campaign-secrets:IDENTITY_INTERNAL_SECRET" \
    "$env-campaign-service/campaign-secrets:NOTIFICATION_INTERNAL_SECRET" \
    "$business/business-secrets:BUSINESS_INTERNAL_SECRET" \
    "$business/business-secrets:KOC_INTERNAL_SECRET" \
    "$business/business-secrets:IDENTITY_INTERNAL_SECRET" \
    "$business/business-secrets:NOTIFICATION_INTERNAL_SECRET" \
    "$kyc/kyc-secrets:KYC_INTERNAL_SECRET" \
    "$kyc/kyc-secrets:KOC_INTERNAL_SECRET" \
    "$identity/identity-secrets:IDENTITY_INTERNAL_SECRET" \
    "$content/content-secrets:CONTENT_INTERNAL_SECRET" \
    "$content/content-secrets:KOC_INTERNAL_SECRET" \
    "$env-notification-service/notification-secrets:NOTIFICATION_INTERNAL_SECRET" \
    "$env-moderation-service/moderation-secrets:MODERATION_INTERNAL_SECRET" \
    "$env-moderation-service/moderation-secrets:KOC_INTERNAL_SECRET" \
    "$env-moderation-service/moderation-secrets:IDENTITY_INTERNAL_SECRET" \
    "$env-moderation-service/moderation-secrets:BUSINESS_INTERNAL_SECRET" \
    "$env-payment-service/payment-secrets:PAYMENT_INTERNAL_SECRET" \
    "$env-payment-service/payment-secrets:KOC_INTERNAL_SECRET" \
    "$env-analytics-service/analytics-secrets:PAYMENT_INTERNAL_SECRET" \
    "$env-upload-service/upload-secrets:UPLOAD_INTERNAL_SECRET" \
    "$content/content-secrets:UPLOAD_INTERNAL_SECRET" \
    "$business/business-secrets:UPLOAD_INTERNAL_SECRET"

  echo
  echo "Password admin đầu tiên (đổi sau khi đăng nhập):"
  echo "  kubectl -n $identity get secret identity-secrets -o jsonpath='{.data.BOOTSTRAP_ADMIN_PASSWORD}' | base64 -d; echo"
done

if "$MODERATION_LOOKUPS_ONLY" || "$CAMPAIGN_NOTIFICATION_ONLY"; then
  exit 0
fi

cat <<'EOF'

Secret đổi thì pod KHÔNG tự nạp lại — restart service liên quan:
  kubectl -n <env>-<service> rollout restart deploy/<service>
Đổi internal secret (vd nghi bị lộ): INTERNAL_SECRET_ROTATE=1 ./bootstrap/create-service-secrets.sh
  rồi restart MỌI service (koc, business, kyc, ...) cùng lúc.
Sao lưu PII_ENCRYPTION_KEY, OAUTH_TOKEN_KEY, KYC_DOCUMENT_HMAC_KEY ra password manager.
EOF
