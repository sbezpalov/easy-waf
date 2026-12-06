#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/management-listen.sh
source "${SCRIPT_DIR}/lib/management-listen.sh"

[[ "$(easy_waf_default_management_mode)" == "https_loopback" ]] || {
  echo "management default must be HTTPS-only loopback" >&2
  exit 1
}

assert_mode() {
  local mode="$1"
  local expected="$2"
  local actual
  actual="$(easy_waf_management_mode_listeners "$mode")"
  [[ "$actual" == "$expected" ]] || {
    echo "mode $mode: got $actual, want $expected" >&2
    return 1
  }
}

assert_mode "https_loopback" "off|127.0.0.1:8443"
assert_mode "loopback" "127.0.0.1:8000|127.0.0.1:8443"
assert_mode "lan_rfc1918" "off|0.0.0.0:8443"

if easy_waf_management_mode_listeners "unknown" >/dev/null 2>&1; then
  echo "unknown management mode must fail" >&2
  exit 1
fi

TMP_ENV="$(mktemp)"
INSTALL_MODE_LOG="$(mktemp)"
trap 'rm -f "$TMP_ENV" "$INSTALL_MODE_LOG"' EXIT

# Mock ip(8) and install(1) so easy_waf_fixup_management_listen_addrs is exercised cross-platform.
# shellcheck disable=SC2317,SC2329
ip() {
  if [[ "${1:-}" == "-6" ]]; then
    printf '    inet6 fd00::10/64 scope global\n'
  else
    printf '    inet 10x0x0x1/24 scope global eth0\n'
  fi
}
# shellcheck disable=SC2317,SC2329
install() {
  printf '%s\n' "$*" >>"$INSTALL_MODE_LOG"
  command install "$@"
}

# 1. [::1] and locally assigned [fd00::10] stay untouched; dot in 10.0.0.1 does not match 10x0x0x1.
cat >"$TMP_ENV" <<'EOF'
EASY_WAF_LISTEN_HTTP=[::1]:8000
EASY_WAF_LISTEN_HTTPS=[fd00::10]:8443
EOF
easy_waf_fixup_management_listen_addrs "$TMP_ENV"
grep -qxF 'EASY_WAF_LISTEN_HTTP=[::1]:8000' "$TMP_ENV"
grep -qxF 'EASY_WAF_LISTEN_HTTPS=[fd00::10]:8443' "$TMP_ENV"

# 2. Fallback install uses 0600 when easy_waf_env_upsert_kv is absent, and rewrites non-local 10.0.0.1.
cat >"$TMP_ENV" <<'EOF'
EASY_WAF_LISTEN_HTTPS=10.0.0.1:8443
EOF
: >"$INSTALL_MODE_LOG"
easy_waf_fixup_management_listen_addrs "$TMP_ENV" >/dev/null
grep -qxF 'EASY_WAF_LISTEN_HTTPS=0.0.0.0:8443' "$TMP_ENV"
grep -q '^-m 0600 ' "$INSTALL_MODE_LOG"

# 3. When easy_waf_env_upsert_kv is defined, easy_waf_fixup_management_listen_addrs passes $env_file as $1.
UPSERT_LOG="$(mktemp)"
# shellcheck disable=SC2317,SC2329
easy_waf_env_upsert_kv() {
  printf '%s|%s|%s\n' "$1" "$2" "$3" >"$UPSERT_LOG"
}
cat >"$TMP_ENV" <<'EOF'
EASY_WAF_LISTEN_HTTP=192.0.2.55:8000
EOF
easy_waf_fixup_management_listen_addrs "$TMP_ENV" >/dev/null
grep -qxF "${TMP_ENV}|EASY_WAF_LISTEN_HTTP|0.0.0.0:8000" "$UPSERT_LOG"
rm -f "$UPSERT_LOG"

echo "management listen modes: OK"
