#!/usr/bin/env bash
# Copyright 2026 Sergey Bezpalov
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(mktemp -d)"
trap 'rm -rf -- "$ROOT"' EXIT
mkdir -p "$ROOT/scripts/lib"
[[ "$(tail -n 1 "$SOURCE_DIR/install.sh")" == 'main "$@"' ]]
sed '$d' "$SOURCE_DIR/install.sh" >"$ROOT/scripts/install.sh"
cp "$SOURCE_DIR/lib/env-file.sh" "$ROOT/scripts/lib/"
# shellcheck source=/dev/null
source "$ROOT/scripts/install.sh"
# shellcheck source=lib/crowdsec-install.sh
source "$SOURCE_DIR/lib/crowdsec-install.sh"

# Simulate an interrupted GET and a wrong key. Neither may reach APT.
(
  export TMPDIR="$ROOT/key-download"
  mkdir "$TMPDIR"
  mkdir() { exit 90; }
  curl() {
    [[ "$1" == -q && " $* " == *' --proto =https --tlsv1.2 '* &&
      " $* " == *' --connect-timeout 10 --max-time 30 '* &&
      " $* " == *' --retry 3 --retry-all-errors --retry-max-time 75 '* ]] || exit 91
    touch "$ROOT/download"
    [[ "$result" == wrong-key ]] || return 35
  }
  gpg() {
    [[ "$result" == wrong-key && "$1" == --show-keys ]] || exit 92
    touch "$ROOT/checked"
    echo 'fpr:::::::::WRONG:'
  }
  apt-get() { exit 93; }
  for result in interrupted wrong-key; do
    rm -f "$ROOT/download"
    if crowdsec_add_apt_repo 2>"$ROOT/error"; then exit 94; fi
    [[ -f "$ROOT/download" && -z "$(ls -A "$TMPDIR")" ]]
    if [[ "$result" == interrupted ]]; then
      grep -q 'could not fetch' "$ROOT/error"
      [[ ! -e "$ROOT/checked" ]]
    else
      grep -q 'fingerprint WRONG' "$ROOT/error"
      [[ -f "$ROOT/checked" ]]
    fi
  done
)

# Failed downloads must not trigger dpkg repair or hide behind an old LAPI.
(
  # Called by the sourced installer.
  # shellcheck disable=SC2317,SC2329
  command() {
    [[ "$*" != '-v dnf' ]] && builtin command "$@"
  }
  mkdir() { :; }
  apt-get() {
    if [[ "$1" == update ]]; then
      [[ "$*" == 'update -qq --error-on=any' ]] || exit 95
      [[ "$state" != stale ]]
      return
    fi
    [[ "$state" != stale ]] || exit 96
    return 100
  }
  dpkg-query() {
    [[ "$state" != absent ]] || return 1
    echo "$state"
  }
  crowdsec_apt_probe_healthy() { exit 97; }
  crowdsec_apt_recover_crowdsec_until_healthy() {
    [[ "$state" == half-configured || "$state" == unpacked ]] || exit 98
    if [[ "$state" == half-configured ]]; then state=installed; fi
  }
  export EASY_WAF_CROWDSEC_AGENT_ALREADY_INSTALLED=0
  for state in stale absent config-files installed unpacked; do
    if crowdsec_install_agent_package 2>"$ROOT/error"; then exit 99; fi
  done
  state=half-configured
  crowdsec_install_agent_package
  [[ "$state" == installed ]]
)

# This test can run without root privileges.
easy_waf_secure_env_file() { :; }
sleep() { :; }
curl() {
  local header
  [[ "$1" == -q && " $* " == *' -H @- '* && " $* " == *' --noproxy * '* ]] || return 90
  IFS= read -r header || return 90
  printf '%s\n' "$header" >>"$ROOT/probes"
  case "$header" in
    'X-Api-Key: working-spoa'|'X-Api-Key: working-api'|'X-Api-Key: replacement-'*) printf '200' ;;
    'X-Api-Key: rejected') printf '403' ;;
    'X-Api-Key: unauthorized') printf '401' ;;
    'X-Api-Key: server-error') printf '503' ;;
    'X-Api-Key: offline') return 7 ;;
    *) return 90 ;;
  esac
}
cscli() {
  [[ "$1" == bouncers ]] || return 90
  printf '%s %s\n' "$2" "$3" >>"$ROOT/registrations"
  if [[ "$2" == add ]]; then
    printf 'replacement-%s\n' "$3"
  fi
}
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

env_file="$ROOT/easy-waf.env"
yaml="$ROOT/spoa.yaml"
prepare() {
  local spoa="$1" api="$2"
  local spoa_url="${3-http://127.0.0.1:8080/}" api_url="${4-http://127.0.0.1:8080}"
  printf '# keep this comment\nCROWDSEC_LAPI_URL=%s\nCROWDSEC_LAPI_KEY=%s\nUNRELATED=stay\n' "$api_url" "$api" >"$env_file"
  printf 'api_url: "%s" # package scalar\napi_key: "%s" # top-level key\nother:\n  api_key: nested\n' "$spoa_url" "$spoa" >"$yaml"
  cp "$env_file" "$ROOT/before.env"
  cp "$yaml" "$ROOT/before.yaml"
  : >"$ROOT/registrations"
  : >"$ROOT/probes"
}
unchanged() {
  cmp -s "$env_file" "$ROOT/before.env" &&
    cmp -s "$yaml" "$ROOT/before.yaml" &&
    [[ ! -s "$ROOT/registrations" ]]
}

prepare working-spoa working-api
easy_waf_prepare_crowdsec_bouncers "$env_file" "$yaml"
unchanged || fail 'working credentials or files were changed'
[[ "$(wc -l <"$ROOT/probes")" -eq 2 ]] || fail 'both local credentials must be checked'

prepare rejected working-api
easy_waf_prepare_crowdsec_bouncers "$env_file" "$yaml"
[[ "$(cat "$ROOT/registrations")" == $'delete easy-waf-spoa\nadd easy-waf-spoa' ]] || fail 'only SPOA should be replaced'
cmp -s "$env_file" "$ROOT/before.env" || fail 'API env was rewritten'
[[ "$(crowdsec_read_spoa_setting "$yaml" api_key)" == replacement-easy-waf-spoa ]] || fail 'SPOA replacement not saved'
grep -qx '  api_key: nested' "$yaml" || fail 'nested YAML changed'

prepare working-spoa unauthorized
easy_waf_prepare_crowdsec_bouncers "$env_file" "$yaml"
[[ "$(cat "$ROOT/registrations")" == $'delete easy-waf-api\nadd easy-waf-api' ]] || fail 'only API should be replaced'
cmp -s "$yaml" "$ROOT/before.yaml" || fail 'SPOA settings were rewritten'
grep -qx 'CROWDSEC_LAPI_KEY=replacement-easy-waf-api' "$env_file" || fail 'API replacement not saved'
grep -qx 'UNRELATED=stay' "$env_file" || fail 'unrelated env entry changed'

# shellcheck disable=SC2016
prepare '${API_KEY}' '' http://127.0.0.1:8080/ ''
easy_waf_prepare_crowdsec_bouncers "$env_file" "$yaml"
[[ "$(wc -l <"$ROOT/registrations")" -eq 4 ]] || fail 'fresh bootstrap needs both registrations'
grep -qx 'CROWDSEC_LAPI_URL=http://127.0.0.1:8080/' "$env_file" || fail 'default endpoint missing'

for unavailable in offline server-error; do
  prepare rejected "$unavailable"
  if easy_waf_prepare_crowdsec_bouncers "$env_file" "$yaml"; then
    fail 'an unavailable LAPI was treated as successful'
  fi
  unchanged || fail 'a rejected key was modified before both probes completed'
done

prepare remote-spoa remote-api https://spoa.example.invalid https://api.example.invalid
easy_waf_prepare_crowdsec_bouncers "$env_file" "$yaml"
unchanged || fail 'custom endpoint settings changed'
[[ ! -s "$ROOT/probes" ]] || fail 'a custom endpoint key was sent to the local probe'

prepare working-spoa working-api
printf 'api_key: duplicate\n' >>"$yaml"
cp "$yaml" "$ROOT/before.yaml"
if easy_waf_prepare_crowdsec_bouncers "$env_file" "$yaml"; then
  fail 'ambiguous SPOA configuration was accepted'
fi
unchanged || fail 'ambiguous configuration caused changes'
echo 'OK: CrowdSec installer key preservation and recovery'

(
  # The sourced installer calls this lookup to select its APT branch.
  # shellcheck disable=SC2317,SC2329
  command() {
    case "$*" in
      '-v dnf') return 1 ;;
      '-v apt-get') return 0 ;;
      *) builtin command "$@" ;;
    esac
  }
  mkdir() { [[ "$*" == '-p /etc/haproxy/errors' ]]; }
  apt-get() {
    if [[ "$1" == -o ]]; then
      [[ "${NO_COLOR:-}" == 1 ]] || fail 'SPOA postinst color detection was left enabled'
    fi
    printf '%s\n' "$@" >>"$ROOT/spoa-apt-arguments"
  }
  crowdsec_ensure_spoe_config() {
    [[ "$1" == /usr/share/doc/crowdsec-haproxy-spoa-bouncer/examples/crowdsec.cfg &&
       "$2" == /etc/haproxy/crowdsec.cfg ]] || fail 'wrong SPOE example or destination'
    touch "$ROOT/configured"
  }
  crowdsec_install_spoa_bouncer_package
  [[ -f "$ROOT/configured" ]] || fail 'SPOE configuration skipped'
  cat >"$ROOT/spoa-apt-expected" <<'EOF'
update
-qq
-o
Dpkg::Options::=--force-confold
-o
Dpkg::Options::=--path-include=/usr/share/doc/crowdsec-haproxy-spoa-bouncer/examples/crowdsec.cfg
install
-y
crowdsec-haproxy-spoa-bouncer
EOF
  cmp "$ROOT/spoa-apt-expected" "$ROOT/spoa-apt-arguments"
)
echo 'OK: SPOA keeps the required vendor file on hosts that exclude documentation'

(
  example="$ROOT/example.cfg"
  target="$ROOT/crowdsec.cfg"
  if crowdsec_ensure_spoe_config "$example" "$target"; then fail 'missing example accepted'; fi
  printf '[crowdsec]\n' >"$example"
  crowdsec_ensure_spoe_config "$example" "$target"
  cmp "$example" "$target"
  [[ "$(stat -c %a "$target")" == 644 ]] || fail 'wrong SPOE permissions'
  printf 'custom\n' >"$target"
  crowdsec_ensure_spoe_config "$example" "$target"
  grep -qx custom "$target" || fail 'operator settings overwritten'
  : >"$target"
  if crowdsec_ensure_spoe_config "$example" "$target"; then fail 'empty config accepted'; fi
  [[ ! -s "$target" ]] || fail 'empty operator file overwritten'
)

(
  systemctl() { return 0; }
  cscli() { return 1; }
  curl() { printf '000'; return 7; }
  if crowdsec_lapi_reachable; then fail 'connection refused counted as ready'; fi
  curl() { printf '503'; }
  if crowdsec_lapi_reachable; then fail 'unavailable LAPI counted as ready'; fi
  curl() {
    [[ "$1" == -q && " $* " == *' --noproxy * '* ]] || return 1
    case "${!#}" in
      */v1/watchers/login) printf '405' ;;
      *) printf '000'; return 7 ;;
    esac
  }
  crowdsec_lapi_reachable || fail 'second endpoint did not confirm HTTP readiness'
  systemctl() { return 3; }
  if crowdsec_lapi_reachable; then fail 'inactive service counted as ready'; fi
)
echo 'OK: CrowdSec readiness requires a responding local service'
