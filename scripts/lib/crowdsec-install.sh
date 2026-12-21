#!/usr/bin/env bash
# CrowdSec + HAProxy SPOA bouncer (official packagecloud repo: RPM or DEB).
# Sourced by install-interactive.sh — requires root.

# Set up the repository directly rather than piping packagecloud's script into a
# root shell. apt then trusts this key only for this repository (signed-by), and
# the key is pinned: a change of fingerprint needs a look before it is trusted.
CROWDSEC_APT_KEY_FPR="6A89E3C2303A901A889971D3376ED5326E93CD0C"

crowdsec_add_apt_repo() {
  local key fpr keyring="/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg"
  key="$(mktemp)"
  # A CDN redirect can drop the TLS connection. Retry only the public GET
  # into a regular file so curl can discard a partial response between tries.
  if ! curl -q -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 30 \
    --retry 3 --retry-all-errors --retry-max-time 75 \
    -o "$key" "https://packagecloud.io/crowdsec/crowdsec/gpgkey"; then
    rm -f "$key"
    echo "[easy-waf] CrowdSec: could not fetch the repository key" >&2
    return 1
  fi
  fpr="$(gpg --show-keys --with-colons "$key" 2>/dev/null | awk -F: '/^fpr/{print $10; exit}')"
  if [[ "$fpr" != "$CROWDSEC_APT_KEY_FPR" ]]; then
    rm -f "$key"
    echo "[easy-waf] CrowdSec: repository key fingerprint ${fpr:-unknown} is not the pinned $CROWDSEC_APT_KEY_FPR" >&2
    return 1
  fi
  mkdir -p /etc/apt/keyrings
  gpg --batch --yes --dearmor -o "$keyring" "$key"
  rm -f "$key"
  chmod 0644 "$keyring"
  # CrowdSec publishes its stable DEBs for Debian and Ubuntu in the any suite.
  printf 'deb [signed-by=%s] https://packagecloud.io/crowdsec/crowdsec/any any main\n' \
    "$keyring" >/etc/apt/sources.list.d/crowdsec_crowdsec.list
  apt-get -o Acquire::Retries=3 update -qq --error-on=any
}

crowdsec_add_packagecloud_repo() {
  command -v curl &>/dev/null || {
    echo "[easy-waf] CrowdSec: install curl first" >&2
    return 1
  }
  if command -v apt-get &>/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get -o Dpkg::Options::=--force-confold install -y --no-install-recommends gnupg ca-certificates curl
    crowdsec_add_apt_repo
  else
    echo "[easy-waf] CrowdSec: apt-get is required (Ubuntu/Debian)" >&2
    return 1
  fi
}

# True when crowdsec.service is active and LAPI accepts HTTP on :8080.
# Do not use curl -f: LAPI often returns 401/405/404 while healthy; -f treats that as down.
crowdsec_lapi_reachable() {
  systemctl is-active --quiet crowdsec.service 2>/dev/null || return 1
  if command -v cscli &>/dev/null; then
    if cscli lapi status &>/dev/null; then
      return 0
    fi
  fi
  local url code
  for url in "http://127.0.0.1:8080/" "http://127.0.0.1:8080/v1/watchers/login"; do
    code="$(curl -q --noproxy '*' -s -o /dev/null -w '%{http_code}' \
      --connect-timeout 2 --max-time 3 "$url" 2>/dev/null)" || continue
    case "$code" in
      2[0-9][0-9]|401|403|404|405) return 0 ;;
    esac
  done
  return 1
}

# Wait up to max seconds for LAPI (used right after apt install).
crowdsec_apt_probe_healthy() {
  local max="${1:-45}" inner
  for inner in $(seq 1 "$max"); do
    if crowdsec_lapi_reachable; then
      return 0
    fi
    if (( inner % 10 == 0 )); then
      echo "[easy-waf] CrowdSec: waiting for LAPI (${inner}/${max})..." >&2
    fi
    sleep 1
  done
  return 1
}

# Restart crowdsec and wait for LAPI (no apt — for re-runs when the package is already installed).
crowdsec_systemd_recover_until_healthy() {
  local outer inner max_inner=30
  for outer in $(seq 1 4); do
    echo "[easy-waf] CrowdSec: systemd recovery attempt ${outer}/4..." >&2
    systemctl stop crowdsec.service 2>/dev/null || true
    sleep 2
    systemctl reset-failed crowdsec.service 2>/dev/null || true
    systemctl enable crowdsec.service 2>/dev/null || true
    systemctl start crowdsec.service 2>/dev/null || true

    for inner in $(seq 1 "$max_inner"); do
      if crowdsec_lapi_reachable; then
        return 0
      fi
      if (( inner % 10 == 0 )); then
        echo "[easy-waf] CrowdSec: waiting for LAPI (${inner}/${max_inner}, attempt ${outer}/4)..." >&2
      fi
      sleep 1
    done
    sleep "$((outer + 1))"
  done
  echo "[easy-waf] CrowdSec: agent did not become healthy after systemd recovery (see journalctl -u crowdsec)" >&2
  return 1
}

# Debian postinst starts crowdsec immediately; LAPI can briefly error while SQLite/hub settle.
# Run apt/dpkg once, then controlled restarts (fresh install only — re-runs use systemd recovery).
crowdsec_apt_recover_crowdsec_until_healthy() {
  echo "[easy-waf] CrowdSec: finishing dpkg configuration (one apt pass)..." >&2
  DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold -f install -y 2>/dev/null || true
  dpkg --force-confold --configure -a 2>/dev/null || true
  crowdsec_systemd_recover_until_healthy
}

crowdsec_install_agent_package() {
  local status
  mkdir -p /etc/haproxy/errors
  if command -v dnf &>/dev/null; then
    dnf install -y crowdsec
  elif command -v apt-get &>/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq --error-on=any || return 1
    # Only an incomplete configuration can be repaired by retrying postinst.
    # A missing archive or a healthy older service must not mask APT failure.
    if ! apt-get -o Dpkg::Options::=--force-confold install -y crowdsec; then
      status="$(dpkg-query -W -f='${db:Status-Status}' crowdsec 2>/dev/null || true)"
      case "$status" in
        unpacked|half-configured)
          [[ "${EASY_WAF_CROWDSEC_AGENT_ALREADY_INSTALLED:-0}" != 1 ]] || return 1
          crowdsec_apt_recover_crowdsec_until_healthy || return 1
          [[ "$(dpkg-query -W -f='${db:Status-Status}' crowdsec)" == installed ]] || return 1
          return 0
          ;;
        *)
          echo "[easy-waf] CrowdSec: APT failed (package state: ${status:-absent}). Check the APT error above before retrying." >&2
          return 1
          ;;
      esac
    fi
    if crowdsec_apt_probe_healthy 50; then
      return 0
    fi
    if [[ "${EASY_WAF_CROWDSEC_AGENT_ALREADY_INSTALLED:-0}" == "1" ]]; then
      echo "[easy-waf] CrowdSec: LAPI not ready — running systemd recovery (agent already installed)" >&2
      crowdsec_systemd_recover_until_healthy
    else
      echo "[easy-waf] CrowdSec: LAPI not ready after install — running dpkg/systemd recovery" >&2
      crowdsec_apt_recover_crowdsec_until_healthy
    fi
  else
    echo "[easy-waf] CrowdSec: dnf or apt-get not found" >&2
    return 1
  fi
}

# From SPOA 0.4.1 the DEB leaves fresh HAProxy configuration to the operator.
crowdsec_ensure_spoe_config() {
  local source="$1" target="$2" tmp
  if [[ -s "$target" && -f "$target" ]]; then
    return 0
  fi
  if [[ -e "$target" || -L "$target" || ! -s "$source" || ! -f "$source" ]]; then
    echo "[easy-waf] CrowdSec: check $target and the packaged example $source" >&2
    return 1
  fi
  # Publish the complete file without replacing a concurrent operator edit.
  tmp="$(mktemp "$target.XXXXXX")" || return 1
  if ! install -m 0644 "$source" "$tmp" || ! ln -T "$tmp" "$target"; then
    rm -f -- "$tmp"
    return 1
  fi
  rm -f -- "$tmp"
}

crowdsec_install_spoa_bouncer_package() {
  mkdir -p /etc/haproxy/errors
  if command -v dnf &>/dev/null; then
    dnf install -y crowdsec-haproxy-spoa-bouncer
  elif command -v apt-get &>/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # SPOA 0.4.0 copies this example during postinst. Minimal images can
    # exclude documentation, including the file the package needs to configure.
    # Its color probe also fails on terminals with reset but no color support.
    NO_COLOR=1 apt-get -o Dpkg::Options::=--force-confold \
      -o Dpkg::Options::=--path-include=/usr/share/doc/crowdsec-haproxy-spoa-bouncer/examples/crowdsec.cfg \
      install -y crowdsec-haproxy-spoa-bouncer || return 1
    crowdsec_ensure_spoe_config \
      /usr/share/doc/crowdsec-haproxy-spoa-bouncer/examples/crowdsec.cfg \
      /etc/haproxy/crowdsec.cfg || return 1
  else
    return 1
  fi
}

crowdsec_wait_lapi() {
  local i
  for i in $(seq 1 45); do
    if crowdsec_lapi_reachable; then
      return 0
    fi
    if (( i % 10 == 0 )); then
      echo "[easy-waf] CrowdSec: waiting for LAPI (${i}/45)..." >&2
    fi
    sleep 1
  done
  echo "[easy-waf] CrowdSec: LAPI not ready in time — check: systemctl status crowdsec; journalctl -u crowdsec" >&2
  return 1
}

# apt package crowdsec-haproxy-spoa-bouncer installs crowdsec-spoa-bouncer.service (Ubuntu 24.04).
crowdsec_spoa_bouncer_unit() {
  printf '%s\n' crowdsec-spoa-bouncer.service
}

# Read the flat, top-level settings used by the packaged SPOA configuration.
crowdsec_read_spoa_setting() {
  local yaml="$1" setting="$2"
  awk -v setting="$setting" '
    $0 ~ "^" setting ":[[:space:]]*" {
      value = substr($0, length(setting) + 2)
      sub(/^[[:space:]]+/, "", value)
      if (match(value, /^"[^"]*"|^\047[^\047]*\047/)) {
        tail = substr(value, RLENGTH + 1)
        if (tail !~ /^[[:space:]]*(#.*)?$/) exit 1
        value = substr(value, 2, RLENGTH - 2)
      } else {
        if (value ~ /^["\047]/) exit 1
        sub(/[[:space:]]+#.*/, "", value)
        sub(/[[:space:]]+$/, "", value)
      }
      found++
    }
    END { if (found != 1) exit 1; print value }
  ' "$yaml"
}

crowdsec_inject_spoa_api_key() {
  local key="$1" yaml="$2"
  [[ -f "$yaml" ]] || {
    echo "[easy-waf] CrowdSec: missing $yaml" >&2
    return 1
  }
  if ! grep -qE '^api_key:' "$yaml"; then
    echo "[easy-waf] CrowdSec: could not find api_key in $yaml — set key manually" >&2
    return 1
  fi
  if command -v perl &>/dev/null; then
    KEY="$key" perl -i -pe 's/^api_key:\s*.*/api_key: $ENV{KEY}/' "$yaml"
  else
    local esc
    esc=$(printf '%s\n' "$key" | sed 's/[&/\]/\\&/g')
    sed -i "s/^api_key:.*/api_key: ${esc}/" "$yaml"
  fi
}

# The package defaults to listen_tcp: 0.0.0.0:9000. HAProxy reaches the bouncer
# over loopback (backend crowdsec-spoa), so nothing else needs that port.
crowdsec_bind_spoa_loopback() {
  local yaml="/etc/crowdsec/bouncers/crowdsec-spoa-bouncer.yaml"
  if ! grep -qE '^[[:space:]]*listen_tcp:' "$yaml"; then
    echo "[easy-waf] CrowdSec: no listen_tcp in $yaml — HAProxy expects the bouncer on 127.0.0.1:9000" >&2
    return 1
  fi
  sed -i -E 's/^([[:space:]]*)listen_tcp:.*/\1listen_tcp: 127.0.0.1:9000/' "$yaml"
}

crowdsec_start_agent() {
  systemctl enable crowdsec.service 2>/dev/null || true
  local a
  for ((a = 0; a < 5; a++)); do
    systemctl reset-failed crowdsec.service 2>/dev/null || true
    systemctl start crowdsec.service 2>/dev/null || true
    sleep 2
    if systemctl is-active --quiet crowdsec.service 2>/dev/null; then
      return 0
    fi
    systemctl stop crowdsec.service 2>/dev/null || true
    sleep 2
  done
  systemctl start crowdsec.service 2>/dev/null || true
}

# After package install: units exist but do not run until the operator (or bootstrap) enables them.
crowdsec_leave_stopped_disabled() {
  if ! command -v systemctl &>/dev/null; then
    return 0
  fi
  local spoa_unit
  spoa_unit="$(crowdsec_spoa_bouncer_unit)"
  systemctl stop "$spoa_unit" 2>/dev/null || true
  systemctl stop crowdsec.service 2>/dev/null || true
  systemctl disable "$spoa_unit" 2>/dev/null || true
  systemctl disable crowdsec.service 2>/dev/null || true
}

crowdsec_console_enroll() {
  local token="$1"
  [[ -n "$token" ]] || return 0
  cscli console enroll "$token" || echo "[easy-waf] CrowdSec: console enroll failed (optional)" >&2
}
