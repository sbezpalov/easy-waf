#!/usr/bin/env bash
# Easy Home WAF — appliance installer (Ubuntu via apt).
# Run as root: sudo bash scripts/install.sh
#
# CrowdSec + HAProxy SPOA bouncer: installed by default on dnf/apt (see docs/CROWDSEC.md).
# Interactive setup (LAN-only API, prompts): scripts/install-interactive.sh
#
# Environment (optional):
#   EASY_WAF_STATE_DIR=/var/lib/easy-waf
#   EASY_WAF_INSTALL_OS_PACKAGES=0   — skip OS base packages (default: 1 = HAProxy, nftables, fail2ban, curl)
#   EASY_WAF_INSTALL_POSTGRES=0       — skip local PostgreSQL (default: 1 = install server + init + create DB/user; use 0 with external DATABASE_URL)
#   EASY_WAF_ENABLE_SYSTEMD_UNITS=0   — after install, do not systemctl enable --now api+acmed (default: 1)
#   EASY_WAF_DIST_DIR=/path          — pre-built binaries (if set and non-empty, used as-is; else auto-fetch/build → repo dist/)
#   EASY_WAF_SKIP_SYSTEMD=1          — do not copy systemd units or daemon-reload
#   EASY_WAF_REPO_ROOT=/path         — root of git checkout (default: parent of scripts/)
#   EASY_WAF_RELEASE_VERSION=x.y.z   — try GitHub release before building (overrides VERSION file)
#   EASY_WAF_SKIP_BINARY_FETCH=1     — do not download or build; require EASY_WAF_DIST_DIR with binaries
#   EASY_WAF_INSTALL_FROM_PACKAGE=0  — do not use the release .deb; fall back to the tarball (default: 1)
#   EASY_WAF_BUILD_FROM_SOURCE=1     — allow compiling on this host when no verified release artifact is found (default: 0 = refuse; see below)
#   EASY_WAF_ALLOW_UNVERIFIED_RELEASE=1 — install a release artifact whose SHA256SUMS entry is missing or mismatched (discouraged; default: refuse)
#   EASY_WAF_GITHUB_REPO=owner/name  — where release artifacts come from (default: the origin remote of this checkout, else easy-waf/easy-waf)
#   EASY_WAF_INSTALL_BUILD_DEPS=0    — do not install golang/make/git via apt before source build
#   EASY_WAF_OFFLINE=1               — use only preconfigured local APT sources; never add Packagecloud
#
# How binaries are obtained, in order (docs/adr/0001-packaging-and-installer.md):
#   1. EASY_WAF_DIST_DIR, if it already holds binaries;
#   2. the release .deb for this version, verified against SHA256SUMS, via apt;
#   3. the release tarball for this version, verified against SHA256SUMS;
#   4. a source build — only for a development checkout (no release version), or
#      when EASY_WAF_BUILD_FROM_SOURCE=1. It installs a Go toolchain, make and git
#      on this host and leaves them there, which is a large permanent attack
#      surface on a machine that terminates TLS. That is why it is not automatic.
#   EASY_WAF_NFT_MGMT_LAN=0         — skip nftables rules for management ports from RFC1918 (default: 1)
#   EASY_WAF_NFT_MGMT_PORTS="8000 8443"
#   EASY_WAF_EXTRA_LAN_CIDR=         — optional extra source CIDR for management ports
#   EASY_WAF_NFT_EDGE=1             — open HAProxy edge tcp/80+443 and udp/443 (default 1)
#   EASY_WAF_NFT_EDGE=0             — skip edge rules in nftables
#   EASY_WAF_NFT_ZABBIX_AGENT=1     — allow TCP 10050 from RFC1918+loopback; 0 disables, unset preserves the managed rule
#   EASY_WAF_INSTALL_CROWDSEC=0|1    — install CrowdSec + SPOA DEB packages (default 1; set 0 to skip)
#   EASY_WAF_CROWDSEC_AUTO_START_AFTER_INSTALL=0|1 — after packages: start LAPI, register bouncers, write CROWDSEC_* to easy-waf.env (default 1 = full appliance)
#   EASY_WAF_CROWDSEC_CONSOLE_TOKEN= — optional; passed to: cscli console enroll (when bootstrap runs)
#   EASY_WAF_FAIL2BAN_AUTO_START=0|1 — after fail2ban package install: systemctl start (default 1)
#   EASY_WAF_SKIP_HAPROXY_SYSTEMD_DROPIN=1 — do not install haproxy.service.d drop-in (stock /etc config stays in use)

set -euo pipefail

STATE_DIR="${EASY_WAF_STATE_DIR:-/var/lib/easy-waf}"
CFG_DIR="/etc/easy-waf"
SECRETS_DIR="${STATE_DIR}/secrets"
ACME_WEBROOT="${STATE_DIR}/acme/webroot"
API_BIN="${EASY_WAF_API_BIN:-/usr/sbin/easy-waf-api}"
ACME_BIN="${EASY_WAF_ACME_BIN:-/usr/sbin/easy-waf-acmed}"
LEGACY_BIN="${EASY_WAF_LEGACY_BIN:-/usr/sbin/easy-wafd}"
ADMIN_BIN="${EASY_WAF_ADMIN_BIN:-/usr/sbin/easy-waf-admin}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/env-file.sh
source "${SCRIPT_DIR}/lib/env-file.sh"
REPO_ROOT="${EASY_WAF_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
DIST_DIR="${EASY_WAF_DIST_DIR:-${REPO_ROOT}/dist}"
SYSTEMD_SRC="${REPO_ROOT}/packaging/systemd"

# Set once the easy-waf .deb has been installed; the steps that place binaries
# and units by hand then step aside and let dpkg own those files.
EASY_WAF_PKG_INSTALLED=0

log() { echo "[easy-waf] $*"; }
die() { echo "[easy-waf] ERROR: $*" >&2; exit 1; }

# Version this install targets: explicit override, else the VERSION file.
# Empty or 0.0.0-dev means "development checkout, no release to fetch".
easy_waf_target_version() {
  local ver="${EASY_WAF_RELEASE_VERSION:-}"
  if [[ -z "$ver" ]] && [[ -f "${REPO_ROOT}/VERSION" ]]; then
    ver="$(grep -E '^[0-9]+\.[0-9]+\.[0-9]+' "${REPO_ROOT}/VERSION" | head -1 | tr -d '[:space:]')"
  fi
  [[ "$ver" == "0.0.0-dev" ]] && ver=""
  printf '%s' "$ver"
}

# Windows CRLF in scripts/lib/*.sh breaks bash on Linux ($'\r': command not found).
normalize_lib_scripts_lf() {
  local f
  for f in "${SCRIPT_DIR}/lib"/*.sh; do
    [[ -f "$f" ]] || continue
    sed -i 's/\r$//' "$f" 2>/dev/null || true
  done
}

require_root() {
  [[ "$(id -u)" -eq 0 ]] || die "must run as root"
}

detect_os() {
  if [[ -f /etc/os-release ]]; then
    # shellcheck source=/dev/null
    source /etc/os-release
    log "OS: ${NAME:-unknown} ${VERSION_ID:-}"
    case "${ID:-}" in
      ubuntu|debian) ;;
      *)
        log "WARNING: Easy Home WAF is tested on Ubuntu 24.04 LTS only."
        log "Other distributions may work but are not officially supported."
        ;;
    esac
  fi
}

create_user_and_layout() {
  id easy-waf &>/dev/null || useradd -r -d "$STATE_DIR" -s /sbin/nologin -c "Easy Home WAF" easy-waf
  mkdir -p \
    "${STATE_DIR}/haproxy" \
    "${STATE_DIR}/revisions" \
    "${STATE_DIR}/certs" \
    "${STATE_DIR}/acme" \
    "${STATE_DIR}/geoip" \
    "$ACME_WEBROOT" \
    "$SECRETS_DIR" \
    "$CFG_DIR"
  if [[ -d /etc/haproxy ]]; then
    mkdir -p /etc/haproxy/errors
  fi
  if [[ ! -L "$STATE_DIR" ]]; then
    chmod 0750 "$STATE_DIR" || true
  fi
  if [[ ! -L "$SECRETS_DIR" ]]; then
    chmod 0700 "$SECRETS_DIR" || true
  fi
  if [[ ! -L "$ACME_WEBROOT" ]]; then
    chmod 0755 "$ACME_WEBROOT" || true
  fi
  if [[ ! -L "$STATE_DIR" ]]; then
    chown -R easy-waf:easy-waf "$STATE_DIR" || true
  fi
  # geoip/ must stay writable by easy-waf: the API installs uploaded GeoLite2
  # databases there (POST /api/v1/geoip/database) by renaming into this directory.
  for sub in "${STATE_DIR}/haproxy" "${STATE_DIR}/certs" "${STATE_DIR}/revisions" "${STATE_DIR}/geoip"; do
    if [[ ! -L "$sub" ]]; then
      chmod 0750 "$sub" 2>/dev/null || true
    fi
  done
  if id haproxy &>/dev/null; then
    if ! id -nG haproxy | grep -qw easy-waf; then
      usermod -aG easy-waf haproxy
      log "Added haproxy to easy-waf group (read config + certs)"
    fi
  fi
  if id easy-waf &>/dev/null && id haproxy &>/dev/null; then
    if ! id -nG easy-waf | grep -qw haproxy; then
      usermod -aG haproxy easy-waf
      log "Added easy-waf to haproxy group (stats socket under /run/haproxy)"
    fi
  fi
}

# /run/haproxy is tmpfs; persist mode/owner via systemd-tmpfiles.
ensure_haproxy_run_dir() {
  local tmpfiles_conf="/etc/tmpfiles.d/easy-waf-haproxy.conf"
  if [[ ! -f "$tmpfiles_conf" ]]; then
    cat >"$tmpfiles_conf" <<'EOF'
# easy-waf: HAProxy stats socket directory (systemd-tmpfiles)
d /run/haproxy 0755 haproxy haproxy -
EOF
    log "Created $tmpfiles_conf for /run/haproxy on boot"
  fi
  mkdir -p /run/haproxy
  chown haproxy:haproxy /run/haproxy 2>/dev/null || true
  chmod 0755 /run/haproxy 2>/dev/null || true
}

install_env_file() {
  if [[ ! -s "$CFG_DIR/easy-waf.env" ]]; then
    if [[ -f "${REPO_ROOT}/configs/defaults/easy-waf.env.example" ]]; then
      install -m 0600 "${REPO_ROOT}/configs/defaults/easy-waf.env.example" "$CFG_DIR/easy-waf.env"
      log "Created $CFG_DIR/easy-waf.env — edit DATABASE_URL and EASY_WAF_ADMIN_TOKEN"
    else
      die "missing configs/defaults/easy-waf.env.example (set EASY_WAF_REPO_ROOT?)"
    fi
  else
    log "Keeping existing $CFG_DIR/easy-waf.env"
  fi
  easy_waf_secure_env_file "$CFG_DIR/easy-waf.env"
}

# When NFT_* (or legacy FIREWALLD_*) were not exported, read from easy-waf.env.
easy_waf_load_nft_env_from_file_if_unset() {
  local f="$CFG_DIR/easy-waf.env"
  [[ -f "$f" ]] || return 0
  local key line val
  for key in EASY_WAF_NFT_EDGE EASY_WAF_NFT_MGMT_LAN EASY_WAF_NFT_MGMT_PORTS EASY_WAF_EXTRA_LAN_CIDR \
    EASY_WAF_NFT_ZABBIX_AGENT \
    EASY_WAF_FIREWALLD_EDGE EASY_WAF_FIREWALLD_MGMT_LAN EASY_WAF_FIREWALLD_MGMT_PORTS; do
    if printenv "$key" &>/dev/null; then
      continue
    fi
    line="$(grep -E "^${key}=" "$f" 2>/dev/null | tail -n1)" || true
    [[ -z "$line" ]] && continue
    val="${line#*=}"
    val="${val%$'\r'}"
    if [[ ${#val} -ge 2 && "${val:0:1}" == '"' && "${val: -1}" == '"' ]]; then
      val="${val:1:${#val}-2}"
    fi
    # declare -g handles values with spaces (e.g. EDGE_SERVICES="http https")
    declare -gx "${key}=${val}"
  done
}

# Upsert KEY=value in /etc/easy-waf/easy-waf.env (file must exist).
easy_waf_env_upsert_kv() {
  local env_file="$1" key="$2" val="$3"
  if [[ ! -f "$env_file" ]]; then
    log "WARNING: missing $env_file — cannot set $key"
    return 1
  fi
  local tmp
  tmp="$(mktemp)" || return 1
  if ! sed "/^${key}=/d" "$env_file" >"$tmp" ||
     ! printf '%s=%s\n' "$key" "$val" >>"$tmp" ||
     ! install -m 0600 "$tmp" "$env_file"; then
    rm -f "$tmp"
    return 1
  fi
  rm -f "$tmp"
  easy_waf_secure_env_file "$env_file"
}

# Return 0 for an accepted key, 1 for a missing/rejected key, and 2 when LAPI
# could not establish whether it is usable. Only 1 permits replacement.
easy_waf_crowdsec_decisions_check() {
  local key="$1" attempt code
  # Match the literal placeholder in the packaged SPOA configuration.
  # shellcheck disable=SC2016
  [[ -n "$key" && "$key" != '${API_KEY}' ]] || return 1
  [[ "$key" != *[[:cntrl:]]* ]] || return 2
  for attempt in 1 2 3 4 5; do
    if code="$(printf 'X-Api-Key: %s\n' "$key" | curl -q -s -o /dev/null -w '%{http_code}' \
      --noproxy '*' --max-time 5 -H @- 'http://127.0.0.1:8080/v1/decisions?limit=1')"; then
      case "$code" in
        200) return 0 ;;
        401|403) return 1 ;;
      esac
    fi
    if [[ "$attempt" -lt 5 ]]; then
      sleep 2
    fi
  done
  return 2
}

# Delete CrowdSec bouncer if present, then add; print raw API key (one line).
easy_waf_cscli_bouncer_recreate_raw() {
  local name="$1"
  cscli bouncers delete "$name" 2>/dev/null || true
  cscli bouncers add "$name" -o raw
}

easy_waf_prepare_crowdsec_bouncers() {
  local env_file="$1" spoa_yaml="$2" spoa_url spoa_key api_url api_key name key url
  local -a repairs=()
  if ! spoa_url="$(crowdsec_read_spoa_setting "$spoa_yaml" api_url)" ||
     ! spoa_key="$(crowdsec_read_spoa_setting "$spoa_yaml" api_key)"; then
    log 'ERROR: cannot read the SPOA LAPI settings; inspect the bouncer YAML'
    return 1
  fi
  api_url="$(easy_waf_read_env_value "$env_file" CROWDSEC_LAPI_URL)" || return 1
  api_key="$(easy_waf_read_env_value "$env_file" CROWDSEC_LAPI_KEY)" || return 1
  for name in easy-waf-spoa easy-waf-api; do
    if [[ "$name" == easy-waf-spoa ]]; then
      key="$spoa_key"
      url="$spoa_url"
    else
      key="$api_key"
      url="$api_url"
    fi
    case "${url%/}" in
      ''|http://127.0.0.1:8080|http://localhost:8080) ;;
      *) log "Keeping configured LAPI settings for $name"; continue ;;
    esac
    if easy_waf_crowdsec_decisions_check "$key"; then
      log "Reusing accepted local CrowdSec key for $name"
    elif [[ "$?" == 1 ]]; then
      repairs+=("$name")
    else
      log "ERROR: LAPI could not verify the existing key for $name"
      return 1
    fi
  done

  for name in "${repairs[@]}"; do
    if ! key="$(easy_waf_cscli_bouncer_recreate_raw "$name" | tr -d '\r\n')" ||
       ! easy_waf_crowdsec_decisions_check "$key"; then
      log "ERROR: could not register and verify a local CrowdSec key for $name"
      return 1
    fi
    if [[ "$name" == easy-waf-spoa ]]; then
      crowdsec_inject_spoa_api_key "$key" "$spoa_yaml" || return 1
    else
      easy_waf_env_upsert_kv "$env_file" CROWDSEC_LAPI_KEY "$key" || return 1
    fi
    log "Configured a local CrowdSec key for $name"
  done
  if [[ -z "$api_url" ]]; then
    easy_waf_env_upsert_kv "$env_file" CROWDSEC_LAPI_URL 'http://127.0.0.1:8080/' || return 1
  fi
}

# Install CrowdSec + SPOA bouncer packages; on first agent install leave units disabled/stopped (idempotent re-runs do not stop a running LAPI).
easy_waf_install_crowdsec_packages() {
  if [[ "${EASY_WAF_INSTALL_CROWDSEC:-1}" != "1" ]]; then
    return 0
  fi
  case "${EASY_WAF_PKG_MGR:-}" in
    apt) ;;
    *)
      log "WARNING: CrowdSec packages skipped — apt not available (set EASY_WAF_INSTALL_CROWDSEC=0 to silence)"
      return 0
      ;;
  esac

  local had_crowdsec_agent=0
  easy_waf_pkg_installed crowdsec && had_crowdsec_agent=1
  local agent_prepared=0

  # shellcheck source=lib/crowdsec-install.sh
  source "${SCRIPT_DIR}/lib/crowdsec-install.sh"

  if [[ "${EASY_WAF_OFFLINE:-0}" == "1" ]]; then
    log "Offline mode: installing CrowdSec from the configured local APT repository"
    case "${EASY_WAF_OFFLINE_CROWDSEC_PREPARED:-}" in
      new) agent_prepared=1; had_crowdsec_agent=0 ;;
      existing) agent_prepared=1 ;;
    esac
  else
    if ! crowdsec_add_packagecloud_repo; then
      log "ERROR: CrowdSec packagecloud repo setup failed — appliance stack incomplete (need outbound HTTPS; see docs/CROWDSEC.md)"
      log "ERROR: re-run: sudo bash scripts/install.sh  OR  sudo bash scripts/crowdsec-bootstrap-lapi.sh after fixing network"
      return 1
    fi
  fi

  if [[ "$had_crowdsec_agent" -eq 1 ]]; then
    export EASY_WAF_CROWDSEC_AGENT_ALREADY_INSTALLED=1
  else
    unset EASY_WAF_CROWDSEC_AGENT_ALREADY_INSTALLED || true
  fi

  if [[ "$agent_prepared" == 1 ]] && ! easy_waf_pkg_installed crowdsec; then
    log "ERROR: the offline CrowdSec agent is not configured"
    return 1
  fi
  if [[ "$agent_prepared" == 0 ]] && ! crowdsec_install_agent_package; then
    log "ERROR: CrowdSec agent package install failed — appliance stack incomplete (see docs/CROWDSEC.md)"
    return 1
  fi

  if ! crowdsec_install_spoa_bouncer_package; then
    if [[ "${EASY_WAF_CROWDSEC_AUTO_START_AFTER_INSTALL:-1}" == "1" ]]; then
      log "ERROR: crowdsec-haproxy-spoa-bouncer package install failed (required for appliance SPOE; see docs/CROWDSEC.md)"
      return 1
    fi
    log "WARNING: crowdsec-haproxy-spoa-bouncer package install failed (CrowdSec agent is installed)"
  fi

  if [[ "$had_crowdsec_agent" -eq 0 ]] && [[ "${EASY_WAF_CROWDSEC_AUTO_START_AFTER_INSTALL:-1}" != "1" ]]; then
    crowdsec_leave_stopped_disabled
    log "CrowdSec packages installed; units disabled/stopped (AUTO_START=0). Run: sudo bash scripts/crowdsec-bootstrap-lapi.sh"
  else
    log "CrowdSec packages ready; bootstrap will register bouncers and start LAPI/SPOA (AUTO_START=${EASY_WAF_CROWDSEC_AUTO_START_AFTER_INSTALL:-1})"
  fi
  return 0
}

# Start LAPI, register bouncers, inject SPOA key, enable SPOA bouncer, write CROWDSEC_*.
# Returns 0 on success; 1 when AUTO_START=1 and appliance CrowdSec integration is incomplete.
easy_waf_bootstrap_crowdsec_lapi() {
  if [[ "${EASY_WAF_CROWDSEC_AUTO_START_AFTER_INSTALL:-1}" != "1" ]]; then
    return 0
  fi
  if [[ "${EASY_WAF_INSTALL_CROWDSEC:-1}" != "1" ]]; then
    return 0
  fi
  case "${EASY_WAF_PKG_MGR:-}" in
    apt) ;;
    *) return 0 ;;
  esac

  # shellcheck source=lib/crowdsec-install.sh
  source "${SCRIPT_DIR}/lib/crowdsec-install.sh"

  if ! command -v cscli &>/dev/null; then
    log "ERROR: CrowdSec bootstrap failed — cscli missing (install crowdsec package)"
    return 1
  fi

  crowdsec_start_agent

  if ! crowdsec_wait_lapi; then
    log "ERROR: CrowdSec LAPI not ready — check: systemctl status crowdsec; journalctl -u crowdsec"
    return 1
  fi

  local enroll="${EASY_WAF_CROWDSEC_CONSOLE_TOKEN:-}"
  if [[ -n "${enroll// }" ]]; then
    crowdsec_console_enroll "$enroll" || log "WARNING: cscli console enroll failed (optional)"
  fi

  if [[ ! -f /etc/crowdsec/bouncers/crowdsec-spoa-bouncer.yaml ]]; then
    log "CrowdSec: SPOA yaml missing — installing crowdsec-haproxy-spoa-bouncer package"
    if ! crowdsec_install_spoa_bouncer_package; then
      log "ERROR: crowdsec-haproxy-spoa-bouncer package required for SPOE (see docs/CROWDSEC.md)"
      return 1
    fi
  fi

  easy_waf_prepare_crowdsec_bouncers "$CFG_DIR/easy-waf.env" \
    /etc/crowdsec/bouncers/crowdsec-spoa-bouncer.yaml || return 1
  crowdsec_bind_spoa_loopback || return 1

  local spoa_unit
  spoa_unit="$(crowdsec_spoa_bouncer_unit)"
  if ! systemctl enable --now "$spoa_unit" 2>/dev/null; then
    log "ERROR: could not enable $spoa_unit (package crowdsec-haproxy-spoa-bouncer)"
    return 1
  fi
  if ! systemctl restart "$spoa_unit"; then
    log "ERROR: could not restart $spoa_unit with the configured listener and key"
    return 1
  fi
  return 0
}

# Merge easy-waf.env (CrowdSec keys, etc.) into PostgreSQL before first systemctl start — UI works without Settings → Load.
easy_waf_sync_settings_to_db() {
  (
    local api="$API_BIN" status=0 failure
    [[ -x "$api" ]] || api="${DIST_DIR}/easy-waf-api"
    if [[ ! -x "$api" ]]; then
      log "ERROR: easy-waf-api is unavailable for settings sync" >&2
      return 1
    fi
    unset DATABASE_URL
    if ! easy_waf_export_env_keys "$CFG_DIR/easy-waf.env" DATABASE_URL \
      CROWDSEC_LAPI_URL CROWDSEC_LAPI_KEY CROWDSEC_LAPI_ALLOWED_ORIGINS; then
      log "ERROR: cannot read settings from $CFG_DIR/easy-waf.env" >&2
      return 1
    fi
    if [[ -z "${DATABASE_URL:-}" ]]; then
      status=1
      failure="DATABASE_URL is missing or empty in $CFG_DIR/easy-waf.env"
    else
      # The API allows up to 60 seconds for migrations. Raw output can contain
      # a malformed DSN, so report the stage and exit status instead.
      EASY_WAF_STATE_DIR="$STATE_DIR" timeout -k 5s 75s "$api" -sync-settings-only >/dev/null 2>&1 || status=$?
      if (( status == 0 )); then
        log "Synced settings from $CFG_DIR/easy-waf.env into PostgreSQL"
        return 0
      fi
      failure="PostgreSQL settings sync failed (exit $status) — check DATABASE_URL and database availability"
    fi
    if [[ "${EASY_WAF_ENABLE_SYSTEMD_UNITS:-1}" != "1" || "${EASY_WAF_SKIP_SYSTEMD:-0}" == "1" ]]; then
      log "WARNING: $failure; settings sync deferred because service startup is disabled" >&2
      return 0
    fi
    log "ERROR: $failure" >&2
    return "$status"
  )
}

# After local PostgreSQL is installed: wait for the daemon, create role/db (idempotent), rotate weak default password in DATABASE_URL.
setup_local_postgres_database() {
  if [[ "${EASY_WAF_INSTALL_POSTGRES:-1}" != "1" ]]; then
    return 0
  fi
  local env_file="$CFG_DIR/easy-waf.env"
  [[ -f "$env_file" ]] || {
    log "ERROR: missing $env_file — cannot provision the local database" >&2
    return 1
  }

  log "Waiting for PostgreSQL to accept connections..."
  local deadline=$((SECONDS + 90))
  while ! sudo -u postgres pg_isready -q -t 1 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      log "ERROR: local PostgreSQL did not become ready within 90 seconds — check: systemctl status postgresql" >&2
      return 1
    fi
    sleep 1
  done

  # Some PostgreSQL installs use peer/ident for 127.0.0.1; apps use password (DATABASE_URL)
  # shellcheck source=lib/pg-hba-easywaf.sh
  source "${SCRIPT_DIR}/lib/pg-hba-easywaf.sh"
  easy_waf_insert_pg_hba_for_easywaf ""

  log "Ensuring PostgreSQL role and database (easywaf / easywaf)…"
  # The create commands can fail because the objects already exist. Verify
  # their resulting state instead of relying on the create exit codes.
  sudo -u postgres createuser -D -R -S easywaf 2>/dev/null || true
  sudo -u postgres createdb -O easywaf easywaf 2>/dev/null || true
  local usable
  if ! usable="$(sudo -u postgres psql -X -w -qAt -v ON_ERROR_STOP=1 -d easywaf -c \
    "SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname = 'easywaf' AND rolcanlogin
       AND pg_catalog.has_database_privilege(oid, current_database(), 'CONNECT')")" ||
    [[ "$usable" != 1 ]]; then
    log "ERROR: local database easywaf is unavailable or role easywaf lacks LOGIN or CONNECT" >&2
    return 1
  fi

  if [[ "${EASY_WAF_ROTATE_WEAK_DB_PASSWORD:-1}" == "1" ]]; then
    # shellcheck source=lib/db-password.sh
    source "${SCRIPT_DIR}/lib/db-password.sh"
    easy_waf_maybe_rotate_weak_db_password "$env_file"
  fi
}

release_package_enabled() {
  [[ "${EASY_WAF_INSTALL_FROM_PACKAGE:-1}" == "1" && "${EASY_WAF_SKIP_BINARY_FETCH:-0}" != "1" ]] ||
    return 1
  [[ -z "${EASY_WAF_DIST_DIR:-}" || ! -f "${EASY_WAF_DIST_DIR}/easy-waf-api" ]] || return 1
  [[ "${EASY_WAF_PKG_MGR:-}" == apt ]] && command -v dpkg &>/dev/null
}

# Install the release .deb — the primary path (docs/adr/0001-packaging-and-installer.md).
#
# What this buys over unpacking a tarball: apt resolves haproxy/nftables/fail2ban
# itself, /etc/easy-waf/easy-waf.env becomes a dpkg conffile (preserved on
# upgrade instead of silently overwritten), `apt remove` and `apt purge` become
# real operations, and `dpkg -l easy-waf` answers "what is installed".
#
# Returns 1 when no verified package is selected. Once APT attempts installation,
# failures are fatal because dpkg may already own a partial installation.
install_release_package() {
  release_package_enabled || return 1
  local ver
  ver="$(easy_waf_target_version)"
  [[ -n "$ver" ]] || return 1

  # shellcheck source=lib/release-arch.sh
  source "${SCRIPT_DIR}/lib/release-arch.sh"
  local arch
  arch="$(easy_waf_release_arch)"
  local name="easy-waf_${ver}_${arch}.deb"
  local deb="${REPO_ROOT}/dist/${name}"
  local sums="${REPO_ROOT}/dist/SHA256SUMS"
  local allow_unverified="${EASY_WAF_ALLOW_UNVERIFIED_RELEASE:-0}"
  local artifact_sha=""
  local tmpd=""
  if [[ "${EASY_WAF_OFFLINE:-0}" == "1" ]]; then
    allow_unverified=0
  fi
  # shellcheck source=lib/github-repo.sh
  source "${SCRIPT_DIR}/lib/github-repo.sh"
  # shellcheck source=lib/release-verify.sh
  source "${SCRIPT_DIR}/lib/release-verify.sh"
  local gh base
  gh="$(easy_waf_github_repo "$REPO_ROOT" "${EASY_WAF_GITHUB_REPO:-}")"
  base="https://github.com/${gh}/releases/download/v${ver}"
  if [[ -f "$deb" ]]; then
    log "Using local package: $deb"
    # Local dist/*.deb used to skip verification. A substituted package is root
    # RCE via dpkg maintainer scripts — same fail-closed rule as downloads.
    # Prefer dist/SHA256SUMS when present (offline/dev builds); else the release sums.
    if [[ ! -f "$sums" ]]; then
      [[ "${EASY_WAF_OFFLINE:-0}" != "1" ]] || die "offline installation requires $sums"
      sums="${base}/SHA256SUMS"
    fi
    if ! EASY_WAF_ALLOW_UNVERIFIED_RELEASE="$allow_unverified" easy_waf_verify_release_artifact "$deb" "$name" "$sums" artifact_sha; then
      if [[ "${EASY_WAF_OFFLINE:-0}" == "1" ]]; then
        die "offline package failed local checksum verification"
      fi
      log "Local package failed verification (set EASY_WAF_ALLOW_UNVERIFIED_RELEASE=1 to override)"
      return 1
    fi
  else
    [[ "${EASY_WAF_OFFLINE:-0}" != "1" ]] || die "offline installation requires $deb"
    command -v curl &>/dev/null || return 1
    local url="${base}/${name}"
    tmpd="$(mktemp -d)" || return 1
    deb="${tmpd}/${name}"
    log "Trying release package: $url"
    # dpkg runs maintainer scripts as root, so an unverified package is root code
    # execution. Same fail-closed rule as the tarball.
    if ! easy_waf_curl_https -o "$deb" "$url" 2>/dev/null ||
      ! easy_waf_verify_release_artifact "$deb" "$name" "${base}/SHA256SUMS" artifact_sha; then
      rm -rf "$tmpd"
      log "No verified release package for v${ver}"
      return 1
    fi
  fi

  local apt_status=0 guard_dir apt_config
  if ! easy_waf_apt_get_update; then
    if [[ -n "$tmpd" ]]; then rm -rf -- "$tmpd"; fi
    die "could not refresh APT package indexes"
  fi
  guard_dir="$(mktemp -d /tmp/easy-waf-apt-guard.XXXXXXXX)" || die "could not create the APT verification directory"
  apt_config="$guard_dir/guard.conf"
  local verified_deb="$guard_dir/$name" staged_hash
  # Give _apt read access to our root-owned copy and verify its bytes before
  # pre-install hooks such as debconf can inspect package data.
  if [[ ! "$artifact_sha" =~ ^[[:xdigit:]]{64}$ ]] ||
    ! chmod 0755 "$guard_dir" || ! install -m 0644 "$deb" "$verified_deb" ||
    ! staged_hash="$(sha256sum <"$verified_deb")" || [[ "${staged_hash%% *}" != "$artifact_sha" ]] ||
    ! install -m 0700 "${SCRIPT_DIR}/lib/verify-apt-archives.sh" "$guard_dir/verify" || ! {
      printf '#clear DPkg::Pre-Install-Pkgs;\nDPkg::Pre-Install-Pkgs:: "%s/verify";\n' "$guard_dir"
      apt-config dump | LC_ALL=C awk 'tolower($1) ~ /^dpkg::pre-install-pkgs::/ { print }'
    } >"$apt_config"; then
    rm -rf -- "$guard_dir"
    if [[ -n "$tmpd" ]]; then rm -rf -- "$tmpd"; fi
    die "could not prepare APT archive verification"
  fi
  # debconf's noninteractive frontend does not answer dpkg conffile prompts.
  # Adopt source-installed/operator files without replacing their credentials.
  # An explicitly selected, verified DEB may have the installed version.
  EASY_WAF_APT_EXPECTED_SHA="$artifact_sha" EASY_WAF_APT_GUARD_RECEIPT="$guard_dir/verified" \
    DEBIAN_FRONTEND=noninteractive apt-get -c "$apt_config" -o Dpkg::Options::=--force-confold \
    install --reinstall -y "$verified_deb" || apt_status=$?
  if (( apt_status == 0 )) && [[ ! -f "$guard_dir/verified" ]]; then
    apt_status=1
    log "ERROR: APT did not verify the selected Easy WAF archive"
  fi
  rm -rf -- "$guard_dir"

  if [[ -n "$tmpd" ]]; then
    rm -rf "$tmpd"
  fi
  if (( apt_status != 0 )); then
    if [[ "${EASY_WAF_OFFLINE:-0}" == "1" ]]; then
      die "offline package install failed (APT exit $apt_status); inspect sudo dpkg --audit and the local APT repository before retrying"
    fi
    die "APT failed to install the verified easy-waf package (exit $apt_status); inspect sudo dpkg --audit and resolve the APT error before retrying"
  fi
  EASY_WAF_PKG_INSTALLED=1
  log "Installed easy-waf ${ver} from the Debian package"
}

# Units installed into /etc/systemd/system by an older run of this script take
# precedence over the packaged ones in /lib. Left alone, an upgrade would look
# applied while systemd kept starting the previous unit definition.
retire_script_installed_units() {
  if [[ "$EASY_WAF_PKG_INSTALLED" != "1" ]] || [[ "${EASY_WAF_SKIP_SYSTEMD:-0}" == "1" ]]; then
    return 0
  fi
  local u moved=0 mcp_retired=0 mcp_active=0 mcp_enabled=''
  local -a units=(easy-waf-hostd.service easy-waf-apt.service easy-waf-hostd-restart.service easy-waf-api.service easy-waf-acmed.service easy-wafd.service easy-waf-backup.service easy-waf-backup.timer)
  local mcp_unit=easy-waf-mcpd.service
  if [[ -f "/lib/systemd/system/$mcp_unit" && -f "/etc/systemd/system/$mcp_unit" ]]; then
    mcp_enabled="$(systemctl is-enabled "$mcp_unit" 2>/dev/null || true)"
    if systemctl is-active --quiet "$mcp_unit"; then
      mcp_active=1
    fi
    units+=("$mcp_unit")
    mcp_retired=1
  fi
  for u in "${units[@]}"; do
    if [[ -f "/etc/systemd/system/${u}" ]]; then
      mv -f "/etc/systemd/system/${u}" "/etc/systemd/system/${u}.replaced-by-package"
      log "Retired /etc/systemd/system/${u} (the package unit in /lib now applies)"
      moved=1
    fi
  done
  if [[ "$mcp_retired" == 1 && ( "$mcp_enabled" == enabled || "$mcp_enabled" == enabled-runtime ) ]]; then
    local -a scope=()
    if [[ "$mcp_enabled" == enabled-runtime ]]; then
      scope+=(--runtime)
    fi
    # The old Wants links refer to the file just moved out of /etc. Recreate
    # them from the packaged unit without starting the opt-in service.
    if ! systemctl reenable --no-reload "${scope[@]}" "$mcp_unit"; then
      mv -f "/etc/systemd/system/${mcp_unit}.replaced-by-package" "/etc/systemd/system/$mcp_unit"
      systemctl enable --no-reload "${scope[@]}" "$mcp_unit" || true
      systemctl daemon-reload || true
      die "could not transfer MCP enablement to the packaged unit; restored the previous unit file"
    fi
  fi
  if [[ "$moved" == "1" ]]; then
    if ! systemctl daemon-reload && [[ "$mcp_retired" == 1 ]]; then
      die "could not reload systemd after installing the packaged MCP unit"
    fi
  fi
  # Postinst can see the old configuration before the installer retires it.
  # Start using the packaged sandbox after the manager has reloaded the unit.
  if [[ "$mcp_active" == 1 ]] && ! systemctl try-restart --no-block "$mcp_unit"; then
    die "could not queue restart for the packaged MCP unit"
  fi
}

dist_binaries_complete() {
  local binary
  for binary in easy-waf-api easy-waf-acmed easy-waf-hostd easy-waf-admin; do
    [[ -f "$DIST_DIR/$binary" && -s "$DIST_DIR/$binary" ]] || return 1
  done
}

check_local_only_binaries() {
  if [[ "${EASY_WAF_SKIP_BINARY_FETCH:-0}" == "1" ]]; then
    dist_binaries_complete ||
      die "EASY_WAF_SKIP_BINARY_FETCH=1 requires nonempty easy-waf-api, easy-waf-acmed, easy-waf-hostd and easy-waf-admin in EASY_WAF_DIST_DIR=$DIST_DIR"
  fi
}

# Plug-and-play: populate REPO_ROOT/dist — try GitHub release, else install toolchain + make build.
acquire_dist_binaries() {
  if [[ "$EASY_WAF_PKG_INSTALLED" == "1" ]]; then
    return 0
  fi

  if [[ "${EASY_WAF_OFFLINE:-0}" == "1" ]]; then
    die "offline mode requires the verified local easy-waf package; network fallback is disabled"
  fi

  check_local_only_binaries
  if dist_binaries_complete; then
    log "Using existing binaries: $DIST_DIR/easy-waf-api"
    return 0
  fi

  DIST_DIR="${REPO_ROOT}/dist"
  mkdir -p "$DIST_DIR"

  local ver
  ver="$(easy_waf_target_version)"

  if [[ -n "$ver" ]] && ! command -v curl &>/dev/null &&
    [[ "${EASY_WAF_BUILD_FROM_SOURCE:-0}" != "1" ]]; then
    die "curl is required to fetch release v${ver}; install curl or provide complete EASY_WAF_DIST_DIR binaries (source builds require EASY_WAF_BUILD_FROM_SOURCE=1)"
  fi

  if [[ -n "$ver" ]] && command -v curl &>/dev/null; then
    # shellcheck source=lib/github-repo.sh
    source "${SCRIPT_DIR}/lib/github-repo.sh"
    local gh
    gh="$(easy_waf_github_repo "$REPO_ROOT" "${EASY_WAF_GITHUB_REPO:-}")"
    local base="https://github.com/${gh}/releases/download/v${ver}"
    # shellcheck source=lib/release-arch.sh
    source "${SCRIPT_DIR}/lib/release-arch.sh"
    local arch
    arch="$(easy_waf_release_arch)"
    local name="easy-waf_${ver}_linux_${arch}.tar.gz"
    local url="${base}/${name}"
    # shellcheck source=lib/release-verify.sh
    source "${SCRIPT_DIR}/lib/release-verify.sh"
    # shellcheck source=lib/release-unpack.sh
    source "${SCRIPT_DIR}/lib/release-unpack.sh"
    local tmpd tgz
    tmpd="$(mktemp -d)" || die "mktemp -d failed"
    tgz="${tmpd}/${name}"
    log "Trying GitHub release download: $url"
    # Binaries land in /usr/sbin as root: never unpack an artifact we could not verify.
    if easy_waf_curl_https -o "$tgz" "$url" 2>/dev/null &&
      easy_waf_verify_release_artifact "$tgz" "$name" "${base}/SHA256SUMS" &&
      easy_waf_unpack_release "$tgz" "$DIST_DIR"; then
      rm -rf "$tmpd"
      log "Downloaded and verified release v${ver} → $DIST_DIR"
      return 0
    fi
    rm -rf "$tmpd"
    # A released version with no verified artifact is a supply-chain event, not a
    # cue to compile: it means the release is missing, the repository is wrong, or
    # something answered instead of GitHub. Building would install a Go toolchain
    # on the appliance and leave it there, so that stays opt-in.
    if [[ "${EASY_WAF_BUILD_FROM_SOURCE:-0}" != "1" ]]; then
      cat >&2 <<EOF

[easy-waf] ERROR: no verified release artifact for v${ver}

Neither easy-waf_${ver}_${arch}.deb nor easy-waf_${ver}_linux_${arch}.tar.gz could be
downloaded and matched against SHA256SUMS.

Check first:
  * does the release exist?  https://github.com/$(easy_waf_github_repo "$REPO_ROOT" "${EASY_WAF_GITHUB_REPO:-}")/releases/tag/v${ver}
  * is EASY_WAF_GITHUB_REPO / the origin remote of this checkout correct?
  * can this host reach github.com over HTTPS?

Then pick one:
  * install a package or binaries you already have:
      sudo EASY_WAF_DIST_DIR=/path/to/dist bash $0
  * build on this host — installs Go, make and git and leaves them installed:
      sudo EASY_WAF_BUILD_FROM_SOURCE=1 bash $0

EOF
      exit 1
    fi
    log "EASY_WAF_BUILD_FROM_SOURCE=1 — building v${ver} from source on this host..."
  else
    if [[ -n "$ver" ]]; then
      log "curl unavailable; EASY_WAF_BUILD_FROM_SOURCE=1 explicitly permits building v${ver} from source..."
    else
      log "No public release version (see VERSION / EASY_WAF_RELEASE_VERSION) — building from source..."
    fi
  fi

  [[ -f "${REPO_ROOT}/Makefile" ]] || die "No Makefile in $REPO_ROOT — clone full repo or set EASY_WAF_DIST_DIR to pre-built binaries"

  if [[ "${EASY_WAF_INSTALL_BUILD_DEPS:-1}" == "1" ]]; then
    case "${EASY_WAF_PKG_MGR:-}" in
      dnf)
        log "Installing build toolchain (golang, make, git) via dnf..."
        dnf install -y golang make git ca-certificates curl 2>/dev/null || dnf install -y go-toolset make git ca-certificates curl 2>/dev/null || true
        ;;
      apt)
        easy_waf_apt_get_update
        log "Installing build toolchain (golang, make, git) via apt..."
        DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold install -y golang-go make git ca-certificates curl 2>/dev/null || true
        if ! easy_waf_go_version_meets 1 27 5; then
          log "Distro Go is older than 1.27.5 or missing — bootstrapping Go from go.dev..."
          easy_waf_bootstrap_go_toolchain || die "Go bootstrap failed (network or arch?)"
        fi
        ;;
      *)
        log "No dnf/apt — expecting preinstalled go/make/git for build"
        ;;
    esac
  fi

  command -v go &>/dev/null || die "go not found — install Go 1.27.5+ (dnf install golang / apt install golang-go, or set EASY_WAF_DIST_DIR)"
  easy_waf_go_version_meets 1 27 5 || die "go is older than 1.27.5 — use EASY_WAF_DIST_DIR, install newer Go, or set EASY_WAF_BOOTSTRAP_GO_VERSION"
  command -v make &>/dev/null || die "make not found — install make (dnf/apt)"
  log "Building: go mod tidy && make build in $REPO_ROOT"
  (cd "$REPO_ROOT" && go mod tidy && make build) || die "Build failed — check Go/network, or use EASY_WAF_DIST_DIR with pre-built binaries"
  # Root-owned dist/ breaks later "make build" as normal user — hand back to invoking user.
  if [[ -n "${SUDO_USER:-}" ]] && id "${SUDO_USER}" &>/dev/null; then
    chown -R "${SUDO_USER}:${SUDO_USER}" "${REPO_ROOT}/dist" 2>/dev/null || true
    log "chown ${REPO_ROOT}/dist → ${SUDO_USER} (avoid permission denied on go build without sudo)"
  fi
  dist_binaries_complete || die "Build did not produce a complete binary set in $DIST_DIR"
  log "Built binaries in $DIST_DIR"
}

install_binaries() {
  if [[ "$EASY_WAF_PKG_INSTALLED" == "1" ]]; then
    log "Binaries come from the easy-waf package (dpkg -L easy-waf)"
    return 0
  fi
  dist_binaries_complete || die "Installation requires a complete binary set in $DIST_DIR"
  install -m 0755 "${DIST_DIR}/easy-waf-api" "$API_BIN"
  log "Installed $API_BIN"
  install -m 0755 "${DIST_DIR}/easy-waf-acmed" "$ACME_BIN"
  log "Installed $ACME_BIN"
  if [[ -f "${DIST_DIR}/easy-wafd" && -s "${DIST_DIR}/easy-wafd" ]]; then
    install -m 0755 "${DIST_DIR}/easy-wafd" "$LEGACY_BIN"
    log "Installed $LEGACY_BIN"
  fi
  install -m 0755 "${DIST_DIR}/easy-waf-admin" "$ADMIN_BIN"
  log "Installed $ADMIN_BIN (emergency: management-config, reset-control-panel-access, reset-appliance, factory-reset)"
  if [[ -f "${DIST_DIR}/easy-waf-mcpd" && -s "${DIST_DIR}/easy-waf-mcpd" ]]; then
    install -m 0755 "${DIST_DIR}/easy-waf-mcpd" /usr/sbin/easy-waf-mcpd
    log "Installed /usr/sbin/easy-waf-mcpd (opt-in, see docs/MCP.md)"
  fi
  if [[ -f "${REPO_ROOT}/scripts/diagnostics.sh" ]]; then
    install -d -m 0755 /usr/share/easy-waf/scripts/lib
    install -m 0755 "${REPO_ROOT}/scripts/diagnostics.sh" /usr/share/easy-waf/scripts/diagnostics.sh
    install -m 0644 "${REPO_ROOT}/scripts/lib/env-file.sh" /usr/share/easy-waf/scripts/lib/
    ln -sfn /usr/share/easy-waf/scripts/diagnostics.sh /usr/sbin/easy-waf-diagnostics
    log "Installed /usr/sbin/easy-waf-diagnostics (support bundle — run as root, see docs/DIAGNOSTICS.md)"
  fi
  if [[ -f "${REPO_ROOT}/scripts/backup.sh" ]]; then
    install -d -m 0755 /usr/share/easy-waf/scripts/lib
    install -m 0755 "${REPO_ROOT}/scripts/backup.sh" /usr/share/easy-waf/scripts/backup.sh
    install -m 0644 "${REPO_ROOT}/scripts/lib/env-file.sh" "${REPO_ROOT}/scripts/lib/backup-rotate.sh" /usr/share/easy-waf/scripts/lib/
    install -m 0644 "${REPO_ROOT}/scripts/lib/pg-archive.py" /usr/share/easy-waf/scripts/lib/
    ln -sfn /usr/share/easy-waf/scripts/backup.sh /usr/sbin/easy-waf-backup
    install -m 0755 "${REPO_ROOT}/scripts/restore.sh" /usr/share/easy-waf/scripts/restore.sh
    ln -sfn /usr/share/easy-waf/scripts/restore.sh /usr/sbin/easy-waf-restore
    install -D -m 0644 "${REPO_ROOT}/docs/BACKUP_RESTORE.md" /usr/share/doc/easy-waf/BACKUP_RESTORE.md
    log "Installed backup and restore commands (see /usr/share/doc/easy-waf/BACKUP_RESTORE.md)"
  fi
}

install_systemd_units() {
  if [[ "${EASY_WAF_SKIP_SYSTEMD:-0}" == "1" ]]; then
    log "Skipping systemd (EASY_WAF_SKIP_SYSTEMD=1)"
    return 0
  fi
  if [[ "$EASY_WAF_PKG_INSTALLED" == "1" ]]; then
    log "systemd units come from the easy-waf package (/lib/systemd/system)"
    return 0
  fi
  [[ -d "$SYSTEMD_SRC" ]] || die "missing systemd units: $SYSTEMD_SRC"
  local u
  local -a units=(easy-waf-hostd.service easy-waf-apt.service easy-waf-hostd-restart.service easy-waf-api.service easy-waf-acmed.service easy-wafd.service easy-waf-backup.service easy-waf-backup.timer)
  if [[ -s "${DIST_DIR}/easy-waf-mcpd" ]]; then
    units+=(easy-waf-mcpd.service)
  fi
  for u in "${units[@]}"; do
    if [[ -f "${SYSTEMD_SRC}/${u}" ]]; then
      install -m 0644 "${SYSTEMD_SRC}/${u}" "/etc/systemd/system/${u}"
      log "Installed /etc/systemd/system/${u}"
    fi
  done
  systemctl daemon-reload
  if [[ -f /etc/systemd/system/easy-waf-backup.timer ]] && systemctl enable --now easy-waf-backup.timer >/dev/null 2>&1; then
    log "Daily backups enabled: easy-waf-backup.timer -> /var/backups/easy-waf (7 kept)"
  fi
  log "Run: systemctl enable --now easy-waf-hostd.service easy-waf-api.service easy-waf-acmed.service"
}

install_needrestart_policy() {
  if [[ "$EASY_WAF_PKG_INSTALLED" == "1" ]]; then
    return 0 # Packaged conffile: preserve local operator changes.
  fi
  install -d -m 0755 /etc/needrestart/conf.d
  install -m 0644 "${REPO_ROOT}/packaging/needrestart/easy-waf-hostd.conf" /etc/needrestart/conf.d/easy-waf-hostd.conf
}

# LEGACY — use cleanup_legacy_fail2ban_access + easy-waf-hostd. Kept for fix-fail2ban-api-access.sh.
install_fail2ban_api_access() {
  # shellcheck source=lib/fail2ban-access.sh
  source "${SCRIPT_DIR}/lib/fail2ban-access.sh"
  easy_waf_install_fail2ban_api_access "$REPO_ROOT"
}

# LEGACY — not installed by install.sh; fail2ban goes through easy-waf-hostd.
install_fail2ban_sudoers() {
  if ! id easy-waf &>/dev/null; then
    return 0
  fi
  if ! command -v fail2ban-client &>/dev/null; then
    return 0
  fi
  local f="/etc/sudoers.d/easy-waf-fail2ban"
  cat >"$f" <<'EOF'
# Easy Home WAF — management API may read status and unban via fail2ban-client.
Cmnd_Alias EASY_WAF_FAIL2BAN = /usr/bin/fail2ban-client status, /usr/bin/fail2ban-client status *, /usr/bin/fail2ban-client set * unbanip *
easy-waf ALL=(root) NOPASSWD: EASY_WAF_FAIL2BAN
EOF
  chmod 0440 "$f"
  if command -v visudo &>/dev/null; then
    if ! visudo -cf "$f" 2>/dev/null; then
      rm -f "$f"
      log "WARNING: invalid easy-waf-fail2ban sudoers — skipped"
      return 0
    fi
  fi
  log "Installed $f (fail2ban status/unban for easy-waf user)"
}

install_polkit_rules() {
  if command -v pkaction >/dev/null 2>&1 || [[ -d /etc/polkit-1/rules.d ]]; then
    local polkit_src="${REPO_ROOT}/packaging/polkit"
    if [[ -d "$polkit_src" ]]; then
      mkdir -p /etc/polkit-1/rules.d
      if [[ -f "${polkit_src}/99-easy-waf-haproxy.rules" ]]; then
        install -m 0644 "${polkit_src}/99-easy-waf-haproxy.rules" "/etc/polkit-1/rules.d/"
        log "Installed /etc/polkit-1/rules.d/99-easy-waf-haproxy.rules"
      fi
    fi
  fi
  # dbus only learns polkitd's bus policy on reload. A polkitd installed on this
  # running system exits with "Lost the name", and every Apply then hangs on it.
  systemctl reload dbus.service 2>/dev/null || true
}

cleanup_legacy_host_privilege() {
  rm -f /etc/sudoers.d/easy-waf-host
  rm -f /usr/lib/easy-waf/host-privileged.sh
  rm -f /etc/polkit-1/rules.d/99-easy-waf-host.rules
  log "Removed legacy host sudoers/helper/polkit (if present)"
}

# Fail2ban API access via easy-waf-hostd; remove group/socket/sudoers drop-ins from older installs.
cleanup_legacy_fail2ban_access() {
  rm -f /etc/sudoers.d/easy-waf-fail2ban
  rm -f /etc/systemd/system/fail2ban.service.d/easy-waf-socket.conf
  rm -f /etc/systemd/system/easy-waf-api.service.d/fail2ban.conf
  if command -v systemctl &>/dev/null; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  log "Removed legacy fail2ban socket/sudoers access (if present); use easy-waf-hostd"
}

install_hostd_binary() {
  if [[ "$EASY_WAF_PKG_INSTALLED" == "1" ]]; then
    return 0
  fi
  if [[ -f "${DIST_DIR}/easy-waf-hostd" ]]; then
    install -m 0755 "${DIST_DIR}/easy-waf-hostd" /usr/sbin/easy-waf-hostd
    log "Installed /usr/sbin/easy-waf-hostd"
  else
    log "WARNING: ${DIST_DIR}/easy-waf-hostd missing — build with: make build"
  fi
}


selinux_restore() {
  # Ubuntu uses AppArmor, not SELinux. No action needed.
  # Stock AppArmor profile for HAProxy is sufficient.
  :
}

# HAProxy ↔ easy-waf: /run/haproxy, systemd drop-in (when haproxy binary exists).
easy_waf_integrate_haproxy_edge() {
  if [[ "${EASY_WAF_SKIP_SYSTEMD:-0}" == "1" ]]; then
    return 0
  fi
  if ! command -v haproxy &>/dev/null; then
    return 0
  fi
  ensure_haproxy_run_dir
  if [[ "${EASY_WAF_SKIP_HAPROXY_SYSTEMD_DROPIN:-0}" == "1" ]]; then
    log "Skipping HAProxy drop-in (EASY_WAF_SKIP_HAPROXY_SYSTEMD_DROPIN=1)"
    return 0
  fi
  if [[ -f "${SCRIPT_DIR}/fix-haproxy-easy-waf-dropin.sh" ]]; then
    sed -i 's/\r$//' "${SCRIPT_DIR}/fix-haproxy-easy-waf-dropin.sh" 2>/dev/null || true
    if ! EASY_WAF_STATE_DIR="$STATE_DIR" EASY_WAF_REPO_ROOT="$REPO_ROOT" bash "${SCRIPT_DIR}/fix-haproxy-easy-waf-dropin.sh"; then
      log "WARNING: HAProxy drop-in script had issues — sudo EASY_WAF_REPO_ROOT=$REPO_ROOT bash ${SCRIPT_DIR}/fix-haproxy-easy-waf-dropin.sh"
    fi
  else
    log "WARNING: missing ${SCRIPT_DIR}/fix-haproxy-easy-waf-dropin.sh"
  fi
}

install_os_packages() {
  if [[ "${EASY_WAF_INSTALL_OS_PACKAGES:-1}" != "1" ]]; then
    log "Skipping OS packages (EASY_WAF_INSTALL_OS_PACKAGES=0)"
    return 0
  fi

  case "${EASY_WAF_PKG_MGR:-}" in
    apt)
      local haproxy_package=haproxy
      local -a verification_packages=()
      if [[ ${EASY_WAF_OFFLINE:-0} != 1 && ${ID:-} == ubuntu && ${VERSION_ID:-} == 26.04 ]]; then
        # CrowdSec's postinst enumerates systemd units, which can take over
        # a minute under emulation. A pending postinst can run on the first
        # APT install of a retry, before the CrowdSec step itself.
        export SYSTEMD_BUS_TIMEOUT="${SYSTEMD_BUS_TIMEOUT-120s}"
        log "Configuring the signed HAProxy 3.4 PPA for Ubuntu 26.04"
        haproxy_package="$(bash "${SCRIPT_DIR}/lib/haproxy-34.sh")" || die "HAProxy 3.4 repository setup failed"
        export EASY_WAF_APT_UPDATED=1
        # A clean guest needs the verifier before fetching the signed release.
        if [[ ${EASY_WAF_SKIP_BINARY_FETCH:-0} != 1 ]] && ! command -v cosign >/dev/null; then
          verification_packages+=(cosign)
        fi
      else
        easy_waf_apt_get_update || die "could not refresh APT package indexes"
      fi
      if [[ "${EASY_WAF_OFFLINE:-0}" == 1 ]]; then
        # shellcheck source=lib/offline-apt.sh
        source "${SCRIPT_DIR}/lib/offline-apt.sh"
        haproxy_package="$(offline_haproxy_package "${VERSION_ID:-}")"
      fi
      log "Installing base OS packages via apt (Ubuntu)..."
      local -a base_pkgs=(
        "$haproxy_package"
        "${verification_packages[@]}"
        nftables
        ca-certificates
        curl
        util-linux
        python3
        iproute2
        netplan.io
        iputils-ping
        traceroute
        iputils-tracepath
        systemd
        polkitd
        pkexec
        sudo
      )
      DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold install -y --no-install-recommends "${base_pkgs[@]}" \
        || die "apt install failed (haproxy/nftables/base packages)"

      if easy_waf_pkg_installed fail2ban; then
        log "fail2ban already installed"
      elif DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold install -y fail2ban; then
        :
      else
        log "warning: fail2ban unavailable (optional). Install later: apt install fail2ban"
      fi

      if [[ "${EASY_WAF_INSTALL_POSTGRES:-1}" == "1" ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold install -y postgresql postgresql-contrib \
          || die "postgresql install failed"
        systemctl enable --now postgresql || true
        log "PostgreSQL enabled — ensure /etc/easy-waf/easy-waf.env DATABASE_URL matches your cluster"
      else
        log "PostgreSQL server not installed (EASY_WAF_INSTALL_POSTGRES=0) — set DATABASE_URL to your external instance"
      fi

      systemctl enable nftables 2>/dev/null || true
      systemctl enable haproxy 2>/dev/null || true
      if easy_waf_pkg_installed fail2ban; then
        systemctl enable fail2ban 2>/dev/null || true
        if [[ "${EASY_WAF_FAIL2BAN_AUTO_START:-1}" == "1" ]]; then
          systemctl start fail2ban 2>/dev/null || true
        fi
      fi
      log "Enabled haproxy, nftables (fail2ban if installed)"
      ;;
    *)
      die "Ubuntu with apt-get required — set EASY_WAF_INSTALL_OS_PACKAGES=0 only if you install deps manually (see docs/DEPLOYMENT.md)"
      ;;
  esac
}

# nftables: management + edge rules (see scripts/lib/nftables-easy-waf.sh).
configure_nftables_appliance() {
  if [[ "${EASY_WAF_INSTALL_OS_PACKAGES:-1}" != "1" ]]; then
    return 0
  fi
  local mgmt_lan="${EASY_WAF_NFT_MGMT_LAN:-${EASY_WAF_FIREWALLD_MGMT_LAN:-1}}"
  local mgmt_ports="${EASY_WAF_NFT_MGMT_PORTS:-${EASY_WAF_FIREWALLD_MGMT_PORTS:-8000 8443}}"
  local edge="${EASY_WAF_NFT_EDGE:-${EASY_WAF_FIREWALLD_EDGE:-1}}"
  # shellcheck source=lib/nftables-easy-waf.sh
  source "${SCRIPT_DIR}/lib/nftables-easy-waf.sh"
  easy_waf_nft_configure_appliance "$mgmt_lan" "$mgmt_ports" "$edge" "${EASY_WAF_EXTRA_LAN_CIDR:-}" \
    "${EASY_WAF_NFT_ZABBIX_AGENT:-}"
}

# HAProxy is the public edge; ensure it is enabled at boot even when OS packages were skipped.
ensure_haproxy_systemd_enabled() {
  if [[ "${EASY_WAF_SKIP_SYSTEMD:-0}" == "1" ]]; then
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    return 0
  fi
  if systemctl enable haproxy.service 2>/dev/null; then
    log "Ensured haproxy.service is enabled at boot (edge load balancer)"
  else
    log "WARNING: systemctl enable haproxy.service failed — install haproxy or enable the unit manually"
  fi
}

start_appliance_units() {
  if [[ "${EASY_WAF_ENABLE_SYSTEMD_UNITS:-1}" != "1" ]] || [[ "${EASY_WAF_SKIP_SYSTEMD:-0}" == "1" ]]; then
    log "Services not started (EASY_WAF_ENABLE_SYSTEMD_UNITS=0 or EASY_WAF_SKIP_SYSTEMD=1)"
    log "Run: sudo systemctl enable --now easy-waf-hostd easy-waf-api easy-waf-acmed"
    return 0
  fi
  local unit unit_status status=0
  local -a units=(easy-waf-hostd.service easy-waf-api.service easy-waf-acmed.service)
  systemctl enable "${units[@]}" || status=$?
  if (( status )); then
    log "ERROR: could not enable appliance services (systemctl exit $status)" >&2
    return "$status"
  fi

  # A batched enable --now can report a rejected start while exiting zero.
  for unit in "${units[@]}"; do
    unit_status=0
    systemctl start "$unit" || unit_status=$?
    if (( unit_status )); then
      log "ERROR: could not start $unit (systemctl exit $unit_status)" >&2
      if (( status == 0 )); then
        status=$unit_status
      fi
    fi
  done
  if (( status )); then
    log "Inspect: sudo journalctl -u easy-waf-hostd -u easy-waf-api -u easy-waf-acmed -n 40 --no-pager" >&2
    return "$status"
  fi
  log "Enabled and started easy-waf-hostd, easy-waf-api, easy-waf-acmed"

  # The package enables the timer on first install. Now that the installer
  # has provisioned the appliance, start it without re-enabling an opted-out timer.
  if [[ "$EASY_WAF_PKG_INSTALLED" == "1" ]] && systemctl is-enabled --quiet easy-waf-backup.timer; then
    if ! systemctl start easy-waf-backup.timer; then
      log "ERROR: could not start enabled backup timer — check: systemctl status easy-waf-backup.timer"
      return 1
    fi
    log "Daily backup timer is running: easy-waf-backup.timer"
  fi
}

main() {
  require_root
  detect_os
  normalize_lib_scripts_lf
  # shellcheck source=lib/os-pkg.sh
  source "${SCRIPT_DIR}/lib/os-pkg.sh"
  easy_waf_detect_pkg_mgr
  log "repo root: $REPO_ROOT (package manager: ${EASY_WAF_PKG_MGR:-none})"
  if ! release_package_enabled; then
    [[ "${EASY_WAF_OFFLINE:-0}" != "1" ]] || die "offline mode requires the verified local easy-waf package"
    easy_waf_require_unmanaged_install || exit 1
    check_local_only_binaries
  fi
  install_os_packages
  ensure_haproxy_systemd_enabled
  # Before create_user_and_layout and install_env_file on purpose: dpkg ships
  # /etc/easy-waf/easy-waf.env as a conffile, and it can only take ownership of a
  # path that is not already occupied by a file it did not install.
  if ! install_release_package; then
    [[ "${EASY_WAF_OFFLINE:-0}" != "1" ]] || die "offline mode requires the verified local easy-waf package"
    easy_waf_require_unmanaged_install || exit 1
  fi
  acquire_dist_binaries
  create_user_and_layout
  ensure_haproxy_run_dir
  install_env_file
  if ! easy_waf_install_crowdsec_packages; then
    if [[ "${EASY_WAF_INSTALL_CROWDSEC:-1}" == "1" ]] && [[ "${EASY_WAF_CROWDSEC_AUTO_START_AFTER_INSTALL:-1}" == "1" ]]; then
      exit 1
    fi
  fi
  if ! easy_waf_bootstrap_crowdsec_lapi; then
    exit 1
  fi
  setup_local_postgres_database
  install_binaries
  easy_waf_sync_settings_to_db
  install_systemd_units
  install_needrestart_policy
  retire_script_installed_units
  install_polkit_rules
  cleanup_legacy_host_privilege
  install_hostd_binary
  cleanup_legacy_fail2ban_access
  selinux_restore
  easy_waf_integrate_haproxy_edge
  easy_waf_load_nft_env_from_file_if_unset
  configure_nftables_appliance

  # shellcheck source=lib/management-listen.sh
  source "${SCRIPT_DIR}/lib/management-listen.sh"
  easy_waf_fixup_management_listen_addrs "$CFG_DIR/easy-waf.env"

  start_appliance_units

  if [[ "${EASY_WAF_INSTALL_POSTGRES:-1}" != "1" ]]; then
    log "Using external DB — ensure $CFG_DIR/easy-waf.env DATABASE_URL is correct"
  fi
  easy_waf_post_install_summary
  log "Done. Management UI: use the EASY_WAF_LISTEN_HTTPS address from $CFG_DIR/easy-waf.env; cleartext HTTP is off unless explicitly enabled"
  log "HAProxy edge: tcp 80+443 and udp 443 via nftables (disable with EASY_WAF_NFT_EDGE=0)"
  if [[ "${EASY_WAF_NFT_ZABBIX_AGENT:-0}" == "1" ]]; then
    log "Zabbix agent: tcp 10050 allowed from RFC1918+loopback (EASY_WAF_NFT_ZABBIX_AGENT=1)"
  fi
}

# Print appliance health after install (non-fatal; guides operator).
easy_waf_post_install_summary() {
  log "=== Post-install summary ==="
  if [[ "$EASY_WAF_PKG_INSTALLED" == "1" ]] && command -v dpkg-query &>/dev/null; then
    log "  package: easy-waf $(dpkg-query -W -f='${Version}' easy-waf 2>/dev/null || echo unknown) (apt remove / apt purge to uninstall)"
  else
    log "  package: not installed via dpkg — binaries placed by this script"
  fi
  local u
  for u in easy-waf-hostd easy-waf-api easy-waf-acmed haproxy postgresql nftables; do
    if systemctl list-unit-files "${u}.service" &>/dev/null; then
      log "  ${u}: $(systemctl is-active "${u}.service" 2>/dev/null || echo unknown)"
    fi
  done
  if [[ "${EASY_WAF_INSTALL_CROWDSEC:-1}" == "1" ]]; then
    if command -v cscli &>/dev/null; then
      log "  crowdsec: $(systemctl is-active crowdsec.service 2>/dev/null || echo unknown)"
      log "  crowdsec-spoa: $(systemctl is-active "$(crowdsec_spoa_bouncer_unit)" 2>/dev/null || echo unknown)"
    else
      log "  ERROR: CrowdSec not installed — re-run: sudo bash scripts/install.sh (need packagecloud + apt)"
    fi
  fi
  if command -v fail2ban-client &>/dev/null; then
    log "  fail2ban: $(systemctl is-active fail2ban.service 2>/dev/null || echo unknown)"
  fi
}

main "$@"
