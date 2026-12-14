#!/usr/bin/env bash
# Package manager helpers: Ubuntu (apt) only.
# Sourced by the installer and the binary upgrade script.

easy_waf_detect_pkg_mgr() {
  if command -v apt-get &>/dev/null; then
    export EASY_WAF_PKG_MGR=apt
  else
    export EASY_WAF_PKG_MGR=
  fi
}

easy_waf_require_unmanaged_install() {
  [[ "${EASY_WAF_PKG_MGR:-}" == apt ]] || return 0
  local status
  if status="$(dpkg-query -W -f='${db:Status-Status}' easy-waf 2>/dev/null)"; then
    case "$status" in
      not-installed|config-files) return 0 ;;
    esac
    printf '[easy-waf] ERROR: easy-waf is managed by dpkg (dpkg status: %s); install or repair a verified DEB through APT\n' "$status" >&2
  elif [[ "$?" -eq 1 ]]; then
    return 0
  else
    echo '[easy-waf] ERROR: could not determine the easy-waf package state; inspect sudo dpkg --audit' >&2
  fi
  return 1
}

easy_waf_pkg_installed() {
  local p="$1"
  case "${EASY_WAF_PKG_MGR:-}" in
    apt) dpkg -s "$p" &>/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

# Minimum Go major.minor.patch for this repo (see go.mod).
easy_waf_go_version_meets() {
  local want_maj="$1"
  local want_min="$2" want_patch="${3:-0}"
  command -v go &>/dev/null || return 1
  local raw gv maj min patch
  raw="$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null || true)"
  [[ -n "$raw" ]] || raw="$(GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}')"
  gv="${raw#go}"
  gv="${gv%%-*}"
  [[ "$gv" =~ ^([0-9]+)[.]([0-9]+)([.]([0-9]+))?$ ]] || return 1
  maj="${BASH_REMATCH[1]}"
  min="${BASH_REMATCH[2]}"
  patch="${BASH_REMATCH[4]:-0}"
  if [[ "$maj" -gt "$want_maj" ]]; then
    return 0
  fi
  [[ "$maj" -eq "$want_maj" ]] || return 1
  (( min > want_min || (min == want_min && patch >= want_patch) ))
}

# Idempotent apt-get update for this shell (install.sh runs once).
easy_waf_apt_get_update() {
  [[ "${EASY_WAF_PKG_MGR:-}" == "apt" ]] || return 0
  if [[ "${EASY_WAF_APT_UPDATED:-0}" == "1" ]]; then
    return 0
  fi
  export DEBIAN_FRONTEND=noninteractive
  local -a update_options=(-qq)
  if [[ "${EASY_WAF_OFFLINE:-0}" == "1" ]]; then
    update_options+=(--error-on=any)
  fi
  apt-get update "${update_options[@]}" || return $?
  export EASY_WAF_APT_UPDATED=1
}

# Install upstream Go toolchain to /usr/local/go when distro packages are too old.
easy_waf_bootstrap_go_toolchain() {
  # A different version needs its checksum too: EASY_WAF_BOOTSTRAP_GO_SHA256 (go.dev/dl).
  local ver="${EASY_WAF_BOOTSTRAP_GO_VERSION:-1.27.5}"
  local arch raw_arch sha256 tarball
  raw_arch="$(uname -m)"
  case "$raw_arch" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    arm64) arch=arm64 ;;
    *)
      echo "[easy-waf] ERROR: unsupported machine for Go bootstrap: $raw_arch" >&2
      return 1
      ;;
  esac
  command -v curl &>/dev/null || {
    echo "[easy-waf] ERROR: curl required to bootstrap Go" >&2
    return 1
  }
  sha256="${EASY_WAF_BOOTSTRAP_GO_SHA256:-}"
  if [[ -z "$sha256" && "$ver" == "1.27.5" ]]; then
    case "$arch" in
      amd64) sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
      arm64) sha256=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
    esac
  fi
  if [[ -z "$sha256" ]]; then
    echo "[easy-waf] ERROR: Go ${ver} needs EASY_WAF_BOOTSTRAP_GO_SHA256 (see go.dev/dl)" >&2
    return 1
  fi
  local url="https://go.dev/dl/go${ver}.linux-${arch}.tar.gz"
  echo "[easy-waf] Downloading Go ${ver} (${arch}) from go.dev..."
  tarball="$(mktemp)"
  curl -fsSL -o "$tarball" "$url" || {
    rm -f "$tarball"
    return 1
  }
  if ! printf '%s  %s\n' "$sha256" "$tarball" | sha256sum -c --status; then
    echo "[easy-waf] ERROR: checksum mismatch for $url" >&2
    rm -f "$tarball"
    return 1
  fi
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "$tarball"
  rm -f "$tarball"
  export PATH="/usr/local/go/bin:${PATH}"
}
