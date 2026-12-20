#!/usr/bin/env bash
# Copyright 2026 Sergey Bezpalov
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Check a locally built, extracted ISO against the independently staged DEB.
# This does not authenticate downloaded media.
root=${1:?expected extracted ISO directory}
deb=${2:?expected reference DEB}
version=${3:?expected product version}
arch=${4:?expected Debian architecture}
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/offline-apt.sh
source "$here/lib/offline-apt.sh"
fail() { echo "[resolute-media] $*" >&2; exit 1; }
[[ "$arch" == amd64 || "$arch" == arm64 ]] || fail "unexpected architecture"
offline_check_package_identity "$deb" "$version" "$arch"
printf '%s\n' "EASY_WAF_BUNDLE_VERSION=$version" EASY_WAF_BUNDLE_UBUNTU=26.04 \
  "EASY_WAF_BUNDLE_ARCH=$arch" EASY_WAF_BUNDLE_CROWDSEC=1 |
  cmp -s - "$root/BUNDLE.env" || fail "unexpected bundle metadata"
snapshot="$root/payload/crowdsec-snapshot"
[[ ! -e "$snapshot" && ! -L "$snapshot" ]] || fail "private CrowdSec snapshot"

shopt -s nullglob
for package in haproxy crowdsec crowdsec-haproxy-spoa-bouncer; do
  files=("$root/repository/${package}_"*.deb)
  [[ ${#files[@]} == 1 ]] || fail "expected one $package package"
  file=${files[0]}
  [[ $(dpkg-deb -f "$file" Package) == "$package" &&
     $(dpkg-deb -f "$file" Architecture) == "$arch" ]] || fail "wrong $package package"
  if [[ $package == haproxy ]]; then
    edge=$(dpkg-deb -f "$file" Version)
    [[ "$edge" == 3.4.* ]] || fail "expected HAProxy 3.4, got $edge"
  elif [[ $package == crowdsec-haproxy-spoa-bouncer ]]; then
    dpkg-deb --fsys-tarfile "$file" |
      tar -xOf - ./usr/share/doc/crowdsec-haproxy-spoa-bouncer/examples/crowdsec.cfg |
      grep -Fx '[crowdsec]' >/dev/null || fail "missing or invalid CrowdSec SPOE example"
  fi
done
bash "$here/verify-offline-release-package.sh" "$root" "$deb"
bash "$root/install.sh" --verify-only
echo "[resolute-media] verified Ubuntu 26.04/$arch, HAProxy $edge, Easy WAF $version"
