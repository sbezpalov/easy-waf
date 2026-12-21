#!/usr/bin/env bash
# Copyright 2026 Sergey Bezpalov
# SPDX-License-Identifier: Apache-2.0
# Print the selected package argument on stdout. Run in a separate shell so
# a failed bootstrap cannot be masked by the installer's conditional calls.
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
die() { echo "[easy-waf] HAProxy 3.4: $*" >&2; exit 1; }
# shellcheck source=/dev/null
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 26.04 && ${EASY_WAF_OFFLINE:-0} != 1 ]] ||
  die "requires online Ubuntu 26.04"
case "$(dpkg --print-architecture)" in
  amd64|arm64) ;;
  *) die "expected amd64 or arm64" ;;
esac

fingerprint=3D653970FBAB0A890E4E4E9A0F14D8B0CF4EFE96
uri=https://ppa.launchpadcontent.net/vbernat/haproxy-3.4/ubuntu
key=/etc/apt/keyrings/haproxy-34.asc
preferences=/etc/apt/preferences.d/haproxy-34
sources=/etc/apt/sources.list.d/haproxy-34.sources
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat >"$work/sources" <<EOF
Types: deb
URIs: $uri
Suites: resolute
Components: main
Signed-By: $key
EOF
cat >"$work/preferences" <<'EOF'
Package: haproxy
Pin: release o=LP-PPA-vbernat-haproxy-3.4
Pin-Priority: 990

Package: *
Pin: release o=LP-PPA-vbernat-haproxy-3.4
Pin-Priority: -1
EOF

for file in "$key" "$preferences" "$sources"; do
  [[ ! -L "$file" && ( ! -e "$file" || -f "$file" ) ]] || die "unexpected file: $file"
done
[[ ! -e $sources ]] || cmp -s "$work/sources" "$sources" || die "review existing $sources"
[[ ! -e $preferences ]] || cmp -s "$work/preferences" "$preferences" || die "review existing $preferences"

if ! command -v gpg >/dev/null || ! command -v curl >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
  apt-get update -qq --error-on=any >&2
  apt-get install -y --no-install-recommends ca-certificates curl gnupg >&2
fi
if [[ -f $key ]]; then
  cp "$key" "$work/key"
else
  curl -fsSL --proto '=https' --retry 3 "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$fingerprint" -o "$work/key"
fi
actual=$(gpg --homedir "$work" --batch --show-keys --with-colons "$work/key" |
  awk -F: '$1=="pub"{primary=1;next} primary && $1=="fpr"{print $10;primary=0}')
[[ $actual == "$fingerprint" ]] || die "unexpected PPA signing key"

# Make the source visible only after its trust and selection policy exist.
mkdir -p /etc/apt/keyrings
[[ -f $key ]] || install -m 0644 "$work/key" "$key"
[[ -f $preferences ]] || install -m 0644 "$work/preferences" "$preferences"
[[ -f $sources ]] || install -m 0644 "$work/sources" "$sources"
apt-get update -qq --error-on=any >&2
candidate=$(apt-cache policy haproxy | awk '$1=="Candidate:" {print $2}')
[[ $candidate == 3.4.* ]] || die "unexpected APT candidate: $candidate"
apt-cache madison haproxy | awk -v version="$candidate" -v uri="$uri" '
  $3==version && $5==uri && $6=="resolute/main" { found=1 }
  END { exit !found }' || die "candidate is absent from the signed 3.4 PPA"
printf 'haproxy=%s\n' "$candidate"
