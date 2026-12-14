#!/usr/bin/env bash
# Copyright 2026 Sergey Bezpalov
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/os-pkg.sh
source scripts/lib/os-pkg.sh

go() {
  [[ "$GOTOOLCHAIN" == local ]] || return 1
  echo "$version"
}

for version in go1.26.12 go1.27 go1.27.4 go1.27rc1 invalid; do
  if easy_waf_go_version_meets 1 27 5; then
    echo "Unexpectedly accepted $version" >&2
    exit 1
  fi
done
for version in go1.27.5 go1.27.6 go1.27.10 go1.28.0 go2.0.0; do
  easy_waf_go_version_meets 1 27 5 || { echo "Rejected $version" >&2; exit 1; }
done
