#!/usr/bin/env bash
# Exercise the online installer's repository policy in a disposable CI container.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
package="$(bash "$here/../lib/haproxy-34.sh")"
# Check the online verification dependency on both native architectures
# without adding it to the offline builder's installed packages.
apt-get -s --no-install-recommends install "$package" cosign >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$package"
[[ "$(dpkg-query -W -f='${Version}' haproxy)" == "${package#haproxy=}" ]]
haproxy -v

# Reuse the installed key and files. Exercise failure paths without editing
# system sources, poisoning the real indexes or reaching another repository.
(
  # Exported stubs run in the bootstrap subprocess.
  # shellcheck disable=SC2317,SC2329
  apt-get() {
    [[ "$*" == 'update -qq --error-on=any' && "$scenario" != stale ]]
  }
  # shellcheck disable=SC2317,SC2329
  apt-cache() {
    local version=3.4.10-fixture uri=https://ppa.launchpadcontent.net/vbernat/haproxy-3.4/ubuntu
    if [[ "$scenario" == branch ]]; then version=3.2.9-fixture; fi
    if [[ "$scenario" == origin ]]; then uri=https://other.example.test/ubuntu; fi
    case "$1" in
      policy) echo "Candidate: $version" ;;
      madison) echo "haproxy | $version | $uri resolute/main $(dpkg --print-architecture) Packages" ;;
      *) return 1 ;;
    esac
  }
  export -f apt-get apt-cache
  export scenario=valid
  [[ "$(bash "$here/../lib/haproxy-34.sh")" == haproxy=3.4.10-fixture ]]
  for scenario in stale branch origin; do
    if bash "$here/../lib/haproxy-34.sh"; then
      echo "Unexpected HAProxy selection for $scenario" >&2
      exit 1
    fi
  done
)
