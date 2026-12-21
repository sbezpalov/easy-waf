# Ubuntu 26.04.1 LTS offline acceptance — 2026-12-21

[CI run 50692421472](https://github.com/sbezpalov/easy-waf/actions/runs/50692421472)
passed all seven jobs on main at `3a674f6f8be9ef8f61a388b55c16914ca7c1fa2f`.
Both guests used the downloaded ISO read-only for installation and
reinstallation. No local script replacements or ISO rebuilds were needed.

## Media identity

The archive digests matched GitHub Actions. ISO hashes matched their
sidecars, the manifests verified and the two embedded copies of each DEB
matched. The installer and CrowdSec helper matched the checkout. Go build
metadata for all five binaries per package reported the expected architecture,
the commit above and a clean tree.

| Artifact | File | SHA-256 |
|---|---|---|
| 17392358430 | `easy-waf_1.7.0_offline_ubuntu26.04_amd64.iso` | `34a5db629f04421dd665069a2593fe3ab71e6cc31f1e8c85097cb88832d27172` |
| 17392358430 | `easy-waf_1.7.0_amd64.deb` inside ISO | `cc3df43cf08ad57526bf8c59e2fa7c3740a352e403fd5e1d7b0fee0222015460` |
| 17391979796 | `easy-waf_1.7.0_offline_ubuntu26.04_arm64.iso` | `87e11fa46a85244b323e7493e59e9454d059051765966175561d856ef8ec3a56` |
| 17391979796 | `easy-waf_1.7.0_arm64.deb` inside ISO | `c6d24beb473f1fdee158cb68cefca7f46bb41a5275227f06e29e8178eb41ea9b` |

## Guest results

Each run started with a fresh disk from a checksum-verified Ubuntu Server
26.04.1 cloud image. VMware Workstation ran amd64. QEMU with software
emulation ran arm64 inside a network-disabled container. Neither guest
had a network adapter. Only loopback was up and external IPv4 and IPv6
routes were unavailable before and after reboot. A separate read-only
medium held the prepared CrowdSec snapshot.

| Check | amd64 | arm64 |
|---|---|---|
| Missing snapshot rejected before provisioning, full install with verified snapshot | Pass | Pass |
| APT source and index hashes preserved, host update hook skipped | Pass | Pass |
| Boot ID changed and five installed binaries matched the ISO package | Pass | Pass |
| Service health, migration 034, HAProxy validation, CrowdSec LAPI authentication and certificate-verified HTTPS readiness | Pass | Pass |
| Automatic SPOE configuration matched the packaged example | Pass | Pass |
| HAProxy routed a known HTTP host to the expected backend with 200 and returned 404 for an unknown host | Pass | Pass |
| Reinstall preserved the database marker, route, environment, management certificate and edited SPOE file | Pass | Pass |
| Mode 0600 backup restored a changed database setting, backend port, state file and configuration file | Pass | Pass |
| Offline APT upgrade from published 1.6.1 to candidate 1.7.0 advanced schema 029 to 034 | Pass | Pass |
| Test completed with exit code zero and guest powered down | Pass | Pass |

Both images included HAProxy 3.4.10, CrowdSec 1.8.3 and SPOA bouncer 0.4.1.
After reboot the API, ACME worker, host broker, HAProxy, PostgreSQL, nftables,
Fail2Ban, CrowdSec, SPOA bouncer and backup timer were active. The amd64
fixture held the dpkg frontend lock for 15 seconds during reinstall and
confirmed that APT logged the wait and continued. No lock was injected on arm64.

The upgrade used a fresh 1.6.1 database on each guest with the Ubuntu
26.04.1 dependencies already installed. Running API, ACME worker and
broker binaries matched the respective packages before and after upgrade.
The setting, environment and certificate survived. HTTP routing and trusted
management HTTPS passed again after reinstall, restore and upgrade.

These unsigned candidates cover the offline path and an application
upgrade within Ubuntu 26.04.1. Online provisioning and signed release
media remain [separate gates](../IMPLEMENTATION_STATUS.md#ubuntu-26041-support-and-release-gates).
