# Ubuntu 26.04.1 LTS online acceptance

On 2026-12-21, [CI run 50868280317](https://github.com/sbezpalov/easy-waf/actions/runs/50868280317)
passed all seven jobs for the push to main at
`ea729dcc72532b498414f09da8cc3a4df6db4796`. Both native architecture jobs
downloaded the CrowdSec packages, tested HAProxy 3.4 and built candidate
offline media. The online guest tests below ran separately.

## Inputs

The installer came from a Git archive of the commit above. Its default
package path downloads the [published v1.7.0 DEB](https://github.com/sbezpalov/easy-waf/releases/tag/v1.7.0).
The package and installer therefore have different build identities.
The following hashes come from the release checksum manifest.

| File | SHA-256 |
|---|---|
| `easy-waf_1.7.0_amd64.deb` | `736ad9c31e4721000ecf238c938c2f713326d426e94546360f4f48c32f897cc1` |
| `easy-waf_1.7.0_arm64.deb` | `5aee981e3cec92fd6a76cfff41d9a18395c43bf0fb97836dff1518167c0adf34` |

## Procedure

1. Start a fresh Ubuntu Server 26.04.1 cloud image with outbound NAT and
   no preinstalled HAProxy. Unpack the source archive without a local DEB.
2. Run `sudo env DEBIAN_FRONTEND=noninteractive bash scripts/install.sh`.
   Require the installer to authenticate the release manifest and verify
   the DEB hash. Record any retry or local package recovery separately.
3. Inspect installed versions with `dpkg-query`. Validate the generated
   configuration with `haproxy -c -f /etc/haproxy/haproxy.cfg`. Check the API,
   host daemon, HAProxy, CrowdSec and SPOA services and run `cscli lapi status`.
4. Request `/health/ready` over management HTTPS using the guest's management
   certificate as the trust anchor. On the disposable guest only, add an
   HTTP-only Home Assistant profile pointing to a loopback fixture. Apply
   the edge configuration and check the expected response body through
   HAProxy using the configured Host header.
5. Rerun `sudo bash scripts/lib/haproxy-34.sh` and compare its selected
   version to the installed HAProxy package.

## Results

The amd64 VMware guest passed all five steps on its first installer run.
It installed Easy WAF 1.7.0, HAProxy `3.4.10-1ppa1~resolute`, CrowdSec 1.8.3,
SPOA 0.4.1 and cosign 2.6.2-1.

The arm64 QEMU guest verified the signed manifest and DEB hash, and installed
Easy WAF 1.7.0, the same HAProxy build and cosign 2.6.2-1. CrowdSec 1.8.3
failed during package configuration. Its unattended setup could not list
service units and the agent reported no enabled data source. A second
online attempt hit the pending post-install script. Supplying both CrowdSec
archives from local media after matching their hashes to the signed APT
index also failed at configuration. The arm64 guest did not reach LAPI,
management HTTPS or routing validation.

## Network and recovery checks

APT downloaded CrowdSec 1.8.3 and its HAProxy SPOA bouncer 0.4.1 for both
architectures in a separate Ubuntu 26.04 container. The arm64 agent needed
retries. A later run failed to refresh the repository index due to a TLS
disconnect. Availability varied during testing.

On fresh overlays of the failed arm64 disk, `systemctl list-unit-files --type=service`
timed out after 25 seconds. Reading the unit files directly with `--root=/`
returned 293 entries in 62 seconds. With `SYSTEMD_BUS_TIMEOUT=120s`, the
normal bus query returned 293 entries in 53 and 64 seconds on separate boots.
With the same per-call timeout, `cscli setup detect` completed in 196 seconds
and detected HAProxy, SSH and PostgreSQL. The installer now sets this default
in `8bc51c6`. These diagnostic boots used the environment setting directly.

The Ubuntu mirrors and CrowdSec Hub became unreachable during recovery.
The installer retry stopped at the index refresh. A separate `dpkg --configure
crowdsec` attempt failed during the Hub update before service detection.

Repeat from a fresh disk with the [updated installer](../DEPLOYMENT.md#online-ubuntu-26041-candidate)
and working outbound access to Ubuntu, Launchpad, GitHub, Packagecloud and
CrowdSec Hub. Require all five steps without local package recovery.

These checks cover candidate provisioning. Repeat them with the final
release installer and matching signed packages before changing the support
matrix. The v1.7.0 offline media still target Ubuntu 24.04.
