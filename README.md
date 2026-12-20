# Easy Home WAF

**English** | [Русский](README.ru.md)

[![CI](https://github.com/sbezpalov/easy-waf/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sbezpalov/easy-waf/actions/workflows/ci.yml)
[![Release](https://github.com/sbezpalov/easy-waf/actions/workflows/release.yml/badge.svg)](https://github.com/sbezpalov/easy-waf/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A self-hosted **WAF and secure reverse proxy appliance** for publishing local
services — Home Assistant, Frigate, Nextcloud, Node-RED, Grafana — through a
single hardened HAProxy edge, managed from a local web UI instead of hand-edited
config files.

It is aimed at the person who has a homelab or a small office behind NAT, wants
two ports open instead of ten, and would rather not become a HAProxy expert to
get certificates, geo-filtering and bot blocking right.

## What it does

- **One edge for everything.** Each application gets a hostname, a backend and a
  security profile; HAProxy configuration is generated, validated with
  `haproxy -c` and reloaded — never hand-edited.
- **Per-application security layers**, switchable per host: rate limiting, basic
  WAF rules (SQLi/XSS/traversal), CrowdSec via SPOE, IP allow/block lists with
  external feeds, GeoIP country filtering, bot/User-Agent blocking, method and
  path restrictions, LAN-only paths. Presets range from *full protection* to
  *reverse-proxy-only*.
- **Policy testing.** Use Monitor only to review detections in Events before
  enforcing a policy. Enable URI normalization per application.
- **Certificates without ceremony.** ACME HTTP-01 and DNS-01 (Cloudflare, CloudNS,
  Route53, webhook), automatic renewal, TLS verification for HTTPS backends.
- **Host management from the same UI:** network and nftables with a **timed
  rollback**, so a bad firewall rule reverts itself instead of locking you out;
  system updates with a live log; services, journal, local accounts.
- **Operational safety:** every apply is a revision you can roll back to,
  privileged actions are audited, `easy-waf-admin doctor` diagnoses the appliance,
  and backup/restore covers database, state and configuration.

## Security posture

This is an appliance that terminates TLS at the edge of a network, so the design
assumes parts of it will be attacked and that one of them will eventually lose:

- `easy-waf-api` runs unprivileged (`NoNewPrivileges`, `ProtectSystem=strict`).
  Every privileged operation goes through **`easy-waf-hostd`**, a root broker on a
  unix socket that checks its peer with `SO_PEERCRED`, dispatches only allowlisted
  opcodes, and **re-validates every argument itself** — the threat model
  explicitly includes a compromised API.
- **No default password.** The first operator enrolls with a one-time CSPRNG
  secret readable only on the local console.
- Sessions carry a `session_version`: changing the password or signing out revokes
  every token already issued.
- Values that reach the generated configuration are validated **again at render
  time**, because a config-injection bug produces a file `haproxy -c` happily
  accepts.
- Outbound fetches (blocklist feeds, CrowdSec LAPI) re-check the resolved IP at
  dial time — closing DNS rebinding; CrowdSec LAPI refuses redirects, and IPBL
  blocklist fetches re-validate every redirect target (up to 5 redirects).
- Release artifacts are verified against `SHA256SUMS` before anything is unpacked.

The controls and the reasoning behind them: [docs/SECURITY.md](docs/SECURITY.md).
Reporting a vulnerability: [SECURITY.md](SECURITY.md).

## Requirements

- **Ubuntu 24.04 LTS** is the supported platform for the release ISOs.
  Ubuntu Server 26.04.1 LTS with HAProxy 3.4 is the next deployment target. See
  [migration testing](docs/IMPLEMENTATION_STATUS.md#implementation-status-easy-home-waf).
- root on the appliance, systemd, nftables
- PostgreSQL — installed for you by default, or point at an external one
- 2 vCPU / 4 GB RAM recommended for the all-in-one stack; 2 GB is a light-lab minimum. See [docs/VM-REQUIREMENTS.md](docs/VM-REQUIREMENTS.md).

## Install

**Offline installation on Ubuntu 24.04 LTS** — download the amd64 or arm64 ISO, its SHA-256 file and Sigstore bundle from the [latest stable release](https://github.com/sbezpalov/easy-waf/releases/latest). [Verify and mount the ISO](docs/OFFLINE_BUNDLE.md#download-and-verify) on an existing Ubuntu system.

On a fresh Ubuntu 24.04 VM:

```bash
git clone --branch v1.7.0 --depth 1 https://github.com/sbezpalov/easy-waf.git
cd easy-waf
sudo bash scripts/install.sh
```

This installs HAProxy, PostgreSQL, CrowdSec + SPOA bouncer, fail2ban and nftables
rules, installs the `easy-waf` package from the matching GitHub release —
**verified against `SHA256SUMS`**, and it refuses anything that fails
verification — then starts the services.

Then log in. There is no default password:

```bash
sudo easy-waf-admin print-enrollment      # one-time secret, printed locally
```

Open `https://<appliance-ip>:8443`, enroll, add your first application. Full
walkthrough: [docs/QUICKSTART.md](docs/QUICKSTART.md).

If PostgreSQL, nftables and CrowdSec are already set up the way you want, the
package installs on its own. Authenticate `SHA256SUMS.sigstore.json` and the
package digest before calling `apt`; use the shared-verifier recipe in
[Deployment → Upgrades](docs/DEPLOYMENT.md#upgrades). A checksum downloaded
beside the package is not release provenance by itself.

Upgrades are `apt install` of a newer package; your `/etc/easy-waf/easy-waf.env`
is a dpkg conffile, so it is preserved rather than overwritten. Why it is packaged
this way: [ADR 0001](docs/adr/0001-packaging-and-installer.md).

## Documentation

**Start here**

| Doc | What is in it |
|-----|---------------|
| [QUICKSTART](docs/QUICKSTART.md) | Install, first login, first application |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Components, data flow, configuration lifecycle |
| [OPERATIONS](docs/OPERATIONS.md) | Day-2: manual validation, toggles, post-upgrade smoke test |
| [TROUBLESHOOTING](docs/TROUBLESHOOTING.md) | When something does not work |

**Security and protection layers**

| Doc | What is in it |
|-----|---------------|
| [SECURITY](docs/SECURITY.md) | Hardening, privilege model, supply chain, checklist |
| [APPLICATION_SECURITY](docs/APPLICATION_SECURITY.md) · [SECURITY_PROFILES](docs/SECURITY_PROFILES.md) | Per-application layers and presets |
| [Management MCP](docs/MCP.md) | Read-only WAF diagnostics over HTTPS, OAuth approval and revocation |
| [HA-MCP](docs/HA-MCP.md) | Publish a Home Assistant MCP endpoint without the rest of the UI |
| [OpenClaw](docs/OPENCLAW.md) | Publish the Gateway Control UI over HTTPS with WebSocket support |
| [CROWDSEC](docs/CROWDSEC.md) · [FAIL2BAN](docs/FAIL2BAN.md) | Behavioural blocking |
| [IPBL](docs/IPBL.md) · [GEOIP](docs/GEOIP.md) | IP lists, external feeds, country filtering |

**Certificates, host, operations**

| Doc | What is in it |
|-----|---------------|
| [ACME](docs/ACME.md) · [DNS01](docs/DNS01.md) · [DNS](docs/DNS.md) | Issuance and renewal |
| [API](docs/API.md) | REST API reference: authentication, errors, every endpoint |
| [HOST-API](docs/HOST-API.md) | Network, nftables, updates, accounts |
| [BACKUP_RESTORE](docs/BACKUP_RESTORE.md) · [ADMIN-CLI](docs/ADMIN-CLI.md) | Backups and emergency recovery |
| [MONITORING](docs/MONITORING.md) · [DIAGNOSTICS](docs/DIAGNOSTICS.md) | Metrics and diagnostics |
| [DEPLOYMENT](docs/DEPLOYMENT.md) · [VM-REQUIREMENTS](docs/VM-REQUIREMENTS.md) | Rollout, OVF/OVA, sizing |
| [adr/](docs/adr/) | Architecture decision records |
| [IMPLEMENTATION_STATUS](docs/IMPLEMENTATION_STATUS.md) | Requirements, acceptance criteria and where each one is implemented |
| [ROADMAP](docs/ROADMAP.md) | Planned improvements across 1.7.x–2.0 |

## How it is built

```
cmd/easy-waf-api/     Management API + embedded UI, HAProxy render and apply
cmd/easy-waf-acmed/   ACME worker (Lego)
cmd/easy-waf-hostd/   Root broker: allowlisted privileged host operations
cmd/easy-waf-mcpd/    Loopback-only MCP server daemon for read-only diagnostics
cmd/easy-waf-admin/   CLI: diagnostics, enrollment, emergency access recovery
internal/             store (PostgreSQL), haproxy, api, auth, acme, ipbl, geoip, …
scripts/              install, upgrade, backup/restore, appliance smoke test
packaging/systemd/    Unit files
docs/                 Guides and decision records
```

PostgreSQL is the single source of truth. The API renders HAProxy configuration
from it, validates, applies, and keeps every revision for rollback.

## Contributing

Bug reports, fixes and documentation corrections are welcome — start with
[CONTRIBUTING.md](CONTRIBUTING.md), which explains what is in scope and how to run
the same checks CI runs.

**Never report a security vulnerability in a public issue.** Use
[private reporting](SECURITY.md).

## What this is not

- It is not a hosted WAF and it does not inspect request bodies. The rules look
  at the path, the query and headers.
- It is not a VPN, a mesh, or a way to avoid patching the service behind it.
- It is not a Home Assistant add-on. Publishing Home Assistant, including its
  MCP endpoint, is still an application you configure here and a user you
  configure there.
- It is one appliance. It does not cluster, and it does not replace the
  firewall in front of a datacenter.

A laptop browser talks to one hostname. Before, that meant a port forward and a
hand-written proxy for every service. After, HAProxy on this VM terminates TLS
and routes by hostname, and the panel is the only place that edits that route.

```text
before                         after
phone --> router:8123 --> HA   phone --> router:443 --> Easy Home WAF --> HA
phone --> router:5000 --> NAS  phone --> router:443 --> Easy Home WAF --> NAS
```

## How it compares

No performance numbers: they depend on the hardware and were not measured here.

| | Easy Home WAF | Hand-written HAProxy | Nginx Proxy Manager | Caddy |
|---|---|---|---|---|
| Hostname, TLS, reverse proxy | yes | yes, written by you | yes | yes |
| Ubuntu appliance: nftables rollback, host panel | yes | no | no | no |
| CrowdSec on the proxy | yes, SPOE | you wire it | not built in | a third-party module |
| Per-application security presets | yes | you write the ACLs | access lists | you write the config |
| Reads request bodies | no | only if you add that | no | no |

## Screenshots

Pictures of the panel are not in the repository. They have to be taken on a
running appliance; a generated mock would show a UI this build might not match.
The panel tabs are dashboard, applications, certificates, configuration,
network, security, CrowdSec, Fail2Ban, logs, system, MCP, users, settings, and about.

## Name

The product name is **Easy Home WAF**. The Go module is
`github.com/easy-waf/easy-waf`. The git remote today is
`github.com/sbezpalov/easy-waf`. The module path stays; moving the GitHub
project into an `easy-waf` organization is a maintainer step and is not part of
a code change.

## Status

**Beta.** All 12 [v1.7.0 release assets](https://github.com/sbezpalov/easy-waf/releases/tag/v1.7.0)
passed verification. After the amd64 package upgrade on Ubuntu 26.04.1,
the management panel, MCP and Home Assistant HTTPS and WebSocket checks passed.
The offline ISOs target Ubuntu 24.04. See the [acceptance report](docs/release-evidence/1.7.0-release-acceptance.md)
and [implementation status](docs/IMPLEMENTATION_STATUS.md).

Documented interfaces may change during beta. Breaking changes include an
upgrade note in `CHANGELOG.md`.

**Management listener.** `install.sh` copies `EASY_WAF_LISTEN_HTTPS=0.0.0.0:8443`
(HTTP off). The process accepts connections on every interface so the UI works
on the LAN after DHCP without pinning an address. nftables, installed by the
same script, allows that port only from loopback and RFC1918. It is not a WAN
listener. `install-interactive.sh` defaults to `127.0.0.1:8443` instead; set
that value yourself when you want the same on a non-interactive install.

Before you rely on it:

- **It reduces exposure; it does not replace patching.** The WAF rules read the path,
  the query and headers, not request bodies, so an exploit delivered in a body passes
  them. CrowdSec adds IP reputation and fails open if its bouncer is down. Keep your
  backends updated, and keep anything you cannot patch behind a VPN.
- **Keep console access to the host.** Host management changes the network, the
  firewall, packages and users, and a mistake can lock you out.
- **Watch your certificates.** Failed renewals show on the dashboard, in the
  `easy-waf-acmed` journal and in metrics. Set `notify_webhook_url` if you also
  want one HTTPS POST a day; nothing is emailed unless that URL is a mail bridge.

Read [docs/SECURITY.md](docs/SECURITY.md) before putting it in front of something you
cannot afford to lose, and keep backups (`scripts/backup.sh`).

## License

Created by [Sergey Bezpalov](https://blog.bezpalov.com/) and Easy Home WAF contributors. [Discuss a deployment](https://t.me/m/CKOqP9m5OWMy).

[Apache License 2.0](LICENSE) · [Attribution and third-party notices](NOTICE). When redistributing, include the license, mark modified files and retain applicable notices under section 4. See section 6 for trademark terms.

Builds from `main` after v1.7.0 support `easy-waf-admin --about` for attribution. On v1.7.0, use `easy-waf-admin --version` to check the installed version.
