# Product Roadmap

This roadmap tracks planned product milestones for **Easy Home WAF** beyond the published **1.6.1** appliance baseline. Implemented capabilities and acceptance evidence are tracked separately in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Tier 1 — High-ROI Quick Wins (1.7.x)

- **Per-application WAF monitor-only mode & opt-in URI normalization:** Allow operators to observe WAF, GeoIP, path, body, and CrowdSec matches in HAProxy logs without blocking live traffic, and opt into `http-request normalize-uri` plus URL-decoded ACL matching per application.
- **Richer Prometheus metrics & Grafana dashboard:** Export HAProxy frontend denied request totals, per-backend HTTP status counters (`2xx`/`4xx`/`5xx`), and backend response latency (`ms`), with matching panels in [`configs/grafana/easy-waf-dashboard.json`](../configs/grafana/easy-waf-dashboard.json).
- **Unified operational alert envelope & homelab channels:** Extend certificate attention webhooks additively with the unified `Event` fields (`host`, `time`, `severity`, `title`, `text`) while preserving `certificates`, and add native **ntfy** and **Discord** notification channels.
- **Web UI maintainability completion:** Finish splitting the remaining monolithic JS files (`totp.js`, `geoip-settings.js`) into responsibility-owned modules under `internal/webui/src/scripts/` and adopt dev-time type checking (`tsc --checkJs --noEmit`).
- **Acceptance & docs refresh:** Complete DNS-01 acceptance (`AC-03`), add real appliance screenshots to [README.md](../README.md), and archive older candidate run logs out of [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Tier 2 — Adoption, Automation & Edge Ergonomics (1.7–1.8)

- **Edge-only Docker container image:** Ship an unprivileged container image running `easy-waf-api`, `easy-waf-acmed`, and HAProxy without `easy-waf-hostd`, as designed in [ADR 0003](adr/0003-docker-edge-only.md) (Option C).
- **Scoped, revocable API tokens & OpenAPI 3.1 specification:** Introduce DB-managed, permission-scoped automation tokens for IaC/CI workflows without weakening browser step-up auth, backed by a machine-readable OpenAPI 3.1 contract.
- **Day-0 guided setup wizard & declarative config export/import:** Add a first-run onboarding flow after console enrollment and a config-only JSON/YAML export/dry-run import (excluding private keys) for GitOps and clean appliance rebuilds.
- **Modern edge primitives:** Add client mTLS verification, per-application custom response headers, and gRPC (`proto h2`) / response compression toggles.
- **Day-2 operator UX:** Provide UI-triggered encrypted backup download / offsite push (S3 / WebDAV) and guided Netplan/nftables form editors alongside the advanced raw editor.

## Tier 3 — SME Readiness & Next-Gen WAF (2.0)

- **Optional Coraza + OWASP CRS SPOE sidecar:** Per-application opt-in body inspection with a detection-only default, bounded body buffering, and rule-ID attribution in Events, as outlined in [ADR 0006](adr/0006-coraza-crs.md) (Option C).
- **Phishing-resistant auth & supply-chain SBOMs:** Add WebAuthn/Passkeys for login and step-up confirmation, evaluate `HttpOnly` cookie sessions, and publish CycloneDX/SPDX SBOMs in release workflows.
- **Turnkey off-box log forwarding & SME lifecycle:** Add guided syslog/OTLP log shipping, a tested Ubuntu 24.04 → 26.04.1 cross-release upgrade path, and an active-passive HA blueprint (`keepalived` VRRP + replicated PostgreSQL).
