# AGENTS.md — easy-waf

> **Источник истины для всех AI-инструментов и людей в этом репозитории.**
> Файл читают нативно Cursor, Google Antigravity/Gemini и другие AGENTS-совместимые
> инструменты. Тонкие редиректы (`.cursorrules`, `CLAUDE.md`, `GEMINI.md`,
> `PERPLEXITY.md`) дополняют, но не отменяют эти правила. **Прочитай целиком перед работой.**

## Language
- **Default:** English — chat replies, UI strings, commit/PR text, and new docs.
- **Alternative:** Russian when the user explicitly asks for it (see `.cursor/rules/020-language.mdc`).

## 1. Проект
**Easy Home WAF** — self-hosted appliance: защищённый reverse proxy / домашний WAF
для публикации локальных сервисов (Home Assistant, Frigate, Nextcloud, Wirenboard и т.п.)
через единый HAProxy-edge. Даёт автоматические TLS-сертификаты (ACME), защиту от атак
(CrowdSec через SPOE, Fail2Ban, IP-блоклисты, GeoIP) и локальную веб-панель управления.
Пользователи — владельцы домашних/SME-серверов, публикующие сервисы наружу без ручной
настройки HAProxy. Ценность — «plug-and-play» edge-безопасность на одной VM.

## 2. Стек
- **Язык:** Go (модуль `github.com/easy-waf/easy-waf`, go 1.27, `CGO_ENABLED=0`).
- **HTTP/API:** chi (`go-chi/chi/v5`), JWT (`golang-jwt/jwt/v5`), embedded static UI (`internal/webui/dist`).
- **БД:** PostgreSQL (драйвер `jackc/pgx/v5`) — единый source of truth; SQL-миграции в `internal/store/migrations`.
- **ACME/TLS:** Lego (`go-acme/lego/v4`) — HTTP-01 и DNS-01 (Cloudflare, CloudNS, Route53, webhook).
- **GeoIP:** MaxMind MMDB (`oschwald/maxminddb-golang`, `maxmind/mmdbwriter`).
- **Метрики:** Prometheus (`prometheus/client_golang`), дашборд Grafana в `configs/grafana`.
- **Edge/инфра:** HAProxy 2.8 LTS на Ubuntu 24.04, HAProxy 3.4 LTS на целевой Ubuntu 26.04.1, CrowdSec + SPOA, Fail2Ban, nftables, systemd, netplan.
- **Платформа:** опубликованный релиз 1.6.1 рассчитан на **Ubuntu 24.04 LTS**. Разработка часто на Windows 11 / WSL.
- **Сборка/CI:** Makefile (`make ci` = lint + test + verify), GitHub Actions (`ci.yml`, `e2e.yml` — ночной контейнерный прогон, `release.yml`), golangci-lint, Docker Compose (только dev-PostgreSQL).

## 3. Структура
| Каталог | Назначение |
|---|---|
| `cmd/easy-waf-api/` | Management REST API + встроенная UI, рендер/apply HAProxy |
| `cmd/easy-waf-acmed/` | ACME-воркер (Lego): выпуск и обновление сертификатов |
| `cmd/easy-wafd/` | Legacy-энтрипойнт → тот же код, что `easy-waf-api`. **В `.deb` не входит** — второй включаемый экземпляр control plane на одном state-каталоге не нужен |
| `cmd/easy-waf-admin/` | Emergency CLI: сброс доступа к панели, factory reset, apply edge |
| `cmd/easy-waf-hostd/` | Host-management daemon (network, nftables, apt) |
| `cmd/easy-waf-mcpd/` | MCP server daemon for operator tooling |
| `internal/` | store (PostgreSQL), haproxy, acme, api, ipbl, admin, webui и др. |
| `internal/store/migrations/` | SQL-схема БД |
| `internal/webui/src/` & `dist/` | Исходники UI (`src/`) и сгенерированная статика (`dist/index.html`, обновлять через `go generate ./internal/webui`; см. `docs/WEBUI_MAINTAINABILITY.md`) |
| `configs/` | Дефолты и примеры (haproxy, dns-*.env, grafana) |
| `scripts/` | install, install-interactive, upgrade, backup/restore, check-linux-artifacts |
| `packaging/` | `.deb` (nfpm) и maintainer-скрипты, systemd-юниты (api, acmed, hostd), правило polkit, OVF |
| `docs/` | Архитектура, security, ACME/DNS, CrowdSec, Fail2Ban, IPBL, GeoIP и др. |
| `examples/` | Примеры определений приложений (Home Assistant, Wirenboard) |
| `docker-compose.yml` | Только dev-PostgreSQL |

## 4. Статус / текущий приоритет
- **Версия:** `1.6.1` (файл `VERSION` задаёт номер релиза и документов; релизы — по тегу `v*` через `release.yml`).
- **Architecture C:** PostgreSQL is the application source of truth; `easy-waf-api` (API/UI/render/apply), `easy-waf-acmed` (ACME), `easy-waf-hostd` (root broker), and internal `easy-waf-apt.service` (same hostd binary, root-only APT execution outside the broker cgroup). See `docs/adr/0008-apt-execution-service.md`.
- Следующая целевая платформа — **Ubuntu Server 26.04.1 LTS** с HAProxy 3.4 LTS. Прогоны миграции и статус платформы описаны в `docs/IMPLEMENTATION_STATUS.md`.
- Статус реализации требований и критериев приёмки AC-01 … AC-10 — `docs/IMPLEMENTATION_STATUS.md`.

### Версии релизов и сборок

- Каждый распространяемый пакет привязан к полному Git SHA чистого checkout. Для
  сравнения сборок проверяй Git SHA из метаданных работающего бинарника или сверяй
  его SHA-256 с проверенным пакетом известной ревизии. Равенство `VERSION` или
  версии DEB не означает, что установлена текущая сборка. Порядок коммитов
  проверяй по истории Git и CI.
- Для нового стабильного релиза увеличивай SemVer по характеру изменений. Совместимые
  исправления, включая security и GUI, требуют PATCH; совместимые новые возможности —
  MINOR; несовместимые изменения публичного контракта — MAJOR. Номер, тег и артефакты
  опубликованного релиза сохраняй неизменными. Процедура в `CONTRIBUTING.md#releases`.
- Пакеты из `main` с тем же `VERSION` проверяй как отдельные сборки. Указывай их
  Git SHA и результат CI точного коммита. Перед автоматической доставкой таких
  пакетов введи отдельный канал с возрастающей версией DEB. Проверка стабильных
  релизов сообщает о более свежей зелёной сборке `main`, а установка этой сборки
  требует отдельного согласования оператора.

## 5. Как вносить изменения (агент)
- Работай через план: в интерактивном режиме декомпозируй задачу и покажи шаги ДО исполнения; в автономном режиме (`/goal`) сохрани план и план отката в артефакт и иди до зелёных проверок без промежуточных остановок (см. `GEMINI.md`).
- Human-in-the-loop: для необратимых операций, правок прод-данных, расширения root-операций `easy-waf-hostd` и ослабления security/CSP-политик — остановись и спроси.
- Формируй артефакты (план, список изменённых файлов, план отката) до применения.
- Изменения атомарные; объясняй ЧТО и ПОЧЕМУ.
- Новый код — с тестами; задача не «done» при падающих тестах/линте.
- После проверки автоматически коммить готовые изменения задачи локально, без отдельного подтверждения. Включай в коммит только изменения этой задачи.
- Отправку коммитов в удалённый репозиторий (`git push`) выполняет пользователь.
- **Каждый новый `.go`-файл (включая тесты) начинается с лицензионного заголовка** — две строки перед `package`:
  ```go
  // Copyright 2026 Sergey Bezpalov
  // SPDX-License-Identifier: Apache-2.0
  ```
  Проверяется автоматически в `repopolicy_test.go` (через `go test ./...`) и вручную через `git grep -L 'SPDX-License-Identifier' -- '*.go'`.

## 6. Безопасность (NEVER)
- Прод (appliance-VM) не редактируется напрямую: доставка через git → сборка (`make build`) → установка или обновление скриптами на проверенной версии Ubuntu.
- Секреты (пароли, ключи, токены, ACME-креды, DNS-провайдеры, `*.env`, локальные конфиги) — не коммитить и не выводить; в репозитории только `*.example` (см. `configs/**/*.example`).
- Деструктивные операции над боевой БД (PostgreSQL) / сертификатами / edge-конфигом HAProxy — только с явным подтверждением и прогоном на копии; помни, что БД — единый source of truth.
- **NEVER** коммитить Windows-бинарники: не добавляй `dist/*.exe` / `dist/*.dll` (проверяет `scripts/check-linux-artifacts.sh`).
- **NEVER** ломать line endings: `scripts/**/*.sh` — только **Unix (LF)** (CRLF валит bash на Linux; см. `.gitattributes`).
- Не ослабляй edge-политику без причины: nftables (edge 80/443, management 8000/8443 только из RFC1918), CrowdSec/SPOE, Fail2Ban; первичная учётка панели создаётся через одноразовый enrollment secret (не `admin/admin`).
- Не коммить артефакты из `.gitignore`; при отсутствии `bash`/`go` в среде — явно сообщи, а не обходи проверки.

## 7. Definition of Done
- [ ] Готовые изменения задачи закоммичены локально, секреты не попали в код или коммит.
- [ ] Тесты/линт зелёные; при необходимости проверено на staging.
- [ ] Diff отревьюен, есть план отката.
- [ ] Новые `.go`-файлы несут SPDX-заголовок (`git grep -L 'SPDX-License-Identifier' -- '*.go'` пуст).

## Раскладка инструментов
Артефакты — в `.ai/artifacts/` (кросс) и `.<инструмент>/artifacts/`. Детали — `.ai/README.md`.

<!-- Инициализировано init-ai-tooling.sh v2 (2026-07-05). -->
