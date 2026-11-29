# GEMINI.md — Google Antigravity / Gemini

> Antigravity читает и `AGENTS.md`, и `GEMINI.md`; при конфликте приоритет у `GEMINI.md`.
> **Источник истины по проекту — `AGENTS.md`, прочитай первым.** Здесь — Antigravity/Gemini-специфика.

## Режимы работы агента

### Обычный интерактивный режим
- Работай через план (task/plan): декомпозируй задачу и покажи шаги до исполнения.
- Формируй артефакты (план, список файлов, план отката) до применения; сохраняй в `.antigravity/artifacts/`.

### Автономный режим (`/goal`)
- Запиши краткий план и план отката в `.antigravity/artifacts/` (или артефакт сессии), затем **выполняй задачу автономно до полного прохождения проверок** (правка → верификация → локальный атомарный `git commit` на каждый логический шаг), не останавливаясь на промежуточном подтверждении плана.
- Останавливайся и спрашивай пользователя **только** при выходе на границы Human-in-the-loop: боевой сервер/БД, деструктивные операции над данными/сертификатами, расширение привилегий `easy-waf-hostd`, изменение схемы БД без явного ТЗ, ослабление edge/CSP-политики или неоднозначные продуктовые требования.

## Обязательные правила безопасности и верификации
- Не выполняй shell-команды против боевого сервера/БД.
- Изменения атомарные, с объяснением ЧТО и ПОЧЕМУ.
- При правке Web UI редактируй `internal/webui/src/` и запускай `go generate ./internal/webui` (не правь `internal/webui/dist/index.html` вручную).
- В Windows-песочнице Antigravity запускай локальные проверки напрямую (без MSYS Git Bash / WSL, которые блокируются песочницей):
  - `go vet ./...`
  - `$env:GOLANGCI_LINT_CACHE = "$PWD\.antigravity\artifacts\golangci-lint-cache"; golangci-lint run ./... --timeout=5m`
  - `go test -p 1 -count=1 ./...` (включает `repopolicy_test.go`: SPDX, LF, `VERSION`, отсутствие `.exe`/`.dll`, и `internal/webui` с Node.js)
  - `shellcheck` для изменённых `scripts/**/*.sh` и `packaging/deb/*`
- Полная матрица проверок (включая Docker PostgreSQL, `govulncheck`, HAProxy golden и Linux `waf-dev`) описана в skill `.agents/skills/easy-waf-verify/SKILL.md`.
