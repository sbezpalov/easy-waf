---
name: easy-waf-verify
description: >-
  Verification runbook for easy-waf across Windows Antigravity sandboxes,
  WebUI generation, HAProxy golden fixtures, PostgreSQL integration tests,
  and Linux dev hosts. Use before finishing any edit or autonomous /goal run.
---

# easy-waf Verification Runbook

Run the appropriate gates from the repository root (`w:/public/easy-waf` or `~/easy-waf`) before declaring any task done or committing.

## 1. Windows Sandbox Gate (Fast, Offline, Zero Approval Prompts)

On Windows inside Antigravity's terminal sandbox, MSYS Git Bash and WSL are blocked by the OS sandbox. Run native tools directly instead:

```powershell
go vet ./...
$env:GOLANGCI_LINT_CACHE = "$PWD\.antigravity\artifacts\golangci-lint-cache"
golangci-lint run ./... --timeout=5m
go test -p 1 -count=1 ./...
```

`go test -p 1 -count=1 ./...` automatically runs:
- `repopolicy_test.go` (no tracked/`dist/` `.exe`/`.dll`, LF-only shell/deb/workflow/golden files, Apache-2.0 SPDX headers on all `.go` files, `VERSION` doc sync).
- `internal/webui` and `internal/webui/generator` (Node.js DOM tests, CSP hash checks, and byte-identity between `internal/webui/src/` and `internal/webui/dist/index.html`).
- `internal/haproxy` golden render tests.

When shell scripts or Debian maintainer scripts changed:

```powershell
shellcheck packaging/deb/preinst packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm
shellcheck -x -P SCRIPTDIR scripts/<changed-script>.sh
```

When GitHub Actions workflows changed:

```powershell
actionlint
```

When Python scripts changed:

```powershell
ruff check scripts/
```

## 2. Targeted Regeneration Workflows

- **Web UI changes:** Edit files under `internal/webui/src/`, never `internal/webui/dist/index.html` directly, then run:
  ```powershell
  go generate ./internal/webui/...
  go test -count=1 ./internal/webui/...
  ```
- **HAProxy render changes:** Regenerate and review golden diffs:
  ```powershell
  $env:UPDATE_GOLDEN = "1"; go test ./internal/haproxy/... -run Golden -count=1; Remove-Item Env:UPDATE_GOLDEN
  git diff internal/haproxy/testdata/golden
  ```

## 3. Unsandboxed / Networked / Linux Host Gates (When Needed)

- **Vulnerability scan** (needs network for Go vuln DB unless `-db` is local):
  ```powershell
  govulncheck ./...
  ```
- **PostgreSQL integration tests** (needs Docker Desktop pipe outside sandbox or disposable `DATABASE_URL`):
  ```powershell
  docker compose up -d --wait
  $env:DATABASE_URL = "postgres://easywaf:easywaf@127.0.0.1:5432/easywaf?sslmode=disable"
  go test -p 1 -count=1 ./internal/api/ ./internal/auth/ ./internal/store/ ./internal/engine/ ./cmd/easy-waf-acmed/ ./internal/admin/
  ```
- **Linux reference checks (`waf-dev` per `docs/DEV_HOST.md`)** for HAProxy `-c`, systemd, nftables, or full `make ci`:
  ```bash
  ssh waf-dev 'cd ~/easy-waf && git pull && make ci'
  ssh waf-dev 'cd ~/easy-waf && go test ./internal/haproxy/... -tags=integration -run TestGoldenConfigsPassHaproxyCheck -count=1'
  ```

## 4. Pre-Commit Checklist

- [ ] No secrets, `.env`, or personal SSH/host configs in `git diff`.
- [ ] All modified/new `.go` files have the Apache-2.0 SPDX header and pass `gofmt -l`.
- [ ] `git status` shows only files belonging to the current task.
- [ ] Commit locally with a conventional commit message; leave `git push` to the user.
