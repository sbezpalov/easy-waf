# Contributing to Easy Home WAF

Thank you for looking at this. The project is small and opinionated, so this
document is mostly about what will save you a wasted evening.

**Security problems do not go here.** See [SECURITY.md](SECURITY.md) for private
reporting. Participation is covered by the
[Code of Conduct](CODE_OF_CONDUCT.md).

## What this project is (and is not)

Easy Home WAF is an **appliance**. The published 1.6.1 release targets
**Ubuntu 24.04 LTS**. The next deployment target is
[Ubuntu Server 26.04.1 LTS with HAProxy 3.4](docs/IMPLEMENTATION_STATUS.md).
The appliance manages HAProxy, nftables and its own PostgreSQL schema on the
host. Contributions that add portability to other distributions, or that make a
component optional "just in case", will usually be declined — every supported
combination is a combination that has to keep working on a box protecting
somebody's home network.

Things that are very welcome:

- bug fixes with a test that fails before and passes after;
- security hardening, especially around `easy-waf-hostd` and generated HAProxy config;
- documentation that corrects something wrong or unclear;
- new per-application security controls that fit the existing profile model.

Worth opening an issue **before** writing code:

- new dependencies (the binary set is deliberately small);
- anything that changes the database schema;
- new privileged operations in the broker — each one widens the root attack surface
  and needs a design discussion first;
- UI features (the UI is embedded without an npm/bundler step; edit sources under
  `internal/webui/src/` and regenerate `internal/webui/dist/index.html` with
  `go generate ./internal/webui`).

## Documentation and translations

`docs/` is written in **English**, and English is canonical: when a translation
and the English text disagree, the English one is right. Several documents also
exist in Russian — `README.ru.md` in the root plus `QUICKSTART.ru.md`,
`SECURITY.ru.md`, `TROUBLESHOOTING.ru.md`, `API.ru.md`, `ACCEPTANCE.ru.md`, and
`HA-MCP.ru.md` under `docs/` — including the operational guides and API
reference.

If you change one of those documents, either update the Russian file in the same pull
request or say in the PR that it now lags. A translation that quietly drifts is
worse than none, particularly in `SECURITY.ru.md`, where the difference between
"is rejected" and "is currently not checked" is the whole point of the sentence.
Each translated file carries the version it was translated from in its header
line; bump it when you refresh the text.

Translations of the other documents are welcome, but each one is a maintenance
commitment — open an issue first.

## Development setup

You need Go (version in [`go.mod`](go.mod)), `make`, and a PostgreSQL for anything
touching the store.

```bash
git clone https://github.com/sbezpalov/easy-waf.git
cd easy-waf
make dev-up                   # dev PostgreSQL only; prints DATABASE_URL
export DATABASE_URL='postgres://easywaf:easywaf@127.0.0.1:5432/easywaf?sslmode=disable'
make build
./dist/easy-waf-api -state-dir ./data -listen-http 127.0.0.1:8000 -listen-https 127.0.0.1:8443
```

`make dev-up` is `docker compose up -d --wait` against the Compose file in this
repository. It needs Docker, not a machine-specific checkout or a GitHub
organization. The Go version is the `go` line in [`go.mod`](go.mod).

`make test` skips every test that needs PostgreSQL when `DATABASE_URL` is
unset. `make test-integration` runs those packages against `DATABASE_URL`, or
starts the Compose database first when the variable is empty. That is the
same database CI uses for the race job, without the race detector.

Print the one-time enrollment secret to log in — there is no default password:

```bash
./dist/easy-waf-admin print-enrollment -state-dir ./data
```

**Linux only.** Development on Windows works through WSL or Git Bash, but shell
scripts must keep **LF** endings (`.gitattributes` enforces `scripts/**/*.sh text eol=lf`;
bash on Linux fails on CRLF with `$'\r': command not found`). Never commit `.exe`
or `.dll` artifacts — `scripts/check-linux-artifacts.sh` fails the build if you do.

## Before you open a pull request

Run what CI runs:

```bash
make ci     # go vet + golangci-lint + go test ./... + make verify
make vuln   # govulncheck: CI fails on a reachable vulnerability
```

With Node.js on `PATH`, `go test ./internal/webui` also executes the embedded
rollback countdown with a controlled clock and DOM. That behavioral test skips
on Go-only development machines; CI already installs Node.js. It needs no npm
packages and adds no appliance runtime dependency.

CI additionally runs, and you should too if you touch the relevant area:

```bash
go test -race ./...                                    # concurrency
go test ./internal/haproxy/... -tags=integration \
  -run TestGoldenConfigsPassHaproxyCheck               # needs haproxy in PATH
```

If you change generated HAProxy rules, CrowdSec or the body policy, also run
`make test-body-policy-e2e` and `bash scripts/test-crowdsec-e2e.sh` (Docker). They
run nightly in [`e2e.yml`](.github/workflows/e2e.yml), not on every push.

`golangci-lint` is pinned (see `GOLANGCI_LINT_VER` in the [Makefile](Makefile));
please use that version, since newer ones surface different findings and turn the
pipeline red for reasons unrelated to your change.

If you changed HAProxy rendering, regenerate the golden fixtures and **read the
diff** — it is the review's main evidence that the change does what you meant:

```bash
make golden-update
git diff internal/haproxy/testdata/golden
```

**Migrations.** Add `internal/store/migrations/NNN_name.sql` with the next
number; it is embedded and applied once, in a transaction, and recorded in
`schema_migrations`. Never edit a shipped migration — appliances that already
ran it will not run it again. Keep new files repeat-safe anyway (`IF NOT EXISTS`,
guarded backfills): a store upgraded from a release before `schema_migrations`
replays every file once when it adopts the table.

For a change that only a real appliance can prove (migrations, systemd units,
reload behaviour), say so in the PR and, if you can, run
`sudo bash scripts/smoke-appliance.sh` on a test VM and paste the summary.

## Code expectations

- **Comments explain why, not what.** The codebase deliberately records the reason
  a check exists — what attack it stops, what broke without it. Keep that up; a
  comment restating the code will be asked to go.
- **Fail closed.** When a check cannot be performed (a file unreadable, an account
  unresolvable), refuse rather than continue. There are several places where the
  opposite was a bug.
- **Validate on the privileged side.** A check in the API is advisory: the broker
  re-validates everything it is given, because the threat model includes a
  compromised API.
- Errors get context (`fmt.Errorf("...: %w", err)`); no silent `_ =` on anything
  whose failure changes behaviour.
- **Every new `.go` file starts with the licence header** — these two lines, before
  the `package` clause, on source and test files alike:

  ```go
  // Copyright 2026 Sergey Bezpalov
  // SPDX-License-Identifier: Apache-2.0
  ```

  `repopolicy_test.go` (`TestRepoPolicyGoSPDXHeaders`) enforces this in `go test ./...`
  and CI; `git grep -L 'SPDX-License-Identifier' -- '*.go'` also lists any file
  that is missing it.
- Shell scripts: `set -euo pipefail`, shellcheck-clean, no secrets in `argv`
  (command lines are world-readable — use `curl --config -` or a file).

## Commit messages and pull requests

Conventional-commit prefixes are used (`feat:`, `fix:`, `docs:`, `refactor:`,
`chore:`, with an optional scope like `fix(security):`). The subject says what
changed; the body says **why it mattered** — for a security fix, what an attacker
could do before it.

One logical change per pull request. A refactor bundled with a behaviour change
makes review much harder, and this project reviews security-relevant code closely.

Update [`CHANGELOG.md`](CHANGELOG.md) under `## [Unreleased]` for anything a user
or operator would notice.

## Dependencies

There is **no Dependabot** on this repository, deliberately: a single maintainer
reviewing a stream of bot branches is worse than a periodic pass, and every
dependency bump here lands as an ordinary reviewed commit with the rest of the
change history. Go modules and GitHub Actions are updated by hand — actions are
pinned to commit SHAs, with the major version in a comment (`actions/checkout@<sha> # v7`),
in all three workflows, so a bump is a find-and-replace across `.github/workflows/`.

If you send a dependency update, say in the PR **why** — a fix you need, a
security advisory, or a scheduled refresh — and keep it separate from behaviour
changes.

## Releases

Use [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for public releases.
Backwards-compatible fixes, including security and UI fixes, increment PATCH.
Backwards-compatible features increment MINOR. Breaking changes to public
interfaces increment MAJOR. Keep each published release tag and its artifacts
immutable. Publish subsequent fixes under a new version.

Maintainers only: bump [`VERSION`](VERSION), close the `[Unreleased]` section as
`## [X.Y.Z] - YYYY-MM-DD`, align the version markers in `docs/`, tag `vX.Y.Z`.
Pushing the tag triggers [`release.yml`](.github/workflows/release.yml), which
builds the `.deb` and the tarball, publishes `SHA256SUMS` with its cosign signature, marks a
`-rc` tag as a pre-release, and takes the release notes from the
matching CHANGELOG section — a missing section fails the build on purpose.

Every distributed build must identify the full Git SHA of its clean source
checkout. Untagged builds can share a SemVer and DEB version. Track their
provenance separately and compare Git ancestry and CI for the exact revision.
For installed builds, verify the running binary against the recorded revision
or the verified package. A release check also reports a newer green build on
`main` when the appliance is tracking such builds, even when the package
version is equal. Installing an untagged build requires operator approval.

Before offering automatic package updates from an untagged channel, assign its
packages an increasing Debian version distinct from the stable release. For
example, when the next release is 1.6.2, order candidates as
`1.6.2~main.42.gabcdef0`, `1.6.2~main.43.g1234567`, then `1.6.2`. Use a
monotonic channel build number and the abbreviated source SHA. Verify upgrades
and the transition to the final release with `dpkg --compare-versions`.

## License

By contributing you agree that your work is licensed under
[Apache-2.0](LICENSE), like the rest of the project.
