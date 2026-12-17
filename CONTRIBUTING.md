# Contributing

This repository is an experimental, non-releasable implementation, not a
complete authentication backend. Read [AGENTS.md](AGENTS.md),
[the current planning scope](docs/goal.md) and [SECURITY.md](SECURITY.md).
Implementation programs and frozen planning records require their own
authorization; changing verification does not activate them.

## Verification

Use Go 1.27.2; the module minimum remains Go 1.27.0. An isolated checkout
needs no sibling repositories or coordination goal files for these checks.

`scripts/check.sh` runs the same checks as CI: `go vet`, `go test` with the
`integration` tag, the glippy lint configured in `.glippy.toml`, govulncheck
and gosec, for the root and `postgres` modules. Tool versions are pinned in
`tools/go.mod`, so the Go toolchain is the only prerequisite. Run one step
with `scripts/check.sh test` (or `vet`, `lint`, `vuln`, `gosec`). CI provides
a PostgreSQL service container in `TEST_DATABASE_URL` and also runs
`go vet ./...` on the root module with the committed `go.work`, since the
workspace's postgres module can select different dependency versions than
root module mode. These checks do not establish runtime conformance or
releasable module readiness. No release is authorized by a green check.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Secret scanning runs gitleaks
with `.gitleaks.toml` over new commits on every change and over full history
on the weekly schedule; reviewed false positives go in `.gitleaksignore` as
exact finding fingerprints.

For implementation checks, keep the disposable Go environment above and run
`go test -race . ./postgres` in this repository's checked-in workspace. Native
integration tests additionally require an explicitly selected disposable local
PostgreSQL database via `TEST_DATABASE_URL`; they create/drop their own
isolated per-test databases and fresh audit roles. Never point them at an
existing service or database. Run the affected journey with
`go test -race -tags=integration -run '<selected test>' ./postgres`.
If a run is killed before its cleanup, for example by a `go test -timeout`
panic, its `test_*` databases and the audit roles stay behind, and every later
run fails with SQLSTATE 42710. On that disposable server, drop the leftover
databases first, because they hold objects the roles own, then the roles:

```sh
psql "$TEST_DATABASE_URL" -Atc "SELECT format('DROP DATABASE %I WITH (FORCE);', datname) FROM pg_database WHERE datname LIKE 'test\_%'" | psql "$TEST_DATABASE_URL"
psql "$TEST_DATABASE_URL" -c 'DROP ROLE IF EXISTS audit_reader, audit_retention, audit_writer'
```
The implementation is not a release-qualified platform; full scope, external
public-consumer and interoperability proof remain independently required.
