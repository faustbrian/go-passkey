# Contributing

This repository is an experimental, non-releasable implementation, not a
complete authentication backend. Read [AGENTS.md](AGENTS.md),
[the current planning scope](docs/goal.md) and [SECURITY.md](SECURITY.md).
Implementation programs and frozen planning records require their own
authorization; changing verification does not activate them.

## Verification

Use Go 1.27.2; the module minimum remains Go 1.27.0. An isolated checkout
needs no sibling repositories or coordination goal files for these checks.
Install the public v2.5.1 binary archive for your platform from
[go-library-tools releases](https://github.com/faustbrian/go-library-tools/releases/tag/v2.5.1).
Verify `checksums.txt` against the digest in `.golib.yaml`, then verify the
archive against that checksum set. Put the extracted binary on `PATH` or
select its path through `GOLIB`; do not build Tools from source. CI uses the
immutable published setup action to install and attest this release.

Run one bounded disposable-cache session:

```bash
(
  set -eu
  planning_cache="$(mktemp -d)"
  trap 'chmod -R u+w "$planning_cache"; find "$planning_cache" -depth -delete' EXIT
  mkdir "$planning_cache/build" "$planning_cache/modules" "$planning_cache/tmp"
  export GOCACHE="$planning_cache/build"
  export GOMODCACHE="$planning_cache/modules"
  export GOTMPDIR="$planning_cache/tmp"
  make check
)
```

`make check`, `make ci` and `make fast-check` run six ordered commands:
configuration, repository, cohesion, offline specification, local links and
unconditional full secret checking. Whole-tree/history checks cover local
dirty and untracked work; a changed-range scan must not replace them locally.
`make planning-check` omits secrets only to let CI add its separately validated
scan; it is not a complete verification claim.

Ordinary PR/push CI requires the exact event base commit, present in Git and
an ancestor of HEAD. No missing-range fallback exists. Changed-content secrets
run on every change, including documentation, with a fatal forty-second
deadline and five-second termination grace. They cover committed additions
and current contents of changed paths, not an arbitrary dirty workspace.
Every Required run then executes `golib check --local --module .` for the root
module's declared test gate and runs `go vet ./...` on the root module with
`GOWORK=off` and with the committed `go.work`, since the workspace's postgres
module can select different dependency versions than root module mode.
Required is the sole job, capped at five minutes for ordinary events; failures,
timeouts and cancellations cannot be converted into success. Public tooling,
scanner caches and temporary resources are task-owned and cleaned on failure.

Select broader planning checks explicitly:

```bash
make check-full
make specification-check-online
make secrets-check
```

Scheduled/manual Required retains online authority refresh and whole-tree/history
secrets with the existing twenty-minute outer cap. These commands preserve
planning acceptance only. They do not run experimental Go implementation tests
or establish runtime conformance, complete mutation qualification or releasable
module readiness. No release is authorized by a green planning check.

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
