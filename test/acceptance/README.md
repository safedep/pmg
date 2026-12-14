# PMG Acceptance Suite

The suite runs the real `pmg` binary through user-facing commands and checks that PMG keeps its
promises. It runs against production: a live malysis backend and real package registries. It is not
hermetic.

The suite runs three ways: on manual dispatch, on a nightly schedule, and as an advisory check on
pull requests that change code. The pull-request check does not block a merge. Keep it out of the
required checks, so a stale fixture or a backend outage never blocks an unrelated pull request.
The main job runs every category on Linux, macOS and Windows. The sandbox scripts run there under
Landlock on Linux and under Seatbelt on macOS. PMG has no sandbox on Windows, so the harness skips
the `sandbox` category there. A second job runs the `sandbox` category under Bubblewrap on Linux,
with `PMG_SANDBOX_DRIVER` forwarded to the scripts. A third job runs the `truststore` category on
Linux and Windows. Run it by hand on macOS, as the truststore section below shows.

The harness gives every script the home `$WORK/home`. On Windows it also sets `USERPROFILE`,
`APPDATA` and `LOCALAPPDATA` into that home. A script that cannot hold on an OS skips there with
a reason, as in `[windows] skip 'pmg proxy start --daemon is not supported on Windows'`. A
guarantee that should hold on an OS and fails there is a bug. File it, and do not skip the script.

`test/proxye2e` stays separate. `proxye2e` runs in process and owns proxy-flow correctness. This
suite owns the real-binary guarantees. The two do not overlap.

## Files

```
test/acceptance/
  catalog.yaml          # guarantee inventory: id, category, tier, guarantee, labels
  catalog.go            # catalog schema, loader, id derivation, selector
  integrity_test.go     # TestCatalogIntegrity — guards catalog/script drift (runs in normal CI)
  acceptance_test.go    # TestAcceptance — real-binary harness (//go:build acceptance)
  report/               # joins JUnit results with the catalog into a Markdown report
  scripts/
    <category>/<capability>/<name>.txtar
```

## Feature id

A script's feature id is its path under `scripts/`, without `.txtar`, with `/` kept:

```
scripts/npm/guard/malware-block.txtar   ->   npm/guard/malware-block
```

A hyphen inside a segment stays literal. The subtest name, `TestCatalogIntegrity`, and the report
all use this rule to agree on identity. Put every script at least two levels deep:
`<category>/.../<name>.txtar`.

## Add a case

1. Add a script at `scripts/<category>/.../<name>.txtar`.
2. Add a row to `catalog.yaml`:

   ```yaml
   - id: <category>/.../<name>
     title: "short title"
     category: <category>
     tier: P0                 # P0 | P1 | P2
     guarantee: "what must hold"
     labels: [malware, block] # optional
   ```

That is the whole change: one script, one catalog row. No scaffolding, no per-case Go code.

`TestCatalogIntegrity` runs under normal `go test ./...`. It fails when a script has no catalog row,
so a typo cannot become a guarantee. A catalog row with no script is a gap: the report shows it, and
it never fails the build.

## Write a script

Scripts are [`testscript`](https://pkg.go.dev/github.com/rogpeppe/go-internal/testscript) txtar
files. The harness puts `pmg` on `$PATH`, so `exec pmg ...` runs the built binary.

`testscript` sets `HOME=/no-home`, which is not writable. Set a writable `HOME` first in any script
that runs a package manager or `pmg setup install`:

```
env HOME=$WORK/home
mkdir $WORK/home
```

The suite hits production, so assert stable, coarse guarantees only: a known-malicious package is
blocked, a clean install succeeds, shims are created. Do not assert a value that the live service
returns by chance, such as a specific suspicious verdict or a cooldown window. That belongs in
`test/proxye2e`.

### Malware-block cases

Do not use `--dry-run`. It skips analysis and always exits zero, so it cannot prove a block. A
non-zero exit alone is also weak, because a package manager can fail for other reasons. Assert PMG's
block line on stdout and the missing package:

```
! exec pmg npm --no-cache --prefer-online install safedep-test-pkg@0.1.3
stdout 'Malicious package blocked'
! exists node_modules/safedep-test-pkg
```

Keep the known-malicious fixture malicious, or the test means nothing. SafeDep flags
`safedep-test-pkg` on both registries: use `safedep-test-pkg@0.1.3` on npm and `safedep-test-pkg==0.0.4`
on PyPI.

### GitHub API cases

When `GITHUB_TOKEN` is set, the harness writes `Authorization: Bearer <token>` to a file in the work
directory of each `proxy` script and names the file in `GITHUB_AUTH_HEADER_FILE`. A script that
calls the GitHub API sends it with `curl -H @"$GITHUB_AUTH_HEADER_FILE"`, so the call does not count
against the limit of 60 calls per hour for each IP address. The token itself stays out of the
script env, because testscript logs that env for a skipped or failed script, and the log goes into
the uploaded test report. The workflow sets the job's read-only token. A local run works without
it.

### GitHub API cases

A case that calls the GitHub API without a token guards on the `github-quota` condition. GitHub
allows 60 such requests each hour from one address, and a shared CI runner address can spend them
on other jobs. The condition asks `api.github.com/rate_limit`, which does not count against the
quota. It is false when no request is left. A failed probe fails the script.

```
[!github-quota] skip 'the anonymous GitHub API quota of this address is spent'
```

### User cloud file cases

A managed source, such as `/etc/safedep/cloud.yml`, makes dry ignore the SafeDep user cloud file.
A case that needs pmg to read the user cloud file guards on the `managed-endpoint` condition. It is
true when a managed source exists on the host. The harness does not remove a system file.

```
[managed-endpoint] skip 'a managed source such as /etc/safedep/cloud.yml makes dry ignore the user cloud file'
```

### Cloud-mode cases

A case that needs SafeDep Cloud credentials guards on the `cloud` condition and skips when no
credentials are present (a fork, a local run):

```
[!cloud] skip 'no cloud credentials'
```

Credentials reach only the `cloud` category. `testscript` does not forward host environment, so the
harness forwards `SAFEDEP_API_KEY`, `SAFEDEP_TENANT_ID`, and `PMG_CLOUD_ENABLED` into a script only
when its first path segment is `cloud`. The community-category scripts always use the unauthenticated
`community-api.safedep.io` path; only `cloud/...` scripts use the authenticated `api.safedep.io`
path. Put an authenticated-path guarantee under `scripts/cloud/`.

### Cloud policy cases

The scripts under `scripts/cloud/policy/` run the real binary with no cloud fetch. The command
`policy-cache` writes the policy cache of pmg from a resolved policy in the text format:

```
env PMG_CLOUD_ENDPOINT_ID=acceptance-policy
policy-cache $WORK/config policy.textproto
```

The header of the cache names the tenant `acceptance.safedep.io` and the machine id that pmg derives
from `PMG_CLOUD_ENDPOINT_ID`. Set it in each script, and clear `SAFEDEP_API_KEY` and
`SAFEDEP_TENANT_ID`. With no login, pmg applies the cache and does not fetch. `-revision N` sets the
revision. `-unknown-field N` adds a field that the contract does not know to `package_admission`.

The harness runs these scripts one at a time and restores the managed config when a script ends. A
script that writes the managed config guards on the `root` condition.

### Enforce cases

The `enforce` category covers eBPF enforcement for the persistent proxy
(`pmg proxy start --enforce`). A script guards on the `enforce` condition, which is true only
when the run is root and the kernel has BTF and cgroup v2:

```
[!enforce] skip 'enforcement needs root, kernel BTF and cgroup v2'
```

An enforcing daemon changes how the whole host connects, so the harness runs enforce scripts one
at a time. It sets `$ENFORCE_STATE` to a state file in the script's work directory. Pass it to
every `pmg proxy` command. When the script ends, the harness stops any daemon that this state file
names, also when the script fails. Each script installs the PMG CA into the system trust store with
`pmg setup cert install --system`, so run this category only on a disposable host. A script may
create the managed config at `/etc/safedep/pmg/config.yml`, with `pmg config set --system` or by
copying a file there. The harness removes it when the script ends, unless it existed before.
The job runs `pmg` from `/usr/local/bin`. The sandbox maps a root caller to an unprivileged id,
and that id cannot enter `/home/runner`, so a sandboxed one-shot run cannot exec a binary under
the workspace.

### Truststore cases

The `truststore` category covers the PMG CA in the OS trust store: `pmg setup cert` and `pmg go`
on Linux, macOS and Windows. The scripts change the system trust store, so they guard on the
`truststore` condition. It is true only when `PMG_ACCEPTANCE_TRUSTSTORE=1` and `CI=true`. The CI
job sets both on its disposable Linux and Windows runners:

```
[!truststore] skip 'changes the system trust store: runs only on a disposable CI host'
```

The harness runs these scripts one at a time. When a script ends, also when it fails, the
harness runs `pmg setup cert uninstall --system --purge`. Use `--system` in these scripts. A
user-scope install can need a confirmation that a CI runner cannot give. Use the `[darwin]`,
`[windows]` and `[linux]` conditions for a step that differs by OS.

CI does not run these scripts on macOS. When a process changes or removes admin trust settings
that exist, macOS asks for an admin password in a dialog, also under `sudo`. A runner cannot
answer it. safedep/pmg#543 tracks a fix. Until then, run the scripts on a Mac by hand before a
change to the trust store code merges:

```bash
mkdir -p /tmp/pmg-acceptance
go build -o /tmp/pmg-acceptance/pmg .
CI=true PMG_ACCEPTANCE_TRUSTSTORE=1 ACCEPTANCE_CATEGORY=truststore \
  PMG_BIN=/tmp/pmg-acceptance/pmg \
  go test -tags acceptance -timeout 30m -count=1 -v ./test/acceptance
```

Approve each "System Certificate Trust Settings" dialog and each `sudo` prompt. The scripts and
the cleanup remove the PMG CA from the System keychain and delete the keypair from the script
home. Run `pmg setup cert install` again after the run if you use PMG on that Mac.

A case that needs Docker guards on the `docker` condition.

## Category and labels

Every guarantee has a `category` (the first path segment) and optional `labels`. A run filters on
both:

- `ACCEPTANCE_CATEGORY=npm` runs the scripts in one category.
- `ACCEPTANCE_LABELS=malware,clean` runs the scripts that carry any of those labels.
- Set both to narrow further: a script runs when its category matches **and** it carries one of the
  labels.

The workflow takes `category` and `labels` as dispatch inputs and passes them to the harness as
environment variables, never as shell arguments.

## Run it

```bash
# Catalog integrity only (fast, offline, part of normal CI):
go test ./test/acceptance/ -run TestCatalogIntegrity

# Full suite against prod (needs network and the package managers your scripts use):
go test -tags acceptance ./test/acceptance/

# Reuse a prebuilt binary. Stamp a release version, as the workflow does, or
# version/update-check-notice fails: a development build gets no notice.
go build -ldflags "-X github.com/safedep/pmg/internal/version.Version=v0.0.1-acceptance" -o bin/pmg .
PMG_BIN=$PWD/bin/pmg go test -tags acceptance ./test/acceptance/

# Filter by category or labels:
ACCEPTANCE_CATEGORY=npm go test -tags acceptance ./test/acceptance/
ACCEPTANCE_LABELS=malware go test -tags acceptance ./test/acceptance/

# Render the report from a JUnit file:
gotestsum --junitfile acceptance.xml -- -tags acceptance ./test/acceptance
go run ./test/acceptance/report -junit acceptance.xml -catalog test/acceptance/catalog.yaml -scripts test/acceptance/scripts
```

The report groups guarantees by category, then tier: pass, fail, skip, unknown, gap. It shows the
guarantee text and, for a failure, the captured line. It exits zero for normal results. A missing or
broken JUnit file is an error, not zero coverage.
