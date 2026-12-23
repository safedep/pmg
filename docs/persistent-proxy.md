# Persistent Proxy Server

The persistent proxy server runs the PMG proxy as one long-lived process.
Every supported package manager in the environment goes through it, with no
shim, alias or `pmg` wrapper. It is made for CI jobs, where you set up the
environment once and then run many commands.

It uses the same interceptors, malware analyzer and certificate manager as
the per-command proxy in [proxy-mode.md](./proxy-mode.md). The difference is the lifecycle. You
start the proxy once, the other `pmg proxy` commands find it, and it serves
every package manager until you stop it.

## Default proxy mode vs. persistent proxy server

`pmg npm install` starts a proxy, runs `npm` as a child with the proxy
variables set, and stops the proxy. The persistent server separates these
steps.

| | Default proxy mode | Persistent proxy server |
| --- | --- | --- |
| Command | `pmg npm install` | `npm install` |
| Proxy lifetime | One command | Until `pmg proxy stop` |
| Who runs the package manager | PMG | You, or the CI job |
| Ecosystems | The one you run | All supported |
| Suspicious package | Prompt on a TTY. Block without a TTY. Verified malware blocks without a prompt. | Block, no prompt |
| Report | When the command exits | At `pmg proxy stop` |
| Made for | Local development | CI jobs |

## How it works

```mermaid
sequenceDiagram
    participant CI as CI Job
    participant Proxy as Proxy Daemon
    participant PM as Package Manager
    participant Cloud as SafeDep Cloud

    CI->>Proxy: pmg proxy start --daemon
    Proxy-->>CI: ready (addr, ca path)
    CI->>CI: pmg proxy env  (set HTTP_PROXY + CA vars)
    PM->>Proxy: package download (via HTTP_PROXY)
    Proxy->>Proxy: analyze package
    Proxy-->>PM: allow, or 403 block + record event
    Proxy->>Cloud: periodic sync of events (while serving)
    CI->>Proxy: pmg proxy stop --fail-on-violation
    Proxy->>Cloud: final flush of remaining events
    Proxy-->>CI: exit non-zero if anything was blocked
```

The `pmg proxy` commands run in separate workflow steps. They find each
other through a state file that the daemon writes.

## Usage

Use the persistent server in CI. For local development use `pmg npm
install`, which keeps the interactive prompt. The server blocks without a
prompt.

GitHub Actions with raw commands:

```yaml
- run: pmg proxy start --daemon
- run: pmg proxy env >> "$GITHUB_ENV"
- run: npm ci
- run: pmg proxy stop --fail-on-violation
  if: always()
- run: |
    for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
      PIP_PROXY npm_config_proxy npm_config_https_proxy npm_config_noproxy \
      NPM_CONFIG_PROXY NPM_CONFIG_HTTPS_PROXY NPM_CONFIG_NOPROXY \
      YARN_HTTP_PROXY YARN_HTTPS_PROXY; do
      printf '%s=\n' "$name" >> "$GITHUB_ENV"
    done
  if: always()
```

The proxy variables stay in `GITHUB_ENV` after the stop step. The last step
clears them, so the post steps of earlier actions do not send requests to
the stopped proxy.

GitHub Actions with the [safedep/pmg action](../action.yml), described in
[github-action.md](./github-action.md):

```yaml
- uses: safedep/pmg@v2
  with:
    api-key: ${{ secrets.SAFEDEP_API_KEY }}
    tenant-id: ${{ secrets.SAFEDEP_TENANT_ID }}

- run: npm ci          # intercepted automatically
```

By default the action starts the daemon and sets the variables for the
job. With the default `enforce: auto` it starts the daemon with
[kernel enforcement](#kernel-enforcement-linux) on a GitHub-hosted runner,
when the job runs on the runner host. github-action.md lists the
[conditions](./github-action.md#kernel-enforcement). Its post step stops the
proxy at the end of the job, flushes events to SafeDep Cloud when cloud sync
is on, fails the job when a package was blocked or a connection was denied,
and writes a job summary.

## Commands

```bash
pmg proxy start    # start the proxy, in the foreground or detached with --daemon
pmg proxy stop     # stop the proxy and report the outcome
pmg proxy env      # print the variables that route package managers through it
pmg proxy status   # report whether a proxy runs, and which network policy it applies
```

`pmg proxy <command> --help` lists the flags. `--daemon` works on Unix only.
On Windows use the foreground `pmg proxy start`. Stop it with Ctrl+C in that
terminal, or with `pmg proxy stop` from another terminal. `pmg proxy stop`
signals the proxy through a named event that only its Windows session can
see, so run it in the same session as the proxy. From another session, such
as a Remote Desktop session, it fails and keeps the state file. The proxy
continues to run.

To run more than one proxy on a host, give each its own `--state` path.
Also give each its own `PMG_CONFIG_DIR`, or run `pmg setup cert install` so
that all proxies sign with one CA. Otherwise each start overwrites the
shared CA bundle, and a new client of an earlier proxy fails TLS. The
default port is random, so `--port` is necessary only when the config sets
`listen_port`.

`pmg proxy stop --if-running` exits `0` when the state file does not exist,
so a job-end script does not fail after an earlier step stopped the
proxy. A state file that a crashed daemon left still fails.
`--report <file>` writes the stop result as JSON, also on a
violation. When the stop itself fails, it writes no report. With no state
file and `--if-running`, it writes a report with `stopped: false`.
Optional fields can be absent:

```json
{"stopped":true,"pid":1234,"blocked_count":0,"state_verified":true,"run_id":"example","observed":2}
```

The report can also contain `blocked`, `network`, `cloud_sync` and `violation`.
`blocked` lists each blocked package with its `reason`, for example
`malware`, `policy_rule` or `no_verdict`.
`pmg proxy status` exits `0` when a proxy runs, when none runs, and when it
cannot read the state. Read its output, not its exit code.

The default state file is `<cache-dir>/proxy-state.json`. A detached proxy
writes its output to `<cache-dir>/proxy.log`. When `PMG_STATE_DIR` is set,
both files are in that directory instead. `--state`, and `--log-file` on
start, change these paths. Run env, status and stop as the same user and
with the same state path. Root uses root's cache directory unless
`PMG_STATE_DIR` or `PMG_CACHE_DIR` changes it. For diagnostics, run `pmg --debug proxy start`
in the foreground, or `pmg --debug --log pmg-debug.log proxy start --daemon`.
The [event log](proxy-mode.md#troubleshooting) of that user records each
blocked package. The daemon also writes a line to `proxy.log` for each
package that has no malware verdict because the analysis failed. In default
mode it allows the package. In paranoid mode it blocks the package with HTTP
`503`, and `pmg proxy stop` lists the package with the reason
`no malware verdict`. It writes at most 20 such lines each minute. See
[When the malware analysis fails](proxy-mode.md#when-the-malware-analysis-fails).

The daemon keeps one connection to the malware analysis service. A NAT or
a firewall can drop that connection when it is idle. The community client
sends a keepalive ping every 30 seconds, so the daemon finds a dead
connection in at most 40 seconds. When a query gets no answer in 3
seconds, the daemon also sends it on a new connection. The authenticated
client (with SafeDep Cloud credentials) sends the query on a new
connection, but it does not send keepalive pings yet, because
`cloud.NewDataPlaneClient` in the dry library takes no dial options.

The daemon reads all configuration at start. It applies the shared
[trust](trusted-packages.md), paranoid and [cooldown](dependency-cooldown.md)
controls. Cooldown can hide some versions of a package and leave older ones.
The proxy does not count that as a block, also when the install then fails
because a dependency needs a hidden version. Restart the daemon after any
configuration change.

## Bind address

The proxy binds `127.0.0.1` on a random port. Only the host reaches it,
which is right for CI and local use. `--host` and `--port` change this, and
so do `proxy.server.listen_host` and `listen_port` in the config. A flag has
priority over the config.

Bind another address, such as `0.0.0.0`, only for a deployment you host on
purpose. It exposes the proxy to the network, and every client you route
through it must trust the PMG CA.

With a wildcard bind such as `0.0.0.0`, `pmg proxy env` exports
`127.0.0.1` on the same port, because a client cannot connect to a wildcard
address. A client on another machine must use the address of this machine.

## Go modules

The daemon analyzes Go module downloads from `proxy.golang.org` and from the
Go proxies in `proxy.registries`. It runs malware analysis and the dependency
cooldown on the module zip. It never decrypts `sum.golang.org`, so go
verifies the checksum database itself.

A block is a 403 response. After a comma in `GOPROXY`, go tries the next
entry only after a 404 or 410 response, so the block is final. The daemon
does not change `GOPROXY`, and it does not analyze these fetches:

- A module that matches `GOPRIVATE` or `GONOPROXY`. go fetches it from its
  VCS host.
- Every module when `GOPROXY` is `direct` or `off`.
- A module after a `|` separator in `GOPROXY`. go tries the next entry after
  any error, also after a block.
- A module that the module proxy does not have. With the default
  `GOPROXY=https://proxy.golang.org,direct`, go fetches it from its VCS host.
- A corporate `GOPROXY` endpoint absent from `proxy.registries`.
  The daemon does not import the client's `GOPROXY` as `pmg go` does.
  Add that proxy to `proxy.registries`.
- A Go toolchain download for `golang.org/toolchain`.
  Go verifies it through the checksum database.
- A module that is already in the module cache, for example a cache that the
  CI job restores.

On macOS and Windows, the OS trust store must trust the PMG CA. See
[Go on macOS and Windows](./cert.md#go-on-macos-and-windows). If it does not,
or the CA is expired, the daemon does not decrypt Go traffic. `pmg proxy
start` and `pmg proxy status` then print a notice with the cause. Run
`pmg setup cert install`, then restart the daemon.

## Cargo crates

The daemon analyzes crates from crates.io and from the Cargo registries in
`proxy.registries`. It removes versions in the cooldown window from sparse
index responses. It runs malware analysis and the dependency cooldown on
each `.crate` download. It never decrypts the crates.io API host, so the
token of `cargo publish` stays in the tunnel.

The daemon does not analyze these fetches:

- A git dependency. cargo fetches it from its VCS host.
- The git index of a registry. PMG still analyzes a `.crate` download from
  a configured endpoint.
- A crate that is already in the cargo cache in `$CARGO_HOME/registry`, for
  example a cache that the CI job restores.

A Cargo `http.proxy` in `.cargo/config.toml`, `CARGO_HTTP_PROXY` or the global git
configuration has priority over `HTTPS_PROXY`, so cargo can go around the
daemon. Under kernel enforcement this is possible when that other proxy
listens on a port that the kernel does not route. Cargo's connection to a
proxy at a loopback address or at an address in `skip_destinations` is
also not routed. See [Eligibility](#eligibility).

cargo reads `CARGO_HTTP_CAINFO`, which `pmg proxy env` prints. Under
enforcement cargo trusts the system trust store.

## Custom registries

The daemon reads `proxy.registries` once, at start, from the same config
file the default proxy mode reads. See
[Custom Registries](./proxy-mode.md#custom-registries).

The daemon does not see a later edit. Restart it after you change a
registry. The new daemon uses the proxy variables of the shell that starts
it as its upstream. After `eval "$(pmg proxy env --export)"`, these
variables point at the stopped proxy. Before that `eval`, save your
`HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` values and their lowercase forms.
Restore them before you start the daemon again:

```bash
pmg proxy stop
# Restore the saved HTTP_PROXY, HTTPS_PROXY, NO_PROXY and lowercase forms.
pmg proxy start --daemon
eval "$(pmg proxy env --export)"
```

The upstream can be an HTTP, HTTPS or SOCKS5 proxy. Requests to `localhost`
and to loopback IP addresses do not use it.

`pmg npm install` starts a new proxy for each command, so it always reads
the current file.

## Certificate trust

The proxy terminates TLS, so a client must trust its CA. `pmg proxy env`
prints the variables that point each tool at the CA bundle:
`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`,
`YARN_HTTPS_CA_FILE_PATH` and `CARGO_HTTP_CAINFO`. You do not install the
CA into the OS trust store, except for Go on macOS and Windows. See
[Go on macOS and Windows](./cert.md#go-on-macos-and-windows).
`NO_PROXY` always excludes `localhost`, `127.0.0.1` and `::1`.

The variables exist because tools do not agree on the OS store. Node ignores
it by default, modern pip reads it, and `requests` ships its own bundle. The
variables work for all of them.

Except for Go on macOS and Windows, you do not run `pmg setup cert
install`. The proxy reuses that CA when it exists and makes one for this
run when it does not. As a normal user, `pmg setup cert install --system`
keeps the keypair in your config directory and only widens trust, so the
proxy reuses it too. On Windows, run that command from an elevated prompt.
On Linux, `sudo pmg setup cert install --system` writes a root-owned keypair
to `/etc/safedep/pmg`. Only a daemon with [kernel
enforcement](#kernel-enforcement-linux) reads it.
See [Trust scopes](./cert.md#trust-scopes).

Without enforcement, `pmg proxy env` also changes client settings. It sets
pip retries to 0, overrides the npm and Yarn proxy settings, forces the
sparse crates.io protocol, sets `CARGO_HTTP_CHECK_REVOKE=false` and adds
`x509sslcertoverrideplatform=0` to `GODEBUG` unless `GODEBUG` already sets
that key.

## Cloud event sync

The daemon delivers events only when both `cloud.enabled` and
`cloud.auto_sync.enabled` are true. Auto-sync is on by default. With
auto-sync off, the events stay local and stop prints no sync line. Store
the credentials with `pmg cloud login`, or set `SAFEDEP_API_KEY` and
`SAFEDEP_TENANT_ID`. A root daemon uses the credentials of root, so pass the
variables through sudo or store the credentials for root.

To fetch the [cloud policy](config.md#cloud-policy) before a systemd unit
starts the proxy, add `ExecStartPre=-/usr/local/bin/pmg cloud sync --require-policy`.
A system unit cannot read the keychain, so give the unit the credentials
with `EnvironmentFile=`. Point it to a file that only root can read and that
sets `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID`. The `-` prefix keeps a failed
fetch from stopping the proxy.

On a runner that is destroyed when the job ends, run `pmg proxy stop`
before the job ends. The daemon records each blocked
package in a local event log at once, syncs pending events while it serves,
and flushes the rest on shutdown.

`pmg proxy stop` reports the result, `Synced N event(s) to SafeDep Cloud` or
a `Cloud sync failed` line. A failed flush does not change the
`--fail-on-violation` exit code. Stop can wait about 205 seconds while the
daemon finishes its requests and the cloud flush.

## Network policy

The daemon applies the network rules of a sandbox profile, the same
`network` block the one-shot proxy applies under a sandbox. See
[Network rules](./sandbox.md#network-rules) for the rule syntax. The daemon
reads only the `network` block. It warns at start when the profile has
filesystem, process or environment rules, because only a sandbox applies
those. Without a profile the daemon has no policy and says so at start.
A profile with only a `network` block must set `package_managers` or inherit
them from its parent chain, or it fails to load.

```yaml
proxy:
  server:
    profile: profiles/ci.yml   # built-in name, policy_templates name, user profile name, or path
    network_mode: audit        # audit | enforce
```

| Config key | Flag | Variable |
| --- | --- | --- |
| `profile` | `--profile` | `PMG_PROXY_SERVER_PROFILE` |
| `network_mode` | `--network-mode` | `PMG_PROXY_SERVER_NETWORK_MODE` |
| none | `--network-allow` (repeatable) | none |
| none | `--network-deny` (repeatable) | none |

A relative `profile` path in the config resolves next to the config file
first. A relative `--profile` path resolves against the working directory.
A reference with a directory part or a `.yml` or `.yaml` extension is a
path. A bare name resolves as a built-in, a policy template or a user
profile first, so a file in the working directory cannot replace one of
them. Another bare name falls back to a file in the working directory. Under
`global_lockdown` the managed config names a built-in
profile, one of its `policy_templates`, an absolute path, or a path relative
to the managed config file. A parent in its chain resolves the same way. A
user profile, a user preset and the working directory are writable by the
user, so PMG does not read them. The two rule flags add one `host:port` rule each to the
resolved profile. `--network-allow` also removes an equal deny rule, because deny wins
at equal specificity. A profile inherits its parent's rule lists and cannot
remove an entry. It can still widen the result with a more specific allow
rule or `deny_ip_literals: false`. Under `global_lockdown` the daemon
refuses a profile that widens the managed one.

```bash
pmg proxy start --daemon --profile .pmg/profiles/ci.yml --network-mode enforce \
  --network-deny pastebin.com:443
```

A profile with `deny_ip_literals: true` denies an IP literal, an address
and not a name, unless an allow rule names that exact address. The report
names the rule `ip_literal`. A loopback address follows the ordinary rules.
The proxy always drops a redirected TLS connection with no server name.
With `deny_ip_literals: true` the report also records it against its
original destination address. An allow rule for that address does not let
it through. See
[Network rules](./sandbox.md#network-rules).

Under `audit`, the default, the proxy records a match on a deny rule and lets
the connection through. Under `enforce` the proxy refuses it: a proxy-aware
client gets a 403 that names the destination and the rule, and a redirected
TLS connection is closed before the handshake. Every match writes a
`network_policy` event. A redirected container connection is decided by host
and port, as a host connection is.

Under [kernel enforcement](#kernel-enforcement-linux) the policy applies to
TCP to the enforced ports from eligible processes. Other ports, host skip
destinations, exempt processes and containers without the namespace
redirect go around it. See [Eligibility](#eligibility). An added port must
carry HTTP or TLS. Without kernel enforcement the policy is advisory,
because a process can ignore the proxy variables. The start line and
`pmg proxy status` say when the policy is advisory: `Network policy: enforce,
profile npm-restrictive < /work/app/.pmg/profiles/ci.yml, enforce: off, policy
advisory`. The profile is the inheritance chain, base first.

`pmg proxy stop` reports the matches:

```text
Network policy: enforce, 4 denied, 0 would deny
  denied  193.32.204.199:80  rule *:*  /usr/bin/curl pid 4132
  denied  pastebin.com:443   rule *:*  container web (node:22) (3)
Profile: pypi-restrictive < /etc/pmg/profiles/runner.yml  ports 80,443
```

The columns are the action, the destination, the rule, and the program with
its pid, or the container. Under `audit` the action reads `would deny`.
[Names of containers](#names-of-containers) says how the daemon names a
container. With kernel enforcement the kernel names the program. Without it a
proxy-aware client has no name. `ports` are the enforced ports.

Under `global_lockdown` a profile and a flag may narrow the policy and may
not widen it. `--network-deny` and `enforce` over `audit` narrow.
`--network-allow`, and `--network-mode audit` over a file that says
`enforce`, fail fast. A `--profile` that adds an allow rule, or drops a deny
rule, of the managed profile fails the start and names the rule.
`--profile=""` cannot remove the managed profile. A replacement profile must
keep a `deny_ip_literals: true` of the managed profile.

A repository profile is as trusted as the workflow file. Add a `CODEOWNERS`
line for `.pmg/profiles` so a change to it gets a review.

### Build the allow list

The proxy records every destination its clients reach. A run under
`audit` with no profile gives the baseline for the allow list. Three runs
take a daemon from no policy to `enforce`.

1. **Observe.** Start the daemon with no profile, run the commands through
   it, stop the daemon. `pmg proxy env` exports the run id as
   `PMG_PROXY_RUN` for a script. The stop report counts the destinations
   and names the run:

   ```text
   Destinations: 7 observed. Propose a profile with: pmg sandbox profile propose --run 3f2a9c1d7e4b
   ```

2. **Propose.** The command reads the run from the event log. It prints
   each destination with its client, its count and the proposed action.
   `--new` writes the profile. `--dry-run` shows the file and does not
   write it.

   ```bash
   pmg sandbox profile propose --run 3f2a9c1d7e4b --new .pmg/profiles/ci.yml
   ```

   After a root daemon run, run the proposal with sudo. When the daemon used
   a `PMG_CONFIG_DIR` or a `PMG_STATE_DIR`, give the proposal the same one. Start the daemon in
   the checkout, so that `--last` and `--since` find its run. `--run` with
   the run id always finds it.

   The profile inherits `exec` and holds one allow rule per host and port.
   It sets `deny_ip_literals: true` unless the target already sets that key.
   It adds a catch-all deny only when neither the parent nor the target has one. The start warning
   about filesystem, process and environment rules is expected for a profile
   that inherits `exec`. On a GitHub Actions runner it inherits
   `github-actions`, which allows the hosts of the runner and the SafeDep hosts.
   A proposal from a one-shot run inherits the
   built-in profile of the package manager. It does not repeat the registry
   hosts that profile already allows. Review every rule. Commit the file.

3. **Enforce.** Start the daemon with `--profile .pmg/profiles/ci.yml
   --network-mode enforce`. The proxy refuses a destination that no allow
   rule of the profile or its parent covers, as described under
   [Network policy](#network-policy).

A later run adds destinations with `--into .pmg/profiles/ci.yml`. A
proposal adds allow rules and does not remove rules, because one run does
not reach every destination. A destination that a specific deny rule
matches stays denied. A destination that the proxy refused under
`enforce` gets no rule. Add one by hand when the job needs it. Another
destination that only the catch-all or the `ip_literal` rule denies gets
an allow rule. `--last` uses the newest run of the repository.
`--since 30d` merges every run of the repository in the window. The event
log keeps `event_log_retention_days` of runs. With `skip_event_logging` on,
the command has no data.

## Fail on violation

`pmg proxy stop` exits `0` when it stops a running proxy. It exits non-zero
when no proxy runs, when the daemon crashed, or when the daemon does not exit
in time. With `--if-running`, it exits `0` when no proxy runs.
`--fail-on-violation` makes stop a gate:

- It exits non-zero when any package was blocked, or when the network
  policy refused a connection under `enforce`. A package that paranoid mode
  blocked with no malware verdict counts.
- It fails when the state file is missing or unreadable after shutdown. The check does not
  prove that the daemon wrote its final counts. A daemon killed during
  shutdown, before its final write, can report 0 blocked.

The package manager's own non-zero exit, from the `403` or `503` on a blocked
download, is a separate signal. `--fail-on-violation` is the proxy's own
verdict, whatever the package manager reported.

## Kernel enforcement (Linux)

A variable is a request. A process can ignore it. Node needs
`NODE_USE_ENV_PROXY=1` to read `HTTP_PROXY`, `env -i` and `sudo` drop the
variables, and an install script with its own HTTP client never reads them.
`pmg proxy start --enforce` removes that gap on Linux. The kernel sends every
TCP connection to ports 80 and 443 from every eligible process to the proxy.
A process cannot opt out.

This section covers a Linux machine, such as a VM or a build host. For
GitHub Actions, see [github-action.md](./github-action.md#kernel-enforcement).

### Requirements

- Linux 5.15 or later with kernel BTF (`CONFIG_DEBUG_INFO_BTF`) and cgroup
  v2.
- `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`, so root in practice. Run
  every `pmg proxy` command under `sudo`, so that it finds the state file of
  the root daemon.
- A root-owned CA keypair in `/etc/safedep/pmg` and its certificate in the
  system trust store. `sudo pmg setup cert install --system` supplies both.

`pmg setup doctor` reports whether the host can enforce. `pmg proxy start
--enforce` fails before it binds a port when a requirement is missing, and
the error names it. On macOS and Windows it fails with an error that names
the platform.

### Set it up

1. Install the PMG CA in the system trust store:

   ```bash
   sudo pmg setup cert install --system
   ```

   The command runs `update-ca-certificates`, or `update-ca-trust` on
   Fedora, RHEL and Arch. Then it checks that the system bundle has the CA.

2. Turn on enforcement in the managed config,
   `/etc/safedep/pmg/config.yml`:

   ```bash
   sudo pmg config set --system proxy.server.enforce.enabled true
   ```

   This creates the managed config when it does not exist. It then governs
   every user on the machine, and PMG ignores each per-user config file. See
   [managed configuration](config.md#globally-managed-configuration).

3. Start the daemon:

   ```bash
   sudo pmg proxy start --daemon
   ```

4. Set the [trust variables](#trust) in your shell:

   ```bash
   eval "$(sudo pmg proxy env --export)"
   ```

5. Use your package managers as usual. A blocked package fails with a `403`.

6. To end enforcement, stop the daemon:

   ```bash
   sudo pmg proxy stop
   ```

`pmg proxy start --enforce` turns on enforcement without step 2. The daemon
then reads root's per-user config and warns. See
[Which config file the daemon reads](#which-config-file-the-daemon-reads).

`eval` sets the trust variables in the current shell only. To set them in
every login shell, write them to a profile script:

```bash
sudo pmg proxy env --export | grep -v PMG_PROXY_RUN | sudo tee /etc/profile.d/pmg-trust.sh
```

Do not write to `/etc/profile.d/pmg.sh`. `pmg setup install --system` owns
that file for the shim `PATH`.

### Run it as a service

To enforce from boot, run the daemon as a `systemd` service. See the
[example unit](../examples/systemd/pmg-proxy.service). `Restart=on-failure`
starts it again after a crash. The unit writes its state to
`/run/pmg/proxy-state.json`, so give that path to the other commands:

```bash
sudo pmg proxy status --state /run/pmg/proxy-state.json
```

On a GitHub Actions runner host, the service replaces the `safedep/pmg`
action. PMG does not support both on one host. See
[Self-hosted runners](./github-action.md#self-hosted-runners).

The example's `Before=actions.runner.service` is not a real runner unit name.
To start the runner after the proxy, add a drop-in to the actual
`actions.runner.<repo-or-org>.<runner>.service` with `After=pmg-proxy.service`
and `Requires=pmg-proxy.service`. `Type=simple` does not wait until
enforcement is ready. The daemon writes its state file after it attaches, so
this directive in the PMG unit makes the start wait for it:

```ini
ExecStartPost=/bin/sh -c 'i=0; until [ -s /run/pmg/proxy-state.json ]; do i=$((i+1)); [ "$i" -lt 150 ] || exit 1; sleep 0.2; done'
```

### How it works

The daemon attaches BPF programs to the cgroup v2 root. The `connect` hooks
rewrite the destination of an eligible connection to the proxy's loopback
listener and record the original destination. The proxy looks at the first
bytes of each redirected connection. TLS to a registry host is terminated
with the PMG CA. Every other host is passed through with its real
certificate. Plain HTTP is served as a proxy request. With `deny_udp` on,
UDP to an enforced port gets `EPERM`. A QUIC client that can use TCP then falls back to TCP.
The kernel also records which process opened each connection, and the
[Host Observation event](./proxy-mode.md#how-pmg-matches-a-request) names it.

When the daemon exits, for any reason, the kernel detaches the programs
and deletes the nftables table. After a crash, only the listener address
on `lo` and the state file stay, and the next start reuses them. Until the
daemon runs again, connections go out directly. A supervisor that restarts
it, such as `Restart=on-failure` in the
[example unit](../examples/systemd/pmg-proxy.service), keeps that time
short.

One daemon enforces a cgroup. A second `pmg proxy start --enforce` on the
same cgroup fails with `EnforceAlreadyActive`. The daemon locks the cgroup
directory while it is attached, so two daemons that start at the same
moment cannot both pass the check. It attaches before it reports ready, so
every connection made after the start is enforced.

### Eligibility

Every process is eligible unless the policy says otherwise. Only the daemon's
own pid is exempt by pid. The `pmg` binary is not exempt, so
`PMG_INSECURE_INSTALLATION=true pmg npm install` cannot bypass the daemon.

A daemon started with `PMG_INSECURE_INSTALLATION=true` skips malware
analysis, unless lockdown clears the setting. Cooldown and the network
policy can still block. Check the environment that starts the daemon.

The policy lives in `proxy.server.enforce`:

```yaml
proxy:
  server:
    listen_port: 7777
    enforce:
      enabled: true
      ports: [80, 443]
      eligible_users: []
      exempt_users: []
      exempt_executables:
        - /opt/observability/bin/agent
      skip_destinations: [10.20.0.0/16]
      cgroup: ""
      deny_udp: true
```

- `ports` are the destination ports to route. The ports of
  `proxy.registries` endpoints are always added.
- `exempt_executables` are absolute paths or absolute globs of programs that
  connect directly. The daemon also exempts a matching file that appears
  later, so a user who can write the folder can add one. Never exempt an
  interpreter such as `node`, `python3` or `sh`, or an HTTP client such as
  `curl` or `wget`. An install script can run any of them.
- `exempt_users` are never routed. Both user lists take a name or a numeric
  UID.
- `eligible_users` limits enforcement to some users. It is safe only when no
  eligible user can become another one. `sudo curl` runs as root, and root is
  then not eligible. Leave it empty when an eligible user has `sudo`. The
  daemon warns when an eligible user is in the `sudo` or `wheel` group.
- `skip_destinations` takes CIDR prefixes, such as `10.20.0.0/16` or
  `10.0.0.5/32`. It adds to the built-in skip list: loopback, link-local
  (cloud instance metadata) and the Azure host address `168.63.129.16`.
- `cgroup` limits the scope to one cgroup v2 directory. The default is the
  root, which covers every process on the host.
  Set an absolute path, such as `/sys/fs/cgroup/system.slice`.

The cgroup, user, executable and skip keys apply only to host processes. The
[container redirect](#containers-and-other-network-namespaces) ignores them
and the built-in skip list. It redirects every container connection to an
enforced port, except to a host address or another container. This includes
plain HTTP to cloud metadata on port 80. The host then sends that request,
which can defeat an IMDSv2 hop limit of 1. `skip_destinations` cannot keep
metadata or IP-only TLS of a container away from the proxy.

### Which config file the daemon reads

A root daemon reads the managed config, `/etc/safedep/pmg/config.yml`, when
it exists and only root can change it and its folders. Otherwise it reads
`$PMG_CONFIG_DIR/config.yml` when that variable is set, and root's own
per-user file when it is not. Without `PMG_CONFIG_DIR` it never reads the
file of the user who ran `sudo`. `pmg proxy status` and the daemon log name
the file, and a start that used root's per-user file warns. Change the
managed config with `sudo pmg config edit --system` or `sudo pmg config set
--system <key> <value>`. See
[config.md](./config.md#which-file-a-command-reads).

### Policy from the command line

Every policy key has a `PMG_*` variable. Every key except
`namespaces.ingress` and `namespaces.address` also has a flag on
`pmg proxy start`:

| Config key | Flag | Variable |
| --- | --- | --- |
| `enabled` | `--enforce` | `PMG_PROXY_SERVER_ENFORCE_ENABLED` |
| `ports` | `--enforce-port` (repeatable) | `PMG_PROXY_SERVER_ENFORCE_PORTS` |
| `eligible_users` | `--enforce-eligible-user` (repeatable) | `PMG_PROXY_SERVER_ENFORCE_ELIGIBLE_USERS` |
| `exempt_users` | `--enforce-exempt-user` (repeatable) | `PMG_PROXY_SERVER_ENFORCE_EXEMPT_USERS` |
| `exempt_executables` | `--enforce-exempt-executable` (repeatable) | `PMG_PROXY_SERVER_ENFORCE_EXEMPT_EXECUTABLES` |
| `skip_destinations` | `--enforce-skip-destination` (repeatable) | `PMG_PROXY_SERVER_ENFORCE_SKIP_DESTINATIONS` |
| `cgroup` | `--enforce-cgroup` | `PMG_PROXY_SERVER_ENFORCE_CGROUP` |
| `deny_udp` | `--enforce-deny-udp` | `PMG_PROXY_SERVER_ENFORCE_DENY_UDP` |
| `namespaces.mode` | `--enforce-namespaces` | `PMG_PROXY_SERVER_ENFORCE_NAMESPACES_MODE` |

A list flag adds to the list in the file. It never replaces it, so a flag
cannot drop a skip destination or an exempt user an administrator set. A
list variable, comma separated, replaces the list, as every `PMG_*` variable
does. Under `global_lockdown` PMG ignores these variables.
`--enforce-cgroup`, `--enforce-deny-udp` and `--enforce-namespaces`
override the file.

```bash
sudo pmg proxy start --daemon --enforce \
  --enforce-exempt-executable '/opt/agent/bin/agent' \
  --enforce-skip-destination 10.20.0.0/16
```

`pmg proxy start` checks the flags before it detaches, so it reports an
unknown user or a bad prefix at once. Under `global_lockdown` it refuses a
flag that loosens the policy: `--enforce-eligible-user`,
`--enforce-exempt-user`, `--enforce-exempt-executable`,
`--enforce-skip-destination`, `--enforce=false`, `--enforce-deny-udp=false`,
and `--enforce-namespaces` with a value other than `redirect`.
`--enforce-port` adds routed ports and stays allowed. `--enforce-cgroup`
also stays allowed, but every process outside that cgroup then connects
directly.

### Trust

The kernel cannot set a process's environment, so enforcement uses the
system trust store. `sudo pmg setup cert install --system` writes the
keypair to `/etc/safedep/pmg/`, root-owned with a `0600` key, and installs
the certificate into the store. `pmg proxy start --enforce` refuses to start
when the CA is not in the store, and it never makes a CA for one run.

Trust decides whether a tool works. It never lets a connection bypass the
proxy. A client that does not trust the CA fails the TLS handshake on a
registry host and gets nothing. Other hosts keep their real certificate, so
`github.com` and `apt` need no trust.

Under enforcement `pmg proxy env` prints no proxy variables. It prints the
variables that point a tool at the system store, and the path of the bundle:

| Variable | Why |
| --- | --- |
| `NODE_USE_SYSTEM_CA=1` | Node, npm, pnpm, and Yarn need it. Node 22.19+ in the 22 line and Node 24.6+ read it. Node 23 and Node 24.0 to 24.5 ignore it. |
| `UV_TLS_CA_STORE=system` | uv 0.13.17+ validates against its bundled roots without it. |
| `UV_NATIVE_TLS=1` | uv before 0.14 validates against its bundled roots without it. uv 0.14 ignores it. |
| `REQUESTS_CA_BUNDLE=<system bundle>` | Tools built on Python `requests` validate against `certifi`. Poetry needs it. pip 24.2+ on Python 3.10+ can use system trust without it. |
| `PMG_CA_BUNDLE=<system bundle>` | The file to pass into a container. See below. |
| `PMG_PROXY_RUN=<id>` | The run in the event log, for `pmg sandbox profile propose --run`. |

`curl`, Go, cargo and aube trust the store on their own. Recent Bun releases,
such as 1.4.4, also read `/etc/ssl/cert.pem` and `/etc/ssl/certs`. pip 24.2 or
later on Python 3.10 or later trusts it too. Older pip needs the exported
bundle.

Node before 22.19, Node 23, and Node 24 before 24.6 ignore
`NODE_USE_SYSTEM_CA` and fail the TLS handshake on a registry host. To use
one of these versions, point
`NODE_EXTRA_CA_CERTS` at the bundle:

```bash
export NODE_EXTRA_CA_CERTS="$PMG_CA_BUNDLE"
```

### Containers and other network namespaces

A container has its own network namespace, so the `connect` hooks do not
see it. Its traffic enters the host through a bridge, and
`proxy.server.enforce.namespaces` redirects it there. Set one key:

```yaml
proxy:
  server:
    enforce:
      namespaces:
        mode: redirect   # ignore | redirect | auto
```

- `redirect` turns it on. The start fails when the host cannot redirect.
- `auto` turns it on where the host can and runs as `ignore` elsewhere, with
  the reason in `pmg proxy status`.
- `ignore` is the default.

The flag is `--enforce-namespaces <mode>`. The redirect covers `docker run`,
and `RUN` steps in `docker build` with the default builder and with a
`docker-container` builder. A `--network host` container is in the host
namespace and takes the `connect` path.

A container must trust the PMG CA to install through the proxy. See
[Trust inside a container](#trust-inside-a-container).

#### How the redirect works

The daemon adds `169.254.200.1` to `lo`, listens on it, and loads one
nftables table named `pmg`. A rule on every ingress interface, `docker0`
and `br-*` by default, sends TCP to the enforced ports to that listener. The
listener reads the original destination from conntrack. Three destinations
are never redirected: an address on the host, a container on the same
bridge, and a container on another bridge. Docker's own rules decide those.
A connection over IPv6 to an enforced port is refused, because the listener
has an IPv4 address, and the client falls back to IPv4. UDP to an enforced
port is refused too when `deny_udp` is on.

The table carries the owner flag, so the kernel deletes it when the daemon's
netlink socket closes, after a clean stop and after a crash. `pmg proxy
status` prints one line:

```
  namespaces: redirect (169.254.200.1:18443 from docker0, br-*)
```

Two more keys exist for a host that is not a Docker host. `ingress` lists
the interfaces, with a trailing `*` as a wildcard. `address` changes the
listener address. Both have the defaults above.

The redirect needs nf_tables, conntrack, and Linux 5.13+ for owned tables.
It runs only with enforcement, so the effective minimum is Linux 5.15.
See [Requirements](#requirements).

#### Names of containers

The redirect gives the proxy only the address of a container. The daemon
asks the container runtime which container owns that address. The stop
report, the job summary and the audit events then name the container, as
in `container web (node:22)`. The audit events also carry the container ID
and the image ID.

The daemon looks for Docker at `/var/run/docker.sock` and for Podman at
`/run/podman/podman.sock`. Then it tries a `unix://` socket in
`DOCKER_HOST` or `CONTAINER_HOST`. `sudo` drops these variables, so keep
them with `sudo -E` or set them on the command line, as in
`sudo DOCKER_HOST=unix:///srv/docker.sock pmg proxy start`. The daemon
uses only a socket that root owns. A rootless runtime keeps its containers
off the bridges of the host, so its socket names none. The daemon
looks when it starts, and again every 10 seconds until a runtime answers.
When no runtime answers, a row names the address, as in
`container 172.17.0.2`.

A `RUN` step of `docker build` with a `docker-container` builder, such as the
builder that `docker/setup-buildx-action` makes, names the builder, as in
`container buildx_buildkit_builder0 (moby/buildkit:buildx-stable-1)`. The
step connects with the address of the builder. With the default builder, no
container owns the address of the step, so a row names the address.

The name is a label, and the network policy does not decide on it. The
daemon trusts a list of containers for a quarter of a second. A runtime
gives the address of a stopped container to the next one, so in that time a
new container can show the name of the old one. A container that changes
its own address can show the name of another container.

#### Host firewalls

A firewall with a default deny on input, such as ufw on iptables-nft, drops a
redirected connection on its way to the listener, and the container hangs.
The daemon warns at start when it finds an nftables input chain with a drop
policy, and names the rule to add. It does not find a legacy iptables
firewall. For ufw:

```sh
sudo ufw allow in on docker0 to 169.254.200.1
```

For a plain nftables firewall, add an `accept` for `iifname "docker0" ip
daddr 169.254.200.1` to the input chain. Docker's forward rules do not cover
this, because the connection now goes to the host.
Add the rule for every ingress interface, including each `br-*` bridge of a
user-defined network.

#### Trust inside a container

The redirect is transparent. Trust is not. The proxy terminates a connection
to a registry host with the PMG CA, and a client in a container that does
not trust the CA fails the handshake. The daemon log then names the fix.
Every other host keeps its real certificate.

Pass the file that `PMG_CA_BUNDLE` names into the container. It holds the
PMG CA and the public roots, so the other hosts keep working.
`NODE_EXTRA_CA_CERTS` adds to the container's own trust. A tool that
replaces its bundle (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`,
`CURL_CA_BUNDLE`) needs the full host bundle.

A `docker run` step:

```bash
docker run --rm -v "$PMG_CA_BUNDLE":/pmg-ca.pem:ro -v "$PWD":/app -w /app -e NODE_EXTRA_CA_CERTS=/pmg-ca.pem node:22 npm ci
```

A build takes the bundle as a secret, so it never enters the image.
`mode=0444` is needed when the build step runs as a non-root user.
The default secret mount is readable by root only.

```bash
docker build --secret id=pmg-ca,src=$PMG_CA_BUNDLE -t app .
```

```dockerfile
RUN --mount=type=secret,id=pmg-ca,target=/run/pmg-ca.pem,mode=0444 \
    NODE_EXTRA_CA_CERTS=/run/pmg-ca.pem npm ci
```

#### Trust in the containers of a runner image

When dockerd runs in the runner container, PMG can give its CA to every
container of that dockerd. To turn this on, set `PMG_CONTAINER_TRUST=1` on
the runner container. When the variable is not set, this is off.

`pmg-entrypoint.sh` then starts PMG with `--enforce-namespaces redirect` and
links `/usr/local/sbin/runc` to `pmg-runc`. dockerd starts every container
through `pmg-runc`, including `docker exec` and the `RUN` steps of
`docker build`. `pmg-runc` mounts the PMG CA read-only in `/dev/pmg-ca` and
sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`,
`UV_NATIVE_TLS` and `UV_TLS_CA_STORE`. The container keeps the CAs of its image.
A variable that the container sets keeps its value.

`pmg-entrypoint.sh` stops with an error in these cases:

- `DOCKER_HOST` is set, because dockerd then runs in another container.
- The real `runc` is in `/usr/local/sbin`, or it comes before
  `/usr/local/sbin` on `PATH`.

Do not set the variable when dockerd runs in a sidecar container. A sidecar
that shares its socket with no `DOCKER_HOST` is not found by this check.

When `pmg-runc` cannot add the CA, the container starts without it. An
install in that container then fails on the certificate, and
`/var/log/pmg-runc.log` gives the reason.

These containers get no PMG check, or fail on the certificate:

- A `--network host` container gets no PMG check.
- A container with `-v /dev:/dev`, or a container of a nested dockerd, gets
  no CA.
- Java, wget with GnuTLS and Bun 1.2 do not read these variables.

With the redirect on, PMG adds `169.254.200.1` to `lo`. If the runner
connects to a proxy on `172.17.0.1`, allow that address in the access list
of the proxy.

#### Upstream proxy of a runner image

`pmg-entrypoint.sh` does not give `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY`
of the runner container to PMG, so PMG connects directly to each
destination. To send the connections of PMG through a forward proxy, set
these variables on the runner container:

| Variable | Value |
| --- | --- |
| `PMG_UPSTREAM_PROXY` | The URL of the proxy. It starts with `http://`, `https://`, `socks5://` or `socks5h://`. |
| `PMG_UPSTREAM_NO_PROXY` | Optional. A comma-separated list of host names. PMG connects directly to these hosts and to their subdomains. |

The script gives the values only to PMG, as `HTTPS_PROXY`, `HTTP_PROXY` and
`NO_PROXY`. Job steps keep their own proxy variables. When
`PMG_UPSTREAM_PROXY` is not set or is empty, nothing changes.

**Warning:** Do not name a proxy that runs in the runner container. PMG
redirects the connections of that proxy to itself, and the request loops.
The script stops with an error for `localhost`, an address in `127.0.0.0/8`
and `::1`. It does not find a proxy in the runner container under another
address or name.

PMG sends every outgoing connection through the upstream proxy, except
connections to the hosts of `PMG_UPSTREAM_NO_PROXY`. When the upstream
proxy is down, installs fail. PMG does not connect directly instead. The
upstream proxy must allow all of these hosts:

- The registries.
- Every other host that a job reaches through PMG. This includes a host
  that a proxy in the runner container connects to directly. To keep the
  direct connection, add the host to `PMG_UPSTREAM_NO_PROXY`.
- The SafeDep hosts, for example `community-api.safedep.io`. When the
  upstream proxy refuses a SafeDep host, PMG gets no verdict. In the
  default mode, PMG then allows the install.

A job can use a proxy in the runner container that sends its requests to
the upstream proxy. Add the port of the upstream proxy to the enforced
ports. PMG then gets these requests, checks them, and sends them to the
upstream proxy. Without that port, PMG does not see these requests.

```bash
PMG_UPSTREAM_PROXY=http://proxy.example.com:8888
PMG_UPSTREAM_NO_PROXY=registry.internal.example.com
PMG_PROXY_SERVER_ENFORCE_PORTS=80,443,8888
```

The URL can hold a user name and a password. Every process in the runner
container can read the variable, and this includes job steps. The script
does not print the value.

### Browsers and Encrypted ClientHello

Chromium-based browsers, such as Chrome, put an Encrypted ClientHello (ECH)
extension in every TLS connection. A site that publishes an ECH key in its
DNS `HTTPS` record gets real ECH. The visible server name is then the public
name of the ECH provider, not the name of the site. Any other site gets ECH
GREASE. That is an ECH extension with random content, which keeps servers
tolerant of the extension. The server name stays in plaintext. The proxy
cannot tell GREASE from real ECH, so it drops both. The daemon log has a line
that ends with `no server name to decide on (ech=true)`.

A Chromium browser on the transparent path then fails on every HTTPS site
with `ERR_CONNECTION_CLOSED`. When the browser uses DNS over HTTPS, the
lookup fails the same way. The browser then reports `ERR_NAME_NOT_RESOLVED`.
`curl`, `openssl` and the package managers do not send ECH, and they work.

Each of the next two changes keeps the browser under enforcement.

#### Turn off ECH with a browser policy

The managed policy `EncryptedClientHelloEnabled` turns off real ECH and
GREASE. The switch `--disable-features=EncryptedClientHello` does not. Write
the policy before the browser starts. The directory depends on the build:

| Build | Policy directory |
|-------|------------------|
| Playwright `chromium` (Chrome for Testing) | `/etc/opt/chrome_for_testing/policies/managed` |
| Google Chrome | `/etc/opt/chrome/policies/managed` |

The Chrome for Testing build ignores the Google Chrome directory and
`/etc/chromium/policies/managed`. For Playwright, run as root:

```shell
mkdir -p /etc/opt/chrome_for_testing/policies/managed
echo '{"EncryptedClientHelloEnabled": false}' \
  > /etc/opt/chrome_for_testing/policies/managed/ech-off.json
```

In a GitHub Actions `container:` job, a step can write the file, because the
job container usually runs as root. The policy goes in the container that
runs the browser. On a host runner, write the file with `sudo tee`.

The policy has no effect on the headless shell. Playwright uses the headless
shell by default in headless mode. Run the tests with the full build:

```js
// playwright.config.ts
use: { channel: 'chromium' }
```

#### Use the proxy as the HTTP proxy of the browser

The browser then sends a `CONNECT` request with the host name. The proxy
decides on that name and does not read the ClientHello. The proxy passes a
site that is not a registry through with its real certificate, so the browser
needs no PMG CA. Fix the port with `proxy.server.listen_port` or `--port`,
then give the browser that address:

```js
chromium.launch({ proxy: { server: 'http://127.0.0.1:7777' } })
```

A browser in a container cannot use the redirect listener at `169.254.200.1`
as its proxy, because that listener refuses a direct connection. Use the
policy there.

#### Exempt the browser

`exempt_executables` with the browser path also stops the failure, but the
browser then connects without the proxy. The exemption covers host processes
only, so it does not help a browser in a container.

The policy, the explicit proxy and the redirect listener results come from
tests with Playwright 1.63 and Chrome for Testing 153 on an Ubuntu GitHub
Actions runner, for a browser on the host and in a Docker container.

### Test it before you deploy

Run these on a Linux machine with Docker. If a daemon runs, stop it first.
Start the daemon with the container redirect, and set the trust variables:

```sh
sudo pmg setup cert install --system
sudo pmg proxy start --daemon --enforce --enforce-namespaces redirect
sudo pmg proxy status   # namespaces: redirect (169.254.200.1:<port> from docker0, br-*)
eval "$(sudo pmg proxy env --export)"
```

If the start printed a firewall warning, add the rule it names first.

1. A host process is enforced. Without proxy variables, curl still reaches
   the registry through the proxy.

   ```sh
   env -i /usr/bin/curl -sSv -o /dev/null https://registry.npmjs.org/ 2>&1 | grep issuer
   # issuer: O=SafeDep PMG; CN=SafeDep PMG Proxy CA
   ```

2. A container that connects to a host that is not a registry passes
   through. It needs nothing.

   ```sh
   docker run --rm curlimages/curl -sS https://ifconfig.co
   ```

3. A container that connects to a registry without the PMG CA fails closed,
   and the daemon log names the fix.

   ```sh
   docker run --rm curlimages/curl -sS https://registry.npmjs.org/-/ping
   # curl: (60) SSL certificate ...
   ```

4. With the bundle mounted, the registry works through the proxy, and a
   known-malicious package is blocked.

   ```sh
   docker run --rm -v "$PMG_CA_BUNDLE":/pmg-ca.pem:ro -e CURL_CA_BUNDLE=/pmg-ca.pem \
     curlimages/curl -sS https://registry.npmjs.org/-/ping
   # {}
   docker run --rm -v "$PMG_CA_BUNDLE":/pmg-ca.pem:ro -e CURL_CA_BUNDLE=/pmg-ca.pem \
     curlimages/curl -sS -o /dev/null -w '%{http_code}\n' \
     https://registry.npmjs.org/safedep-test-pkg/-/safedep-test-pkg-0.1.3.tgz
   # 403
   ```

`sudo nft list table inet pmg` shows the rules. After `sudo kill -9 $(pidof
pmg)`, `sudo nft list tables` no longer shows `inet pmg`, and the container
reaches the registry directly.

### Limitations

- An exemption covers a file, not the code that runs in it. Any process can
  start an exempt program with `LD_PRELOAD` and run its own code in it.
- `sudo` bypasses `eligible_users`. See above.
- The proxy decides by name. It drops a redirected TLS connection without
  SNI or with Encrypted ClientHello. Chromium-based browsers send an ECH
  extension in every connection. See [Browsers and Encrypted
  ClientHello](#browsers-and-encrypted-clienthello). A client that connects
  by IP sends no SNI, so the proxy drops its TLS connection. A plain HTTP
  request without a `Host` header gets a 400. A plain HTTP request with an
  IP `Host` passes unless
  the network policy refuses it, for example with `deny_ip_literals: true`.
  The proxy analyzes it only when `proxy.registries` names that IP. A
  registry that clients reach by IP over TLS needs a name. A `skip_destinations`
  entry keeps a host process away from the proxy, but not a container.
- A passed-through TLS connection is dialed by its server name, not by the
  address the client resolved, so a false name cannot steer the daemon.
- A client that pins certificates fails closed on registry hosts.
- The daemon runs as root. A privilege drop after attach is a follow-up.

## Limitations

- `--daemon` works on Unix only. On Windows, `pmg proxy stop` reaches only a
  foreground proxy in the same Windows session. See [Commands](#commands).
- There is no interactive prompt. A flagged package is always blocked. That
  is intended for CI.
- One proxy per state file. On Unix, a second foreground start on the same
  state file fails while one runs. A second `--daemon` start does not start
  a new proxy. It prints the address and pid of the daemon that already
  runs. Then it exits `0`. The flags of the second start do not change the
  running daemon. The second start still checks its network flags and fails
  on a bad flag. With `--enforce`, it also runs the enforcement checks. It
  fails with `EnforceAlreadyActive` when a daemon already enforces the same
  cgroup. Run `pmg proxy stop` first.
- Without `--enforce`, routing depends on the variables, and a process that
  drops or ignores them bypasses the proxy. Use
  [kernel enforcement](#kernel-enforcement-linux) on Linux. For system-wide
  shims on Linux, see [system-install.md](./system-install.md).

## References

- [proxy.md](./proxy.md) is the underlying MITM proxy server
