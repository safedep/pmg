# Configuration

PMG supports local configuration through a configuration file. To create the default configuration file, run:

```bash
pmg setup install
```

To see the configuration file path and activated configuration, run:

```bash
pmg setup info
```

To read only local state, for example for a status screen, add `--local`:

```bash
pmg setup info --json --local
```

With `--local`, PMG reads no keychain, makes no network call for the report and starts no
background cloud sync. The JSON output keeps its shape:

- The `cloud-credentials` check does not run. It has the status `off`, and its message starts with
  `Not checked with --local`. `cloud.credentials` is `not checked with --local`.
- On macOS the trust store of the CA is in the keychain, so the `ca-cert` check does not run.
  `layers.ca.scope` is `unknown`.
- A check that does not run has no effect on `health`.
- PMG loads the cloud policy cache without the tenant check, because the tenant comes from the
  keychain.

`--local` does not stop telemetry. To stop it, set `PMG_DISABLE_TELEMETRY=true`.

To edit configuration file:

```bash
pmg config edit
```

To get a config value (output is JSON):

```bash
pmg config get paranoid
pmg config get cloud.enabled
```

`config get` shows the value from the config file, the template, or a `PMG_*` override.
It can print a `PMG_*` value as a string. It does not show CLI flags.
`config get --system` reads the managed file and ignores `PMG_*` overrides.

To set a scalar config value:

```bash
pmg config set paranoid true
pmg config set dependency_cooldown.days 10
pmg config set cloud.enabled true
```

See [config template](../config/config.template.yml) for the configuration schema.
PMG ignores unknown keys without a warning. Check spelling and nesting after every edit.
A YAML syntax error or a value that PMG cannot decode can discard the whole file.
PMG then uses a compiled-in fallback. Each command prints a warning that names the file, and
`pmg setup doctor` fails the config file check.
This can disable configured sandbox or paranoid protection.
`pmg config set` refuses a value that stops the file from loading, such as `abc` for a duration.
The fallback is not the config template.
It trusts no package and has no sandbox policies.
It also ignores most `PMG_*` overrides.
`PMG_INSECURE_INSTALLATION`, `PMG_DISABLE_TELEMETRY` and `PMG_DISABLE_UPDATE_CHECK` still apply.
[Lockdown](#lockdown) blocks `PMG_INSECURE_INSTALLATION` in all cases.
`pmg config get` prints each key that the file sets. This includes a misspelled key.
After an edit, run it with the key name from the config template and check the value.
If it prints `config not initialized`, PMG could not load the file and uses the compiled-in fallback.
Write durations such as `168h`. `7d` is not valid.

Set custom npm, PyPI, Go, and Cargo endpoints in `proxy.registries`.
Edit this list as YAML with `pmg config edit`.
Registry entries that decode but fail validation cause a fail-closed error.
A wrong YAML shape can fail decoding first and trigger the whole-file fallback above.
An endpoint must be an object such as `- url: https://packages.example.com`, not a plain string.

Invalid registry entries and invalid `sandbox.network_mode` or
`proxy.server.network_mode` values block package-manager, proxy, and sandbox profile commands.
Network modes accept `audit` or `enforce`. An empty value means `audit`.
Package-manager commands, including `pmg npm run`, and `pmg proxy start` refuse to run.
`pmg sandbox exec` and `pmg sandbox profile` commands refuse too.
Repair commands such as `pmg config` and `pmg setup` remain usable.
See [Custom Registries](proxy-mode.md#custom-registries).

## Blocked Packages

`blocked_packages` lists packages that PMG blocks at download, whatever the malware analysis says. A
blocked package wins over `trusted_packages` and over the `PMG_INSECURE_INSTALLATION` environment
variable:

```yaml
blocked_packages:
  - purl: pkg:npm/evil                  # a PURL, or a prefix that ends with "/*" or ".*"
    vers: "vers:npm/>=1.2.0|<2.0.0"     # optional. Not with a version in the PURL
    reason: "IR-2291 credential stealer"  # optional. Shown in the block message
```

An entry that does not parse fails closed, as an invalid `proxy.registries` entry does. On a managed
endpoint only the managed config sets the list.

PMG sees only the downloads that go through its proxy. A package that the package manager installs
from its own cache, such as the npm cache, the pip cache or the pnpm store, is not blocked. After you
add an urgent entry, clear those caches on each machine.

## Cloud Policy

With `cloud.enabled: true`, PMG applies the policy that your security admin sets in SafeDep Cloud:
block entries, trust entries and the dependency cooldown. `cloud.policy` defaults to `true`. To turn
the policy off and keep the other cloud features, set it to `false`:

```bash
pmg config set cloud.policy false
```

With the policy on, PMG reads your SafeDep Cloud credentials when a command starts, and fetches the
policy in the background at most every 5 minutes. Set `cloud.policy: false` to stop both.

- PMG fetches the policy in the background after a command, at most every 5 minutes, also when
  `cloud.auto_sync.enabled` is false. `pmg cloud sync` fetches it at once.
- A new machine has no policy cache, so its first command applies only the PMG config.
- `pmg cloud sync --require-policy` requires a current cloud policy. It fetches the policy when no
  policy applies, and when the 5 minutes since the last fetch have passed. It waits up to 5 seconds
  for the sync lock, then fetches for up to `--timeout`, which defaults to 10 seconds. The command
  fails in these cases:
  - `cloud.enabled` or `cloud.policy` is off.
  - The fetch fails. This includes a fetch that fails while the last policy still applies.
  - Your SafeDep plan does not include the cloud policy.
  - No policy applies after the fetch.
- Run `pmg cloud sync --require-policy` as the first step of a CI job, so the first install of the
  job applies the policy and the job stops when no policy applies. The GitHub Action runs it for
  you. `pmg proxy start` does not need a policy to start. The daemon fetches the policy in the
  background, at most every 5 minutes.
- A block entry and the cooldown do not apply to a package that the package manager installs from
  its own cache. See [Blocked Packages](#blocked-packages).
- PMG keeps the policy in `cloud-policy/` in the config directory. When the fetch fails or you log
  out, PMG keeps the last policy that it applied.
- A block entry of the policy wins over every trust entry, `trusted_packages` and
  `PMG_INSECURE_INSTALLATION`. A trust entry never skips the malware analysis and never allows
  verified malware.
- PMG applies the trust scopes MALWARE and COOLDOWN. PMG ignores the scopes VULNERABILITY,
  LICENSE and NAMED_VULNERABILITY, but it keeps the trust entry. A trust entry with MALWARE and
  LICENSE still waives a malware verdict. PMG drops a trust entry that has no scope it knows, and
  a NAMED_VULNERABILITY entry that lists no vulnerability ids.
- When the policy sets the dependency cooldown, PMG ignores `PMG_DEPENDENCY_COOLDOWN_*` and refuses
  `--skip-dependency-cooldown`. The `dependency_cooldown.skip` list and `trusted_packages` in the
  config still exempt a package from the cooldown. To stop a user from adding an exemption or
  turning off the policy, use a [globally managed config](#globally-managed-configuration) with
  `global_lockdown: true`.
- Under `global_lockdown: true`, the policy does not change a key that the managed config sets. To
  turn off all cloud content on a managed endpoint, set `cloud.policy: false` in the managed config.
- With `cloud.policy` on, PMG ignores the exclusions of the malware analysis. Create trust entries
  instead.

`pmg setup doctor` and `pmg setup info --json` show the applied revision and the age of the cache.

### Where PMG finds the API key

PMG reads the SafeDep Cloud credentials in this order. The first source that has them wins.

1. The file that `PMG_CLOUD_CREDENTIAL_FILE` names. The GitHub Action sets it.
2. `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID`. Set both or neither.
3. The login of the keychain profile that `SAFEDEP_PROFILE` names, or `default`.

`pmg cloud login` saves the key, and the SafeDep CLI and the other SafeDep tools read it from the
same place. The SafeDep user cloud file tells where the key is:

| OS      | User cloud file                                                             |
| ------- | --------------------------------------------------------------------------- |
| Linux   | `$XDG_CONFIG_HOME/safedep/cloud.yml`, default `~/.config/safedep/cloud.yml` |
| macOS   | `~/Library/Application Support/safedep/cloud.yml`                           |
| Windows | `%APPDATA%\safedep\cloud.yml`                                               |

- With `cloud.key_storage: keychain`, or with no file, the key is in the OS keychain. PMG does not
  read the plaintext key file.
- With `cloud.key_storage: file`, the key is in the plaintext key file of the SafeDep CLI. Use it on
  a machine with no OS keychain. PMG does not open the OS keychain.
- The plaintext key file is `safedep/creds.json` in the state directory. The state directory is
  `$XDG_STATE_HOME` when it is an absolute path. Otherwise it is `~/.local/state` on Linux and
  macOS, and `%LOCALAPPDATA%` on Windows. On Linux and macOS, earlier releases kept the file in
  the user config directory. PMG moves it to the state directory when it first opens the key file.
  When the state directory already has the file, PMG uses that file, keeps the old file and warns
  that the old file holds plaintext secrets. Delete the old file. When the move fails, or another
  user owns the old file, PMG uses the old path. On Windows the path did not change.
- When PMG cannot read the file, or `cloud.key_storage` has another value, PMG does not guess where
  the key is. Commands that need the key fail with the error code `InvalidUserCloudFile` and name the
  file. An install uses the community malware analysis. With `cloud.enabled: true`, it prints a
  warning.

`pmg cloud login` says where it saved the key. `pmg setup info` and `pmg setup doctor` name the
keychain or the key file as the source. `pmg cloud login` warns when `SAFEDEP_API_KEY` or
`SAFEDEP_TENANT_ID` is set, because PMG reads the environment before the login.
`pmg cloud logout` clears the login of the keychain profile from the OS keychain and from the
plaintext key file, whatever `cloud.key_storage` says. A key saved before a change of
`cloud.key_storage` does not stay on disk.

When only one of `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID` is set, PMG does not read the login.
Commands that need the key fail with the error code `IncompleteCloudCredentials` and name the fix.
An install uses the community malware analysis. With `cloud.enabled: true`, it prints a warning.

With `cloud.enabled: true` and no credentials, an install uses the community malware analysis and
prints one warning for each run.

`SAFEDEP_TENANT_ID` with no `SAFEDEP_API_KEY` is an error of this kind. PMG does not exchange the
workload identity of a CI job by itself. In GitHub Actions, use the
[GitHub Action](github-action.md), which exchanges it once for the job.

### API key expiry

The keychain records the expiry of an API key that was saved with it. `pmg cloud login` saves a
pasted key with no expiry. When the keychain records an expiry:

- When SafeDep Cloud rejects an expired key, `pmg cloud sync` prints the date of the expiry.
- `pmg cloud sync` prints a warning when it uses a key that expires within 14 days.
- `pmg setup doctor` fails the Cloud credentials check when the key has expired, and warns when
  it expires within 14 days. The check makes no network call.
- `pmg setup info` shows the expiry next to the keychain.

When the keychain records no expiry, `pmg setup doctor` cannot know if the key expired. The check
passes and names the source of the credentials only. `pmg cloud sync` reports the key when SafeDep
Cloud rejects it.

pmg shows the expiry in UTC. pmg does not stop a sync because of the recorded expiry. SafeDep Cloud
decides if it accepts the key.

To replace the key, run `pmg cloud login` with a new API key. When SafeDep Cloud rejects a key,
`pmg cloud sync` names the fix for the source of the key: the keychain, `SAFEDEP_API_KEY` and
`SAFEDEP_TENANT_ID`, or the file that `PMG_CLOUD_CREDENTIAL_FILE` names.

## SafeDep Threat Intel bundle

The bundle is a local copy of the packages that SafeDep verified as malware. PMG blocks a package
in the bundle without a call to SafeDep Cloud, so the block also works when SafeDep Cloud is down.

```bash
pmg config set cloud.malysis_bundle true
pmg cloud sync
```

`cloud.malysis_bundle` defaults to `false`. `PMG_CLOUD_MALYSIS_BUNDLE` sets it for one process.

- A bundle hit blocks the package as verified malware. A miss continues to the malware analysis
  as before. The bundle never allows a package.
- A block entry of the policy wins over the bundle. `PMG_INSECURE_INSTALLATION` and
  `trusted_packages` allow the package before PMG reads the bundle.
- A download needs `cloud.enabled: true` and a SafeDep plan that includes the bundle. Without the
  plan, `pmg cloud sync` prints a warning and does not fail. PMG reads a bundle that is on disk
  also when `cloud.enabled` is `false`.
- A new machine has no bundle until its first download. Run `pmg cloud sync` after you turn the
  bundle on.
- PMG checks the SHA-256 that SafeDep Cloud sends for each download. PMG refuses a bundle revision
  below the one it holds. When a download fails, PMG keeps the old bundle and it continues to block.
- PMG does not expire a bundle. An old bundle continues to block the packages that it holds.

### Refresh

- PMG refreshes the bundle in the background after a command, when the refresh is due.
  `cloud.malysis_bundle_refresh_interval` sets the interval. It defaults to `1h`, and the minimum
  is `15m`. After a failed refresh, PMG tries again after 5 minutes.
- A command reads the bundle when it starts. A new bundle applies from the next command. The
  daemon of `pmg proxy start` loads a new bundle while it runs.
- `pmg cloud sync` downloads the bundle at once. `pmg cloud sync --require-malysis-bundle` uses the
  bundle on the machine when the last refresh succeeded within the interval. Otherwise it downloads
  the bundle. The command fails if bundle sync is disabled or the required refresh fails.
  The GitHub Action runs it before the first install when its `malysis-bundle` input is `true`.

PMG records the result of the last refresh in `malysis-bundle.lastrun`: `ok`, `failed` or
`unavailable`. `unavailable` means that SafeDep Cloud did not serve a bundle, because the plan does
not include it or the PMG version is too old. `pmg setup doctor` shows the revision of the bundle.
It warns when the last refresh failed, when SafeDep Cloud did not serve a bundle, and when the
bundle is more than 7 days old.

If PMG holds a revision above the revision of SafeDep Cloud, for example after you copy a state
directory from another machine, PMG refuses each download. `pmg cloud sync` then names the two
revisions. Delete the `malysis-bundle` directory, then run `pmg cloud sync`.

## Environment Variables

Use environment variables to override scalar values or lists of scalars for one process.
Lists of objects, such as `trusted_packages`, `dependency_cooldown.skip`, and
`proxy.registries`, need YAML. Environment strings cannot represent those object lists.
A decode failure can trigger the whole-file fallback described above.

**Format:** `PMG_<KEY>` where the key is the config key uppercased, with nested keys joined by `_`.

| Config key                    | Environment variable              |
| ----------------------------- | --------------------------------- |
| `paranoid`                    | `PMG_PARANOID`                    |
| `proxy.install_only`          | `PMG_PROXY_INSTALL_ONLY`          |
| `proxy.server.profile` | `PMG_PROXY_SERVER_PROFILE` |
| `proxy.server.network_mode` | `PMG_PROXY_SERVER_NETWORK_MODE` |
| `proxy.server.enforce.enabled` | `PMG_PROXY_SERVER_ENFORCE_ENABLED` |
| `proxy.server.enforce.ports` | `PMG_PROXY_SERVER_ENFORCE_PORTS` (comma-separated) |
| `proxy.server.enforce.eligible_users` | `PMG_PROXY_SERVER_ENFORCE_ELIGIBLE_USERS` (comma-separated) |
| `proxy.server.enforce.exempt_users` | `PMG_PROXY_SERVER_ENFORCE_EXEMPT_USERS` (comma-separated) |
| `proxy.server.enforce.exempt_executables` | `PMG_PROXY_SERVER_ENFORCE_EXEMPT_EXECUTABLES` (comma-separated) |
| `proxy.server.enforce.skip_destinations` | `PMG_PROXY_SERVER_ENFORCE_SKIP_DESTINATIONS` (comma-separated) |
| `proxy.server.enforce.cgroup` | `PMG_PROXY_SERVER_ENFORCE_CGROUP` |
| `proxy.server.enforce.deny_udp` | `PMG_PROXY_SERVER_ENFORCE_DENY_UDP` |
| `proxy.server.enforce.namespaces.mode` | `PMG_PROXY_SERVER_ENFORCE_NAMESPACES_MODE` |
| `verbosity`                   | `PMG_VERBOSITY`                   |
| `skip_event_logging`          | `PMG_SKIP_EVENT_LOGGING`          |
| `sandbox.enabled`             | `PMG_SANDBOX_ENABLED`             |
| `dependency_cooldown.enabled` | `PMG_DEPENDENCY_COOLDOWN_ENABLED` |
| `cloud.enabled`               | `PMG_CLOUD_ENABLED`               |
| `cloud.malysis_bundle`        | `PMG_CLOUD_MALYSIS_BUNDLE`        |
| `disable_update_check`        | `PMG_DISABLE_UPDATE_CHECK`        |

A variable for a list key replaces the whole list. The `--enforce-*` flags of `pmg proxy start`
add to a list instead. See [persistent-proxy.md](persistent-proxy.md#policy-from-the-command-line).

The legacy flat key `proxy_install_only` is still supported when the `proxy:` section does not exist in the config file.

Proxy interception cannot be disabled.
Package-manager commands refuse `proxy.enabled: false` and `PMG_PROXY_ENABLED=false`.
Legacy `proxy_mode: false` and `PMG_PROXY_MODE=false` cause this error only when the file
has no `proxy:` section. Lockdown ignores these environment overrides.
These checks do not make `pmg config`, `pmg setup`, or `pmg proxy start` reject the same legacy keys.
See [Proxy Mode](proxy-mode.md#removed-disabling-proxy-interception).

**Example:**

```bash
# Enable paranoid mode without editing the config file
PMG_PARANOID=true pmg npm install express

# Skip the proxy for known non-download commands
PMG_PROXY_INSTALL_ONLY=true pmg npm install express
```

Paranoid mode blocks suspicious packages instead of asking for confirmation.
It also blocks registry GET and HEAD requests when an enabled registry parser fails.
It also blocks artifact requests with an incomplete package identity.
It also blocks a package when PMG cannot get a malware verdict, for example when the malware analysis service is down.
PMG sends HTTP 503 for that block, so the user can retry the install.
Insecure installation turns off these blocks.
See [registry identity policy](proxy-mode.md#how-pmg-identifies-a-package) for exceptions, and [When the malware analysis fails](proxy-mode.md#when-the-malware-analysis-fails).

**Precedence (highest to lowest):**

1. CLI flags
2. Environment variables (`PMG_*`)
3. Config file (`config.yml`)
4. Config template

Under a [globally managed config](#globally-managed-configuration) with `global_lockdown` enabled, PMG disables `PMG_*` and managed-flag overrides.

**Limitation**

- `config set` can set a key of the template that the config file does not have.
  It adds the top-level section of that key from the template, such as `cloud`, and only that section.
  It keeps your other values and comments. A key that the template does not have returns
  a "key not found" error.
- `config set --system` does not merge the template into the managed config. It adds a missing
  key only under a section that the managed config has. Add other keys with `pmg config edit --system`.
- Lists and maps need `config edit`. `config set` updates existing scalar nodes only.
  Boolean values must be `true` or `false`. Integer nodes require integers.
  A string assignment does not validate the setting's semantics before writing it.

## Which file a command reads

`pmg config path` prints the active config file and why PMG chose it:

```
/home/alice/.config/safedep/pmg/config.yml (user)
  ignored by a root daemon: it reads /root/.config/safedep/pmg/config.yml, or /etc/safedep/pmg/config.yml when that exists
```

The source is one of `user`, `root per-user`, `PMG_CONFIG_DIR` or `managed`. A command under
`sudo` reads root's own per-user file, not the file of the user who ran `sudo`, when no managed
file applies and `PMG_CONFIG_DIR` is not set in its environment. A root daemon such as `sudo pmg proxy start --enforce`
therefore does not see edits a user makes with `pmg config edit`. `pmg proxy status` names the
file the daemon loaded.

| Platform | User configuration | Default event logs |
|---|---|---|
| macOS | `~/Library/Application Support/safedep/pmg/config.yml` | The config directory's `logs/` |
| Linux | `$XDG_CONFIG_HOME/safedep/pmg/config.yml`, or `~/.config/safedep/pmg/config.yml` | The config directory's `logs/` |
| Windows | `%APPDATA%\safedep\pmg\config.yml` | `%LOCALAPPDATA%\safedep\pmg\logs` |

`PMG_CONFIG_DIR` replaces the user config directory.
An explicit override also relocates event logs beneath it, unless `PMG_STATE_DIR` is set.
Default Windows event logs use local data rather than roaming configuration.

### State directory

PMG writes some files at run time, not only when you change the configuration.
By default, these files are in the config directory and in the cache directory.
`PMG_STATE_DIR` moves all of them to one directory.

| File | Default location | With `PMG_STATE_DIR` |
|---|---|---|
| Event logs (`logs/`) | The config directory, or local data on Windows | `$PMG_STATE_DIR/logs` |
| Cloud sync queue, lock and timestamps (`cloud-sync.*`, `cloud-checkin.lastrun`) | The config directory | `$PMG_STATE_DIR` |
| Cloud policy cache (`cloud-policy/`, `cloud-policy.lastrun`) | The config directory | `$PMG_STATE_DIR` |
| SafeDep Threat Intel bundle (`malysis-bundle/`, `malysis-bundle.lock`, `malysis-bundle.lastrun`) | The config directory | `$PMG_STATE_DIR` |
| Proxy state file and daemon log (`proxy-state.json`, `proxy.log`) | The cache directory | `$PMG_STATE_DIR` |

When `PMG_STATE_DIR` is not set, every file stays in its default location.
The verdict database (`localdb/`) and the sandbox violation reports (`sandbox/violations/`) stay in the cache directory.
PMG does not move existing files into `PMG_STATE_DIR`.
Without sudo, a process that starts with a new `PMG_STATE_DIR` has no cloud policy cache until its next fetch.
Events that a run without the variable queued stay in the config directory.
Under sudo, PMG reads the cloud policy cache of the user who ran sudo, then its own.
When `PMG_STATE_DIR` is set, PMG reads `$PMG_STATE_DIR/cloud-policy` first, then the cache of the user who ran sudo.
Use `PMG_STATE_DIR` when two processes must read one configuration but must not share run-time files.
For example, a CI job and a root proxy daemon can read one config directory, and each can write to its own state directory.
The user that runs PMG must be able to write to `PMG_STATE_DIR`.
`pmg setup` still writes the config file, the shell rc file and the CA to the config directory.

PMG keeps a queued event until SafeDep Cloud accepts it. PMG drops an event that SafeDep Cloud
refuses, except an event over the quota, which stays in the queue. When your SafeDep plan does not
include event sync, PMG drops every queued event.

Sudo can remove cloud credentials and CI or Kubernetes context from the environment.
The managed file can hold settings. It does not replace those credentials or context variables.
Preserve only the variables a root process needs under the host's sudo policy.
For example, `sudo --preserve-env=SAFEDEP_API_KEY,SAFEDEP_TENANT_ID pmg cloud sync`
passes cloud credentials but does not preserve the rest of the invoking user's environment.

To configure a machine-wide baseline for a root daemon, use the managed config. `--system` on `pmg config edit`, `config set`
and `config get` works on it:

```bash
sudo pmg config edit --system
sudo pmg config set --system proxy.server.enforce.deny_udp false
pmg config get --system proxy.server.enforce.ports
```

`edit` and `set` need root and create the file from the template when it is missing, with the
same ownership checks as `pmg setup install --system`.
On Windows, use an administrator terminal and omit `sudo`. `get` works for any user.
Creating this file changes configuration for every account on the machine.
PMG then ignores each user's per-user file.
Use `--system` only for an intended machine-wide baseline. Under `sudo`
without `--system`, `edit` and `set` refuse and name both files, instead of changing root's
per-user config in silence. When a managed config exists, they refuse without `--system` for
every user, and tell root to add the flag.

## Globally Managed Configuration

For centrally managed or fleet deployments, PMG can read an OS-level **global config file**. When this file exists, it is authoritative: PMG uses it and ignores the per-user `config.yml` (the two are never merged). An administrator ships a machine-wide baseline this way, and can lock it (see [Lockdown](#lockdown)) to forbid user overrides.

**Paths** (used when the file is present):

| OS      | Global config path                                    |
| ------- | ----------------------------------------------------- |
| macOS   | `/Library/Application Support/safedep/pmg/config.yml` |
| Linux   | `/etc/safedep/pmg/config.yml`                         |
| Windows | `%PROGRAMDATA%\safedep\pmg\config.yml`                |

Check whether a global config is active with `pmg setup info`:

```bash
pmg setup info
# Config Source: global            <- global config, overrides allowed
# Config Source: global (locked)   <- global config with lockdown enabled
# Config Source: user              <- per-user config in effect
```

### Behavior

Whenever a global config file is present and only the system account can change it:

- **It is authoritative.** PMG ignores the per-user `config.yml`. The file may be **partial**. Keys it does not set fall back to the values in the [config template](../config/config.template.yml), not to a user's values.
- **Profile paths start next to the global file.** A relative `policy_templates` path resolves there.
  A relative `sandbox.policies.<pm>.profile` path tries that directory first.
  Without lockdown, it can fall back to the working directory or a user profile.
  Under lockdown, PMG excludes both user-controlled sources.
- **`config set` and `config edit` fail.** They return an error stating the config is globally managed. To change it, deploy an updated file at the OS path, which is root-owned and not writable by users, or run `sudo pmg config edit --system` (see below).
- **`pmg setup install` skips the per-user config.** It still creates shell aliases and shims per user.

By default a user can still override the global config's values at runtime through `PMG_*` environment variables and CLI flags. Enable lockdown to forbid that.

PMG rejects a managed path that another account can change or that the account cannot reach.
It then uses the per-user file, and lockdown does not apply.
Each command prints a warning. `pmg setup doctor` fails.
On Unix, root must control the file and its path. Sticky ancestors and read-only mounts
have specific exceptions. The two immediate parent directories have stricter checks.
On Windows, Administrators or SYSTEM must own the file and its two parent directories.
See [Configuration permissions](system-install.md#configuration) for the full rules.

### Lockdown

Add `global_lockdown: true` to the global config to enforce it:

```yaml
# Only meaningful in the global config file.
global_lockdown: true
```

Write `global_lockdown` as the YAML boolean `true`.
Quoted `"true"`, `yes`, and `1` do not enable it. PMG shows no warning.
Check the lockdown state with `pmg config path` or `pmg setup info`.

When lockdown is on:

- **CLI flags that would change a managed value fail fast.** For example, `pmg --sandbox=false ...` or `pmg --paranoid ...` errors out instead of overriding policy. Governed flags: `--paranoid`, `--skip-event-log`, `--sandbox`, `--sandbox-enforce`, `--sandbox-profile`, `--sandbox-allow`, `--skip-dependency-cooldown`. Operational flags such as `--dry-run` keep working.
- **Configuration environment overrides do not apply.** This includes `PMG_INSECURE_INSTALLATION`,
  which otherwise bypasses malware blocking. `PMG_SANDBOX_DRIVER` and `PMG_DISABLE_TELEMETRY`
  still apply.
- **PMG takes no endpoint ID from the environment.** `SAFEDEP_ENDPOINT_ID`, `PMG_CLOUD_ENDPOINT_ID`
  and the CI and Kubernetes variables do not apply, so the user cannot move the endpoint. See
  [Endpoint identity](#endpoint-identity).
- **Project overlays do not apply.** PMG ignores saved overlays and refuses `pmg sandbox allow`.
- **A sandbox profile resolves from managed locations only.** `sandbox.policies.<pm>.profile` and a parent a profile inherits resolve to a built-in profile, a template of the global config, an absolute path, or a path next to the global config file. PMG does not read the user profile directory, the user preset directory or the working directory, because the user writes them.

Subcommand flags have separate rules. `pmg proxy start` and `pmg sandbox exec` refuse
flags that widen a locked policy. Narrowing rules can still be added.
Operational listen flags such as `--host` and `--port` remain usable.
See [Proxy policy overrides](persistent-proxy.md#network-policy) and
[Exec network rules](sandbox-exec.md#network).

PMG reads `global_lockdown` directly from the global file.
Environment variables and CLI flags cannot change this switch.
If a trusted path's file is unreadable or its YAML cannot be parsed, PMG treats it as locked
and uses the compiled-in fallback. A file that parses but cannot decode uses the compiled-in fallback and retains only the
lockdown state that the YAML boolean selected.
In these cases each command prints a warning, and `pmg setup doctor` fails with the reason.
A path that fails the ownership or reachability check is ignored instead, as described above.
Invalid decoded registries and network modes fail closed.
`PMG_CONFIG_DIR`, `PMG_CACHE_DIR` and `PMG_STATE_DIR` can relocate user state but cannot replace a managed file.

### Precedence

| Mode                                   | Effective order (highest to lowest)                                        |
| -------------------------------------- | -------------------------------------------------------------------------- |
| No global config                       | CLI flags > `PMG_*` env > per-user `config.yml` > config template          |
| Global config, no lockdown             | CLI flags > `PMG_*` env > global config > config template                  |
| Global config, `global_lockdown: true` | global config > config template (env and managed-flag overrides refused)   |

### Deploying via MDM

Scripts to install or update PMG and deploy a global config across a macOS, Linux or Windows fleet (Jamf, Mosyle, Kandji, Intune, JumpCloud) live in [`scripts/mdm`](../scripts/mdm). Bundle a `config.yml` next to the scripts. The installer places it at the global path, and the uninstaller removes it. See the [`scripts/mdm` README](../scripts/mdm/README.md) for details.

## System Install (Linux and Windows)

See [System Install](system-install.md) for system shims, PATH, permissions, and runtime data.

## Endpoint identity

PMG groups its cloud events under an endpoint identity. By default PMG uses the machine identity. Set an explicit identity with `cloud.endpoint_id` (or `PMG_CLOUD_ENDPOINT_ID`). PMG also derives a stable identity in CI and Kubernetes.

PMG, vet and the other SafeDep tools use the same rules, so the tools on one host report as one
endpoint. To name the endpoint of every SafeDep tool at once, set `SAFEDEP_ENDPOINT_ID`, for example
in the start script of a runner or a VDI pool. Under [lockdown](#lockdown), PMG ignores the
variable. Write the ID to the endpoint ID file instead.

A shared fleet baseline should normally leave `cloud.endpoint_id` empty.
Set the same value on many hosts only when you want them to be one endpoint.
To keep hosts separate, leave it empty or set a distinct value on each host.

Precedence (highest to lowest):

1. The configured `cloud.endpoint_id` or `PMG_CLOUD_ENDPOINT_ID`.
2. `SAFEDEP_ENDPOINT_ID`.
3. `cloud.endpoint_id` in the SafeDep user cloud file, which the SafeDep CLI writes.
4. A hosted CI identity.
5. A Kubernetes identity.
6. The machine identity.

The user cloud file names the endpoint for every shell and scheduled job of the user, also with no
`SAFEDEP_ENDPOINT_ID`. When PMG cannot read the file, or its `cloud.endpoint_id` is not valid, each
PMG command that checks in stops with the error code `InvalidUserCloudFile`. The error names the
file. A `cloud.key_storage` that is not valid does not stop it, because the endpoint ID does not
need the key. PMG does not read the file when `PMG_CLOUD_ENDPOINT_ID` or `SAFEDEP_ENDPOINT_ID` is
set.

Under [lockdown](#lockdown), PMG takes no endpoint ID from the environment. The user sets the
environment, so it must not move a locked endpoint to the policy of another endpoint. PMG ignores
`PMG_CLOUD_ENDPOINT_ID`, `SAFEDEP_ENDPOINT_ID`, the user cloud file and the CI and Kubernetes
identities. Precedence under
lockdown (highest to lowest):

1. `cloud.endpoint_id` in the global config.
2. The endpoint ID file that the administrator writes:
   - Linux: `/etc/safedep/endpoint-id`
   - macOS: `/Library/Application Support/safedep/endpoint-id`
   - Windows: `%ProgramData%\safedep\endpoint-id`
3. The machine identity.

The endpoint ID file holds one ID. PMG removes white space around it and a leading byte order
mark. Give each machine of a pool whose machines share a cloned machine identity its own file.
Otherwise the pool reports as one endpoint. PMG does not check an ignored variable, so a value that
is not valid does not stop PMG.

The administrator account must control the file. On Linux and macOS, root owns the file, its
folder and each folder above it. No group or other account can write them, except a sticky folder
above the folder of the file. PMG refuses a file that an account other than root can write, for example a
root-owned file with mode `0664`. On Windows, Administrators or SYSTEM own the file, its folder and
the folder above it. No other account can change or delete the file or its folder. The file and
the two folders are not a link or a junction. On macOS, PMG does not read access control lists
(ACLs). Do not give another account write access to the file or its folders through an ACL.

Under lockdown with `cloud.enabled: true` and no `cloud.endpoint_id`, an endpoint ID file that is
not valid, that PMG cannot read, or that another account can change stops each PMG command with the
error code `InvalidEndpointID`.
The `pmg setup` and `pmg config` commands still run. The commands that do not check in also run:
`pmg version`, `pmg completion`, `pmg cloud login`, `pmg cloud logout`, `pmg proxy stop` and
`pmg proxy status`. The Endpoint id
check of `pmg setup doctor` shows the cause. It also warns when lockdown ignores an ID from the environment, and names the
file.

On Windows, every user can create a folder or a file in `%ProgramData%`. The MSI and the MDM
script run `pmg setup install --system`. When another account controls `%ProgramData%\safedep`,
the install moves that folder, with all that is in it, to
`%ProgramData%\safedep.untrusted-<UTC time>-<random>`, and says so. Then it creates a new
`%ProgramData%\safedep`. Administrators own the new folder, SYSTEM and Administrators have full
control, users have read access, and the folder does not inherit entries. PMG does not use the moved
folder. If an administrator put files there, such as `cloud.yml` or `endpoint-id`, check each file
and copy it back. If a program keeps the folder open, the install stops and does not change the folder.
Close the program, or delete the folder, and run the install again.

An empty `SAFEDEP_ENDPOINT_ID` is the same as an unset one. PMG checks `SAFEDEP_ENDPOINT_ID` and
the identity that PMG derives in CI or in Kubernetes. A valid ID has 1 to 200 characters and no
white space, control character or format character. PMG does not check the configured
`cloud.endpoint_id` or `PMG_CLOUD_ENDPOINT_ID`. PMG sends that value as written. With
`cloud.enabled: true`, an ID that fails the check stops each PMG command with the error code
`InvalidEndpointID`, before PMG checks in. The error names the variable and the rule. PMG does
not fall back to the machine identity, because machines that share a cloned machine identity would
then report as one endpoint. The `pmg setup` and `pmg config` commands still run, so you can set
`cloud.endpoint_id` to repair the ID. The commands that do not check in also run: `pmg version`,
`pmg completion`, `pmg cloud login`, `pmg cloud logout`, `pmg proxy stop` and `pmg proxy status`.
The Endpoint id
check of `pmg setup doctor` shows the cause.

A host with no machine identity, such as a container with no `/etc/machine-id`, needs an endpoint
ID. With `cloud.enabled: true` and no ID, each PMG command that checks in stops with the error code
`InvalidEndpointID`. Set `SAFEDEP_ENDPOINT_ID` or `PMG_CLOUD_ENDPOINT_ID` to the name of the
endpoint, or set `cloud.endpoint_id` in the SafeDep user cloud file. Under `global_lockdown`, the
administrator sets `cloud.endpoint_id` in the managed config or writes the endpoint ID file.

### Context of each event

Each cloud event carries the context that PMG detects once for each command:

- In CI: the provider, the run ID, the repository, the branch, the commit, the actor, the pull
  request number and the other values of the provider, such as the workflow name.
- In Kubernetes: the cluster, the namespace, the workload name and kind, the Pod name and the Pod UID.
- In a command that an AI coding agent starts: the agent name, and the session ID when the agent
  sets one. PMG detects `claude-code`, `codex`, `gemini`, `opencode`, `pi-agent`, `openclaw`,
  `command-code`, `devin` and `cursor` from the variables that each agent sets. When two agents
  set their variables, PMG uses the first agent in this list.

### GitHub Actions

PMG without the action derives `gh:<owner>/<repo>` on hosted GitHub Actions runners.
This is the automatic hosted-CI provider currently supported.
A self-hosted runner keeps machine identity, or gets Kubernetes workload identity in a Pod.
Set an explicit ID for an ephemeral fleet that needs another stable grouping.

With `api-key`, the `safedep/pmg` action sets the same `gh:<owner>/<repo>` ID.
The action also sets this ID on a self-hosted runner.
With OIDC, SafeDep Cloud sets the endpoint ID from the claims of the ID token.
When the exchanged credential names an endpoint ID, the action exports it as `PMG_CLOUD_ENDPOINT_ID`.
That ID wins over `SAFEDEP_ENDPOINT_ID`.
When the job sets `SAFEDEP_ENDPOINT_ID`, the action sets no default.
PMG then uses `SAFEDEP_ENDPOINT_ID`, unless `cloud.endpoint_id` in `config-file` or `PMG_CLOUD_ENDPOINT_ID` sets an ID.
Its `endpoint-id` input overrides that default.
That exported value overrides `cloud.endpoint_id` in `config-file` unless lockdown ignores overrides.
Under lockdown, PMG ignores `SAFEDEP_ENDPOINT_ID`, the `endpoint-id` input and the `gh:<owner>/<repo>` ID.
See [Endpoint identity](#endpoint-identity).
Use the action input when configuring this identity.
See [GitHub Action](github-action.md) to set the input or to keep the old ID after an upgrade.

### Kubernetes

PMG derives a stable identity for each workload, so you do not set `cloud.endpoint_id` per workload.
The identity contains the cluster name from `KUBE_CLUSTER_NAME` when it is set, the namespace and the workload name.
It has one of these forms:

- `k8s:<namespace>/<workload>`
- `k8s:<cluster>/<namespace>/<workload>`

A `/` in the cluster, the namespace or the workload name becomes `%2F`, and a `%` becomes `%25`.
The identity does not contain the workload kind.
A Deployment and a StatefulSet with the same workload name in one namespace get the same identity.
To keep two such workloads separate, give each a different `KUBE_WORKLOAD_NAME`, or set an explicit ID on each.

PMG detects Kubernetes from `KUBERNETES_SERVICE_HOST`, the service-account namespace file,
or `KUBE_NAMESPACE` together with `KUBE_POD_NAME` or `KUBE_WORKLOAD_NAME`.
The namespace file takes precedence over `KUBE_NAMESPACE`.
Without a namespace, PMG cannot derive a workload ID and keeps machine identity.
Pods without the namespace file must provide `KUBE_NAMESPACE` to retain workload grouping.

The `KUBE_*` variables are a PMG convention, not automatic Kubernetes environment. A platform team injects them through the Downward API for explicit context or a stable workload name.

| Variable             | Purpose                                | Downward API field             |
| -------------------- | -------------------------------------- | ------------------------------ |
| `KUBE_NAMESPACE`     | Namespace                              | `metadata.namespace`           |
| `KUBE_POD_NAME`      | Pod name                               | `metadata.name`                |
| `KUBE_POD_UID`       | Pod UID                                | `metadata.uid`                 |
| `KUBE_WORKLOAD_NAME` | Stable workload name                   | set to the workload name       |
| `KUBE_WORKLOAD_KIND` | Workload kind (for example Deployment) | set to the workload kind       |
| `KUBE_CLUSTER_NAME`  | Cluster name                           | set for a multi-cluster tenant |

```yaml
env:
  - name: KUBE_NAMESPACE
    valueFrom: { fieldRef: { fieldPath: metadata.namespace } }
  - name: KUBE_POD_NAME
    valueFrom: { fieldRef: { fieldPath: metadata.name } }
  - name: KUBE_WORKLOAD_NAME
    value: checkout
```

Set `KUBE_WORKLOAD_NAME` for a stable identity.
Otherwise PMG derives it from `KUBE_POD_NAME`, or from the Pod hostname.
If it cannot recognize a generated controller suffix, it uses the full Pod name
and writes a diagnostic log warning. Normal output does not show that warning.

PMG removes only a suffix that Kubernetes generates. Set `KUBE_WORKLOAD_KIND` to remove the suffix
of that kind only:

- `DaemonSet` removes the random suffix of five characters.
- `StatefulSet` removes the ordinal.
- `Pod` keeps the full Pod name.

A StatefulSet whose name ends in a number or in a segment of 6 to 10 generated characters, such as
`db-245678`, must set `KUBE_WORKLOAD_KIND` or `KUBE_WORKLOAD_NAME`. A DaemonSet whose name ends in
such a segment, such as `scanner-2026`, must do the same.
