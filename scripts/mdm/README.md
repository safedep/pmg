# PMG MDM Scripts

Deploy and remove [PMG](https://github.com/safedep/pmg) on macOS, Linux and Windows fleets through an MDM (Jamf, Mosyle, Kandji, Intune, JumpCloud).

## Layout

| Directory | Purpose |
| --- | --- |
| `macos/` | macOS deployment scripts: `lib_macos.sh`, `pmg_setup_install_macos.sh`, `pmg_uninstall_macos.sh` |
| `linux/` | Linux deployment scripts: `lib_linux.sh`, `pmg_setup_install_linux.sh`, `pmg_uninstall_linux.sh` |
| `windows/` | Windows deployment scripts: `lib_windows.ps1`, `pmg_setup_install_windows.ps1`, `pmg_uninstall_windows.ps1` |
| `standalone/` | Generated single-file installers and uninstallers for MDM policies that accept one script |
| `lib/` | Shared engine for the standalone generators and test helpers |
| `tests/` | Test scripts and E2E helpers |
| `generate_standalone_macos.sh` | Regenerates macOS standalone scripts; optionally embeds `config.yml` and cloud credentials |
| `generate_standalone_linux.sh` | Regenerates Linux standalone scripts; optionally embeds `config.yml` and cloud credentials |
| `generate_standalone_windows.sh` | Regenerates Windows standalone scripts; optionally embeds `config.yml` and cloud credentials |
| `config.yml` *(optional)* | When present in the package, the install script deploys it as the machine-wide globally managed config |

For a multi-file MDM deployment, install the shared lib and both entry scripts as sibling files at a fixed path. Add an optional sibling `config.yml` for globally managed config. On Windows, add a sibling `pmg.exe` from the release zip, or the installer downloads the release.

**Windows MDM deployment requires PMG v0.29.0 or later.** This applies to both downloaded and bundled binaries. Older stable releases do not support `pmg setup install --system` on Windows.

**On Windows, Administrators or SYSTEM must own the sibling `pmg.exe` when the installer runs.** The installer checks ownership before copying the binary. It stops with `pmg.exe is not owned by Administrators or SYSTEM` if another account owns the file. Running the installer as SYSTEM does not change this requirement.

For an MDM policy that accepts only one script, use the generated scripts in `standalone/`. Do not upload the shared lib separately.

## Execution model

PMG writes two kinds of state, and the scripts handle each:

- **Machine scope**: the `pmg` binary (`/usr/local/bin` on macOS and Linux; Homebrew on macOS). Needs root. On Windows the binary is `%ProgramFiles%\safedep\pmg\pmg.exe`, and `pmg setup install --system` adds machine-wide shims and a managed config. Needs SYSTEM or an administrator.
- **User scope**: config, aliases, shims, and credentials are per-user. On macOS they live under `~/Library/Application Support/safedep/pmg` and the login Keychain. On Linux they live under `~/.config/safedep/pmg` and the Secret Service keyring. On Windows they live under `%APPDATA%\safedep\pmg`, `%LOCALAPPDATA%\safedep\pmg` and Credential Manager. Credential access needs the user's active session.

The scripts detect how the MDM invoked them:

- **As root** (typical MDM): the script installs or removes the binary machine-wide, then runs the per-user steps for every local human account, each in its own context via `sudo -u`. Credential steps run in the user's session: `launchctl asuser` on macOS, `DBUS_SESSION_BUS_ADDRESS` on Linux.
- **As the logged-in user** (an MDM "run as current user" payload, or a person running it by hand): the per-user steps cover that user, and machine-scope steps elevate with `sudo`.

On macOS, Homebrew can't run as root, so the script runs brew commands as the owner of the Homebrew install. On Linux, the binary always comes from the GitHub release tarball.

Windows differs from the Unix scripts. The system install covers every account through the machine `PATH` and the managed config, so the script runs no per-user `pmg setup install`. Windows has no `sudo -u`. To run `pmg cloud login` as a user, the script registers a temporary scheduled task for that user, runs it, waits for it, and deletes it. The task's work directory lives under `%PROGRAMDATA%\safedep\pmg\mdm`, which the system install owns, with an ACL for SYSTEM, Administrators and that user. That works only for a logged-on user. A logged-off user has no logon token, so their credentials are not stored and their data is not synced. The next run of the installer or `--cloud-sync-only` covers them once they are logged on. Local and Entra ID accounts are both targets.

## Install

Deploy the shared lib in the same directory as the entry scripts. They source it at runtime and fail without it.

```sh
# Install PMG without cloud credentials
sudo ./pmg_setup_install_macos.sh   # macOS
sudo ./pmg_setup_install_linux.sh   # Linux
```

```powershell
# Windows, from a terminal started as administrator
.\pmg_setup_install_windows.ps1
```

The install script:

1. Installs or updates `pmg` (Homebrew on macOS if present; otherwise the GitHub release archive with SHA-256 verification). On Windows, a sibling `pmg.exe` is installed in place of a download, and `PMG_VERSION` selects a release tag.
2. If the package includes a `config.yml`, installs it as the globally managed config (see below).
3. Runs `pmg setup install` for each target user to create aliases and shims (and a per-user config, unless a globally managed config is active). On Windows, runs `pmg setup install --system` once instead.
4. If both cloud variables are set, stores credentials and attempts `pmg cloud sync` for each target user. On Windows, these steps run for logged-on users only.

Without a managed config, cloud setup runs `pmg config set cloud.enabled true`. It stores credentials in the keychain when the user has an active session. It then runs cloud sync with the credentials from the environment.

An inactive session prevents keychain storage. It does not prevent cloud sync. A cloud login or cloud sync failure is nonfatal during installation.

### Windows cloud setup

**When you supply cloud credentials on Windows, also supply a `config.yml` with `cloud.enabled: true`.** This applies to both runtime environment variables and embedded credentials.

The Windows system install always writes a managed config. Credentials alone do not enable cloud sync, and `pmg config set cloud.enabled true` refuses to change a managed config.

Add this setting to your deployment's `config.yml`:

```yaml
cloud:
  enabled: true
```

Keep your other policy settings in that file. The installer replaces the managed config with the bundled file.

- For a multi-file deployment, place `config.yml` beside `pmg_setup_install_windows.ps1` and `lib_windows.ps1`.
- For a standalone deployment, pass `--config /path/to/config.yml` to `generate_standalone_windows.sh`. See [Cloud credentials](#cloud-credentials) for an example.

The normal installer can exit successfully even when cloud sync fails because it is disabled. A successful MDM install status does not confirm cloud setup. After installation, check `pmg config get cloud.enabled` and run `pmg cloud sync` in a logged-on user's session with credentials configured.

Safe updates through `config set --system` are tracked in [issue #476](https://github.com/safedep/pmg/issues/476). That command is not available yet.

## Cloud sync only

Use `--cloud-sync-only` to skip installation and setup. The script checks for an existing PMG installation and runs `pmg cloud sync` for each target user.

```sh
SAFEDEP_API_KEY=... SAFEDEP_TENANT_ID=... \
  sudo ./pmg_setup_install_macos.sh --cloud-sync-only

SAFEDEP_API_KEY=... SAFEDEP_TENANT_ID=... \
  sudo ./pmg_setup_install_linux.sh --cloud-sync-only
```

```powershell
$env:SAFEDEP_API_KEY = '...'; $env:SAFEDEP_TENANT_ID = '...'
.\pmg_setup_install_windows.ps1 --cloud-sync-only
```

The standalone installers support the same option. A standalone installer can use credentials embedded by its generator.

The installer finds `--cloud-sync-only` in any argument position and ignores other arguments. This behavior supports MDM-provided arguments such as the three built-in Jamf parameters.

The MDM must pass script arguments or invoke an installer that already exists at a fixed path. A direct standalone upload in Intune, Mosyle, or Kandji cannot select sync-only mode.

PMG uses a user's stored credentials when they have them, and the environment variables only as a fallback. `--cloud-sync-only` therefore cannot replace the key of a user who already logged in: that user must run `pmg cloud logout` first. A wrong key in the policy is masked for those users, and the run still reports success.

The script exits successfully without work when credentials are not configured or PMG is not installed. PMG must have cloud sync enabled in each target user's config or in the managed config. If cloud sync is disabled for a target user, the script returns a nonzero status. Run the normal installer to configure new users, or use a managed config with `cloud.enabled: true`. Each user sync has a one-minute timeout. The script attempts every user and returns a nonzero status if any sync fails. On Windows, the script syncs logged-on users only and skips the others with a log line.

## Uninstall

```sh
sudo ./pmg_uninstall_macos.sh   # macOS
sudo ./pmg_uninstall_linux.sh   # Linux
```

```powershell
.\pmg_uninstall_windows.ps1   # Windows, as administrator
```

For each target user, the uninstall script:

1. Runs `pmg setup remove` to strip shell aliases and PATH shims.
2. Deletes the config directory, cache directory, and legacy PMG paths.
3. Runs `pmg cloud logout` to clear keychain credentials for the active session.

Credentials for inactive users remain in their keychains. For full credential cleanup, have each user run `pmg cloud logout` before the uninstall policy removes PMG.

It then removes the machine-wide binary and the globally managed config if present (set `PMG_KEEP_GLOBAL_CONFIG=1` to keep it).

On Windows, the script runs `pmg setup remove --system` first. Steps 1 and 3 then run for logged-on users only, and for every local profile the script deletes `%APPDATA%\safedep\pmg`, `%LOCALAPPDATA%\safedep\pmg` and `%USERPROFILE%\.pmg`. Last, it deletes `pmg.exe` and both of its machine `PATH` entries, and removes the managed config.

## Globally managed config

Include a `config.yml` next to the scripts to centrally manage PMG configuration. When that file is present at the global path, PMG treats it as authoritative and **ignores every user's own config**. `pmg config set` and `pmg config edit` refuse, and the file is root-owned (`0644`), so it is not user-writable. On Windows, Administrators own the file and only SYSTEM and Administrators may write it.

| Platform | Global config path |
| --- | --- |
| macOS | `/Library/Application Support/safedep/pmg/config.yml` |
| Linux | `/etc/safedep/pmg/config.yml` |
| Windows | `%PROGRAMDATA%\safedep\pmg\config.yml` |

- By default the global config is an overridable baseline: users can still override its values at runtime with `PMG_*` env vars and CLI flags. Set `global_lockdown: true` in the bundled `config.yml` to forbid those overrides. See [Globally Managed Configuration](../../docs/config.md#globally-managed-configuration) for the full behaviour.
- The file can be **partial**. Keys it does not set fall back to PMG's built-in defaults, not to user values.
- To enable cloud sync, set `cloud.enabled: true` in the bundled `config.yml`. The installer skips the refused per-user config change. It stores credentials for the active session and syncs each target user.
- Install copies the bundled `config.yml` to the global path *before* configuring users, so each user's setup skips writing a per-user config. On Windows, `pmg setup install --system` writes the file first with its security descriptor, and the script then replaces the content. A later `--system` install refuses the file when an account other than Administrators and SYSTEM can change it. Create the file only through the installer.
- Re-deploying the package overwrites the global config, keeping it in sync with the package.
- On Windows, the install fails with `pmg cannot read the managed config` when the bundled file does not parse. Fix the file and re-deploy. The install leaves the unreadable file in place, and until you replace it PMG treats the config as locked and uses its built-in defaults, so packages are still blocked but your policy does not apply.
- Uninstall removes the global config whenever it is present, regardless of whether the uninstall package ships a `config.yml`. Set `PMG_KEEP_GLOBAL_CONFIG=1` to keep it.

Only the config *file* is global. Per-user runtime state (logs, cloud sync database, sandbox profiles) stays under each user's home.

## Environment variables

The installer consumes `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID` at runtime. The generators consume them only with `--embed-cloud-credentials`.

| Variable | Effect |
| --- | --- |
| `SAFEDEP_API_KEY` | SafeDep Cloud API key, set with the tenant ID |
| `SAFEDEP_TENANT_ID` | SafeDep Cloud tenant ID, set with the API key |
| `PMG_CONFIG_DIR` | Override the config directory location (uninstall cleanup honors it) |
| `PMG_CACHE_DIR` | Override the cache directory location (uninstall cleanup honors it) |
| `PMG_KEEP_GLOBAL_CONFIG` | Uninstall only: when set, keep the globally managed config instead of removing it |
| `PMG_VERSION` | Windows install only. Optional release tag to download, for example `v0.29.0`. Requires v0.29.0 or later. Defaults to the latest stable release. |

## Jamf example (macOS)

Upload the `macos/` folder as a script payload, or a package that drops the three files together, then invoke the entry script. Jamf runs scripts as root, which covers fleet-wide, multi-user deployment:

```sh
#!/bin/sh
cd "$(dirname "$0")"
SAFEDEP_API_KEY="$4" SAFEDEP_TENANT_ID="$5" ./pmg_setup_install_macos.sh
```

`$4` and `$5` are Jamf script parameters. Adjust them to your configuration.

## JumpCloud example

Deploy PMG with a JumpCloud Command. JumpCloud runs Commands as root, which covers fleet-wide, multi-user deployment.

### Install

1. In the JumpCloud Admin Console, create a new **Command** and set **Run As** to `root`.
2. Upload the shared lib and install script for your platform (`macos/lib_macos.sh` + `macos/pmg_setup_install_macos.sh`, or `linux/lib_linux.sh` + `linux/pmg_setup_install_linux.sh`). Optionally upload `config.yml` to deploy a globally managed config. Set the **File Destination** to `/tmp/pmg-mdm/` for each file.
3. Set **Timeout After** to at least 900 seconds so installs on slow networks aren't killed mid-run.
4. To enable cloud sync, define the Command Variables `safedep_api_key` and `safedep_tenant_id`, and mark the API key as a Secret variable.
5. Set the Command body to:

   ```sh
   #!/bin/sh
   set -eu
   cd /tmp/pmg-mdm
   chmod +x pmg_setup_install_*.sh
   SAFEDEP_API_KEY={{safedep_api_key}} SAFEDEP_TENANT_ID={{safedep_tenant_id}} ./pmg_setup_install_*.sh
   cd / && rm -rf /tmp/pmg-mdm
   ```

   Drop the `SAFEDEP_API_KEY`/`SAFEDEP_TENANT_ID` variables if cloud sync isn't enabled.
6. Assign the Command to a device group and run it.

### Uninstall

1. Create a second Command as above, uploading the shared lib and uninstall script instead.
2. Set the Command body to:

   ```sh
   #!/bin/sh
   set -eu
   cd /tmp/pmg-mdm
   chmod +x pmg_uninstall_*.sh
   ./pmg_uninstall_*.sh
   cd / && rm -rf /tmp/pmg-mdm
   ```

3. Assign the Command to the same device group and run it.

### Windows

Use PMG v0.29.0 or later on Windows. JumpCloud runs Windows Commands as SYSTEM. Upload `windows/lib_windows.ps1` and `windows/pmg_setup_install_windows.ps1` with the **File Destination** `C:\Windows\Temp\pmg-mdm\`. For the cloud-enabled example below, also upload `config.yml` with `cloud.enabled: true`. You can add `pmg.exe` from the release zip to avoid a download. Ensure Administrators or SYSTEM owns that file on the device before the Command runs. Set the Command body to:

```powershell
$env:SAFEDEP_API_KEY = '{{safedep_api_key}}'
$env:SAFEDEP_TENANT_ID = '{{safedep_tenant_id}}'
& C:\Windows\Temp\pmg-mdm\pmg_setup_install_windows.ps1
Remove-Item -Recurse -Force C:\Windows\Temp\pmg-mdm
```

For the uninstall Command, upload the lib and `pmg_uninstall_windows.ps1` and call that script instead.

## Intune Win32 app example (Windows)

A Win32 app carries sibling files, so it can ship `pmg.exe` for machines without access to GitHub. Use a binary from PMG v0.29.0 or later. Package the three Windows files, `config.yml` and `pmg.exe` as a [Win32 app](https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-win32-app-management):

1. Put `lib_windows.ps1`, `pmg_setup_install_windows.ps1`, `pmg_uninstall_windows.ps1`, `pmg.exe` from the release zip and your `config.yml` in one folder and wrap it with the Content Prep Tool. Ensure Administrators or SYSTEM owns the bundled `pmg.exe` on the device when the installer runs.
2. Install command: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File pmg_setup_install_windows.ps1`
3. Uninstall command: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File pmg_uninstall_windows.ps1`
4. Install behavior: **System**. Detection rule: the file `%ProgramFiles%\safedep\pmg\pmg.exe` exists.

A Win32 app sets no environment variables, so cloud credentials need the standalone installer below, or a user-run `pmg cloud login`.

## Standalone scripts (single-script MDM policies)

Some MDMs accept only one shell script per policy, so use the prebuilt single-file scripts in [`standalone/`](standalone/):

- `pmg_setup_install_macos_standalone.sh` / `pmg_uninstall_macos_standalone.sh`
- `pmg_setup_install_linux_standalone.sh` / `pmg_uninstall_linux_standalone.sh`
- `pmg_setup_install_windows_standalone.ps1` / `pmg_uninstall_windows_standalone.ps1`

They contain no tenant config or cloud credentials, and are smaller than 1 MB (Intune's limit for shell scripts). Intune accepts a PowerShell script up to 200 KB. The Windows scripts are far below that, and an embedded `config.yml` must keep them there.

### Config only

Regenerate the installer with the managed config embedded:

```sh
./generate_standalone_macos.sh \
  --config /path/to/config.yml \
  --output-dir /path/to/pmg-intune

./generate_standalone_linux.sh \
  --config /path/to/config.yml \
  --output-dir /path/to/pmg-intune

./generate_standalone_windows.sh \
  --config /path/to/config.yml \
  --output-dir /path/to/pmg-intune
```

The uninstaller never contains the embedded config. The generators are bash scripts. On Windows, run them in Git Bash.

Git Bash cannot restrict the Windows ACL with `chmod`. If the Windows installer contains credentials, restrict its ACL from PowerShell:

```powershell
icacls .\pmg_setup_install_windows_standalone.ps1 /inheritance:r `
  /grant:r "BUILTIN\Administrators:F" "NT AUTHORITY\SYSTEM:F"
```

### Cloud credentials

Single-script MDMs (like Intune) have no script parameters, so cloud credentials must be embedded at generation time. The generator reads them from the `SAFEDEP_API_KEY` and `SAFEDEP_TENANT_ID` environment variables. Set them however you manage secrets (shell, CI, secrets manager):

```sh
SAFEDEP_API_KEY=... SAFEDEP_TENANT_ID=... \
  ./generate_standalone_macos.sh \
  --embed-cloud-credentials \
  --output-dir /path/to/pmg-intune
```

With a managed config, add `--config /path/to/config.yml` (with `cloud.enabled: true` in it) to the same command.

**On Windows, always include `--config` when generating an installer with cloud credentials.** Use a config with `cloud.enabled: true` and your other policy settings:

```sh
SAFEDEP_API_KEY=... SAFEDEP_TENANT_ID=... \
  ./generate_standalone_windows.sh \
  --config /path/to/config.yml \
  --embed-cloud-credentials \
  --output-dir /path/to/pmg-intune
```

If you pass credentials at installation time instead, generate the Windows installer with `--config` and omit `--embed-cloud-credentials`.

**Warning:** Base64 is not encryption. Anyone who can read the uploaded installer in Intune (Intune admins, device admins) can recover the credentials. A credential-bearing installer is a secret. Use a scoped and revocable API key. Never commit it or put it on a file share.

The credential installer has mode `0700`. On Windows that mode gives no protection. Restrict the ACL as shown in [Config only](#config-only). The uninstaller has no embedded credentials.

### Intune example (macOS)

Create two shell-script policies ([Microsoft's procedure](https://learn.microsoft.com/en-us/intune/device-management/tools/run-shell-scripts-macos)):

1. **Install policy**: upload `pmg_setup_install_macos_standalone.sh`, set **Run script as signed-in user** to **No**.
2. **Uninstall policy**: upload `pmg_uninstall_macos_standalone.sh`, same setting.
3. Assign to the device group. Do not assign both policies concurrently.

Only the active GUI user can receive Keychain credentials during a run. The installer can still sync every target user with its embedded credentials. A missing GUI session, cloud login failure, or cloud sync failure does not cause a nonzero install exit for Intune retries.

### Intune example (Linux)

Intune for Linux supports shell scripts with the same single-script model. Upload the Linux standalone scripts and set the execution context to **root**.

### Intune example (Windows)

For cloud setup, generate the installer with both `--config` and `--embed-cloud-credentials` as shown in [Cloud credentials](#cloud-credentials). The config must contain `cloud.enabled: true`.

Create two [PowerShell script policies](https://learn.microsoft.com/en-us/intune/intune-service/apps/powershell-scripts):

1. **Install policy**: upload `pmg_setup_install_windows_standalone.ps1`. Set **Run this script using the logged on credentials** to **No** and **Run script in 64 bit PowerShell Host** to **Yes**.
2. **Uninstall policy**: upload `pmg_uninstall_windows_standalone.ps1` with the same settings.
3. Assign to the device group. Do not assign both policies concurrently.

The script runs as SYSTEM and downloads the latest stable release. Windows requires PMG v0.29.0 or later. Optionally set `PMG_VERSION` in the script to pin a supported release. With embedded credentials, the installer stores them for the logged-on user and syncs. Other users get them on a later run, or through `--cloud-sync-only` from a tool that passes arguments.

## Limitations

- macOS: the scripts run `brew trust --cask safedep/tap/pmg` before brew operations. Homebrew 6+ refuses to load items from untrusted taps, and versioned casks like `pmg@edge` cannot self-trust through a fully qualified install. The trust is item-scoped, not whole-tap.
- macOS: installing PMG's MITM CA into the trust store (`pmg setup cert install`) is not supported via MDM. Adding a trusted root to the login keychain requires interactive authorization from the user's GUI session, which an MDM deployment cannot supply. Have each user run `pmg setup cert install` in their own session when they need it.
- The scripts can access only the active session's keychain. Inactive users' credentials remain. Complete their manual logout before the policy removes PMG.
- Machine-scope steps under a non-root invocation need `sudo`. Without passwordless sudo in a non-interactive context, they fail with an error instead of hanging.
- Linux: only systemd/logind systems are supported for session detection. Headless servers without a D-Bus session bus skip cloud credential steps.
- Linux: no Homebrew path. The binary always comes from the GitHub release tarball.
- Windows: only a logged-on user gets cloud credentials and a sync. The script has no logon token for a logged-off user. Run the installer again, or use `--cloud-sync-only`, once they are logged on.
- Windows: the uninstall deletes the state directories of every local profile, but a per-user `PATH` entry from `pmg setup install` and Credential Manager credentials stay for a logged-off user. Have those users run `pmg setup remove` and `pmg cloud logout` before the policy removes PMG.
- Windows: the per-user steps need the system install, because their scratch directory lives under `%PROGRAMDATA%\safedep\pmg`. On a machine with only a per-user `pmg` on the PATH, the scripts skip those steps with a warning.
- Windows: the install replaces `pmg.exe` under a running PMG by moving the old file aside. The stale copy is removed on the next run. The uninstall moves a running `pmg.exe` to `%SystemRoot%\Temp` and finishes the machine-scope cleanup. The files that running PMG holds open, its log and its sync database, stay with a warning, and the next run removes them.
- Windows: the release ships x86-64 only. A 32-bit Windows is refused. An ARM64 machine runs the x86-64 build under emulation.
- Windows: cloud credentials alone do not enable sync. Supply `config.yml` with `cloud.enabled: true` beside the installer, or embed it with the generator's `--config` option. See [Windows cloud setup](#windows-cloud-setup).
- Linux: the install and uninstall fan-out forces each user's `HOME` and clears `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and `XDG_DATA_HOME`, so per-user state stays under the passwd home (`~/.config`, `~/.cache`) or the `PMG_CONFIG_DIR` and `PMG_CACHE_DIR` overrides. A user who installed pmg in their own shell with a custom `XDG_CONFIG_HOME` keeps state elsewhere. The uninstall does not remove that state. Ask the user to run `pmg setup remove --config-file` in their own session.

## Development

Run these checks from `scripts/mdm/`:

```sh
bash ./tests/generate_standalone_test.sh
bash ./tests/pmg_setup_install_test.sh
bash ./tests/os_guard_test.sh
bash ./generate_standalone_macos.sh --check
bash ./generate_standalone_linux.sh --check
bash ./generate_standalone_windows.sh --check
bash ./tests/generate_standalone_windows_test.sh
shellcheck -x -P SCRIPTDIR -P lib \
  macos/lib_macos.sh \
  linux/lib_linux.sh \
  macos/pmg_setup_install_macos.sh \
  macos/pmg_uninstall_macos.sh \
  linux/pmg_setup_install_linux.sh \
  linux/pmg_uninstall_linux.sh \
  lib/generate_standalone_lib.sh \
  lib/test_lib.sh \
  generate_standalone_macos.sh \
  generate_standalone_linux.sh \
  tests/generate_standalone_test.sh \
  tests/pmg_setup_install_test.sh \
  tests/os_guard_test.sh \
  tests/e2e_lib_macos.sh \
  tests/e2e_lib_linux.sh \
  tests/standalone_macos_e2e_test.sh \
  tests/standalone_linux_e2e_test.sh \
  tests/multifile_macos_e2e_test.sh \
  tests/multifile_linux_e2e_test.sh \
  standalone/pmg_setup_install_macos_standalone.sh \
  standalone/pmg_uninstall_macos_standalone.sh \
  standalone/pmg_setup_install_linux_standalone.sh \
  standalone/pmg_uninstall_linux_standalone.sh \
  generate_standalone_windows.sh \
  tests/generate_standalone_windows_test.sh
```

`os_guard_test.sh` verifies that every entry script refuses to run on the wrong OS. It runs the macOS half on Linux and the Linux half on macOS, skipping whichever half matches the host.

The Windows scripts have their own checks. The unit test runs on PowerShell 7 on any OS and on Windows PowerShell. The lint needs the PSScriptAnalyzer module. `generate_standalone_windows_test.sh` also runs every Windows script through `pwsh` on a non-Windows host and expects the Windows-only refusal.

```powershell
pwsh -NoProfile -File ./tests/pmg_setup_install_windows_test.ps1
foreach ($dir in './windows', './standalone', './tests') {
  Invoke-ScriptAnalyzer -Path $dir -Recurse -Settings ./windows/PSScriptAnalyzerSettings.psd1 -Severity Warning, Error
}
```

**Warning:** The end-to-end tests remove PMG state. The standalone test temporarily renames Homebrew binaries. The multifile test creates and deletes a local user account. The Windows test installs and removes the system install and runs the installer as SYSTEM.

Run them only on a disposable CI runner with passwordless `sudo`. Both scripts reject runs without both guards:

```sh
CI=true PMG_MDM_E2E=1 bash ./tests/standalone_macos_e2e_test.sh
CI=true PMG_MDM_E2E=1 bash ./tests/multifile_macos_e2e_test.sh

CI=true PMG_MDM_E2E=1 bash ./tests/standalone_linux_e2e_test.sh
CI=true PMG_MDM_E2E=1 bash ./tests/multifile_linux_e2e_test.sh
```

```powershell
# Windows, elevated. PMG_E2E_BINARY names a built pmg.exe. The standalone test
# needs a generated installer with embedded config and credentials, see mdm.yml.
$env:CI = 'true'; $env:PMG_MDM_E2E = '1'; $env:PMG_E2E_BINARY = 'C:\path\to\pmg.exe'
pwsh -NoProfile -File ./tests/multifile_windows_e2e_test.ps1
pwsh -NoProfile -File ./tests/standalone_windows_e2e_test.ps1
```

The end-to-end tests do not reach SafeDep Cloud. They use dummy credentials. A `pmg` wrapper on PATH intercepts every `cloud` call, records `cloud login` and `cloud logout`, and fails the test on any other cloud call. Shared test helpers live in `tests/e2e_lib_macos.sh`, `tests/e2e_lib_linux.sh` and `tests/e2e_lib_windows.ps1`.
