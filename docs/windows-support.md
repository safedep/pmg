# Windows Support

Use `pmg setup install` on Windows to run `npm`, `pip` and the other supported package managers through PMG with no change to how you type.

```powershell
pmg setup install
```

**Requires Windows 10 or 11.** The release ships only x86-64 builds, `pmg_Windows_x86_64.zip` and `pmg_Windows_x86_64.msi`. Windows 11 on ARM64 can run the x64 build through [emulation](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation). Windows 10 on ARM is unsupported.

`pmg setup install` writes one `.cmd` shim for each supported package manager and puts the shim directory first on your user `PATH`. PMG installs no shell alias and no PowerShell profile function on Windows. The shims are the whole interception layer. `cmd.exe`, PowerShell and any program that applies `PATHEXT` find them.

Open a new terminal, then confirm with:

```powershell
Get-Command npm    # should resolve under %LOCALAPPDATA%\safedep\pmg\bin
pmg setup doctor
```

The MSI runs the machine-wide setup for you. Run it from an administrator terminal, or install it with Chocolatey. After an MSI install, you do not need a per-user `pmg setup install`. See [system installation](system-install.md).

```powershell
msiexec /i pmg_Windows_x86_64.msi /qn
# Or use Chocolatey.
choco install pmg
```

You can also install with `npm install -g @safedep/pmg`. The npm package has no native Windows ARM64 binary. It does not work with an ARM64 build of Node.js. For a ZIP or npm install, run `pmg setup install` from your own terminal without elevation. An elevated terminal can run as a different account. Setup then configures the profile of that account. To protect all users, use the MSI.

CI steps do not reread the registry `PATH`. For a manual GitHub Actions setup, add the shim directory to `GITHUB_PATH` after setup. The runner puts it first on `PATH` from the next step. In the current step, use the `pmg` prefix. The PMG GitHub Action supports Linux runners only.

```powershell
"$env:LOCALAPPDATA\safedep\pmg\bin" | Out-File -FilePath $env:GITHUB_PATH -Append -Encoding utf8
```

For a manual ZIP upgrade, keep `pmg.exe` at a stable path. Stop the running executable before you replace it in place. If you move it, run setup again from the new binary. The shims run the PMG path that setup recorded. Without a new setup, they run an old binary or fail with exit code 127. Use `pmg setup doctor` to check the result. MSI upgrades replace the binary in place. See [system installation](system-install.md).

To uninstall:

```powershell
pmg setup remove
```

This deletes the shims and the `PATH` entry. Per-user configuration and cache stay, as on macOS and Linux.

Add `--config-file` to also delete the per-user `config.yml`. Run `pmg setup remove` before you delete a manual `pmg.exe` or uninstall the npm package. If the binary is already gone, delete the per-user shim directory and its user `PATH` entry yourself. To remove machine shims, run `pmg setup remove --system` from an administrator terminal.

## Files created

| Item                   | Path                                          |
| ---------------------- | --------------------------------------------- |
| Configuration          | `%APPDATA%\safedep\pmg\config.yml`            |
| Package-manager shims  | `%LOCALAPPDATA%\safedep\pmg\bin\<manager>.cmd` |
| PATH entry             | `HKCU\Environment`, user scope, prepended     |
| Event log, cache, data | `%LOCALAPPDATA%\safedep\pmg`                  |
| Managed configuration  | `%PROGRAMDATA%\safedep\pmg\config.yml`        |

The managed configuration file exists only when an administrator deploys one. For a fleet, the scripts in [`scripts/mdm`](../scripts/mdm) install PMG machine-wide and deploy it.

## Supported package managers

npm, npx, pnpm, pnpx, yarn, pip, pip3, pipx, poetry, uv, uvx and bun get a shim. Each one trusts PMG's ephemeral certificate authority through the environment variables PMG injects, so by default no certificate goes into the Windows certificate store. After `pmg setup cert install`, all managers can reuse that persisted CA.

PMG also writes aube, aubr and aubx shims, but aube is not part of the initial Windows version. See [safedep/pmg#457](https://github.com/safedep/pmg/issues/457).

Experimental `pmg go` and `pmg cargo` get no shim. Run them with the `pmg` prefix. On Windows, `pmg cargo` and any cargo nested in a guarded run skip certificate revocation checks. Go reads the OS trust store only, so run `pmg setup cert install` once before `pmg go get`. macOS has the same requirement. See [cert.md](./cert.md).

## How a shim starts the manager

When you type `npm install lodash`, the shell finds `npm.cmd` in the shim directory and runs it. `cmd.exe` and PowerShell both resolve it this way, through `PATH` and `PATHEXT`. The shim does two things:

1. It stores your argument text, unchanged, in the environment variable `PMG_RAW_ARGS`.
2. It runs `pmg npm` with the same arguments.

PMG then locates the real `npm`. On Windows that is `npm.cmd`, a batch file, and a batch file is not a program. PMG starts it through `cmd.exe` and passes it the text from `PMG_RAW_ARGS` as it is. PMG adds no quoting of its own. The real `npm` reads your arguments after one parse, the same as when you run it with no PMG. PMG's tests compare the two, argument by argument, in `cmd.exe` and in PowerShell.

`pmg npm install lodash` typed by hand takes a different route. PMG receives parsed arguments without the raw text. Go rebuilds a command line with standard Windows C-runtime quoting. `cmd.exe` parses it again with different rules, so the text has two parsing stages. The result is the same for normal arguments. For an argument that carries a quote or a caret, prefer the shim, where the text is parsed once.

`cmd.exe` expands `%NAME%` in the text before the real `npm` reads it. `%USERNAME%` is expanded before PMG sees it, so PMG passes the value, not the reference. A variable whose value itself contains `%NAME%` is expanded a second time.

## Limitations

A `PATH` shim does not intercept everything. `pmg setup doctor` reports the state on your machine rather than assuming it.

- **Current directory.** `cmd.exe` searches the current directory before `PATH`. A repository that holds its own `npm.cmd` runs that file, not the shim.
- **Programs that skip the shell.** A program that starts `npm` through `CreateProcess`, with no shell, appends `.exe` only and never finds a `.cmd` shim. On a stock machine it finds no `npm` at all, so for npm this is missing coverage rather than a bypass. An IDE task that does not run through a shell behaves the same way. pip, pip3, pipx, uv, uvx, Bun and Poetry ship an `.exe`. A standalone install of pnpm also ships an `.exe`. A program that skips the shell runs them directly without PMG. Use `pmg <manager>` explicitly in scripts and IDE tasks.
- **Node.js from the MSI is not intercepted by a per-user install.** The nodejs.org installer, `winget install OpenJS.NodeJS` and Chocolatey put `C:\Program Files\nodejs` on the machine `PATH`. Windows builds a process `PATH` as the machine value, then the user value, so the per-user shim directory can never move ahead of it. On such a machine a bare `npm install` runs Node's own `npm`. `pmg setup install` and `pmg setup doctor` report this. Use a machine-wide install to fix this. Run `pmg setup install --system` from a terminal started as administrator. This puts administrator-owned shims first on the machine `PATH`. The binary must first be at `%ProgramFiles%\safedep\pmg\pmg.exe`, not through a symbolic link or junction. The MSI puts it there and runs the system setup. See [system-install.md](./system-install.md). Until then, run it as `pmg npm`. Do not put `%LOCALAPPDATA%\safedep\pmg\bin` on the machine `PATH` yourself. A user-writable directory there lets a standard user plant a binary that an elevated process runs.
- **User PATH.** A per-user installer can prepend its own directory. The python.org installer does this with its `PrependPath` option. Run `pmg setup install` again: it moves the shim directory back to the front of the user `PATH`.
- **Shell profile.** `fnm env | Invoke-Expression` in `$PROFILE` prepends the directory that holds `npm`, and PMG cannot reorder a profile. Run it as `pmg npm`, or drop that line from the profile. `pmg setup install` and `pmg setup doctor` name each manager that resolves ahead of the shims and what to do.
- **Git Bash.** Git Bash does not apply `PATHEXT`, so it never runs a `.cmd` shim and resolves `npm` to Node's own `npm` shell script. Run `pmg npm ...` in Git Bash, or use PowerShell or `cmd.exe`.
- **Unquoted metacharacters.** The shim forwards your arguments to `cmd.exe`, which reads an unquoted `&`, `|`, `<` or `>` as its own. `npm.cmd` behaves the same way, so PMG changes nothing here. Quote the argument.
- **Interpreter entry points.** `python -m pip` and `py -m pip` do not invoke a pip shim. Use `pmg pip install ...`, or start a foreground proxy and [import its environment](#foreground-proxy). Starting a proxy alone does not route Python through it.
- **The sandbox needs MXC.** Windows has no Landlock or Seatbelt equivalent. PMG can use [Microsoft MXC](#sandbox-with-mxc), which you turn on separately. Without MXC, keep `sandbox.enabled: false` in Windows fleet configuration. With it enabled, every command that can download packages stops with an error. With `sandbox.enforce_always: true`, every package manager command stops, also one that downloads nothing. See [sandbox.md](./sandbox.md).
- **No proxy daemon.** `pmg proxy start --daemon` needs a detached process that Windows does not support yet. Use a foreground `pmg proxy start`. `pmg proxy stop`, `pmg proxy status` and the `--fail-on-violation` gate work on that proxy from the same Windows session. See [persistent-proxy.md](./persistent-proxy.md#commands).
- **WSL.** PMG under WSL 2 runs the Linux build. The sandbox works when the WSL kernel meets the Linux driver requirements. It protects package managers inside WSL only. A native Windows toolchain needs the Windows build. WSL 1 has no Linux kernel, so the sandbox does not work there. With the sandbox enabled, PMG stops with an error. Check with `pmg setup doctor`.

## Sandbox with MXC

[MXC](https://github.com/microsoft/mxc) is an open-source sandbox from Microsoft. With MXC, PMG can apply its sandbox profiles to npm, npx and pip on Windows. MXC is off by default. `sandbox.enabled: true` alone does not start it.

**Telemetry.** Official MXC builds send required telemetry to Microsoft, and you cannot turn it off. For this reason, MXC has its own setting. Read [MXC telemetry](https://github.com/microsoft/mxc/blob/main/docs/telemetry.md) before you turn it on.

**Windows version.** MXC needs Windows 11 build 26100.9278 (24H2), 26200.9278 (25H2), 26300.9550, 28000.2804 (26H1) or later. PMG asks MXC what it can enforce before each run. On an older build, PMG refuses the command.

To turn it on:

1. Download `mxc-release-binaries.zip` from the [MXC releases](https://github.com/microsoft/mxc/releases), or install the npm package `@microsoft/mxc-sdk`.
   Put MXC in a directory that no package manager command writes to, such as `C:\Program Files\mxc`.
2. Set `MXC_BIN_DIR` to the `bin` directory, which holds `x64\wxc-exec.exe` or `arm64\wxc-exec.exe`. PMG does not search `PATH`.
3. Set both keys in the PMG config:

   ```yaml
   sandbox:
     enabled: true
     mxc: true
   ```

4. Run `pmg setup doctor` in a project directory. The Sandbox check shows `Sandbox enabled (mxc)`.

A package could replace a `wxc-exec.exe` that it can write to, and then run without the sandbox. PMG does not start `wxc-exec.exe` from the working directory, the temporary directory, the npm and pip caches or a writable directory of the profile. This includes a path that goes through a link in one of them, and a network share. `pmg setup doctor` uses no profile, so PMG checks the writable directories of the profile only when it runs a command. If you run PMG in your home directory, MXC must be outside of it.

When the sandbox applies to a command, PMG never runs that command without it. As on other systems, commands that are known to download nothing run without the sandbox, unless you set `sandbox.enforce_always: true`. A missing `wxc-exec.exe`, an unsupported Windows build or a rule that MXC cannot enforce stops the command with an error.

### What a command can access

- **Read and write:** the project directory, a private temporary directory, and the default cache of the package manager. That cache is `%LOCALAPPDATA%\npm-cache` for the npm profiles and `%LOCALAPPDATA%\pip\Cache` for the pip profile. PMG creates the cache directory when it is missing.
- **Read only:** the Windows and Program Files directories, the directories on `PATH`, the Python of the virtual environment, and the files that the profile names, such as `.npmrc`.
- **No access:** everything else. The built-in profiles allow reads of `/`. On Windows, PMG grants only the directories above and not whole drives, so other projects and most of your home directory stay unreadable. Allow another path with `--sandbox-allow read=<path>`.

The [mandatory denies](sandbox.md#mandatory-credential-protection) apply. The [network rules](sandbox.md#network-rules) work as on macOS. MXC also applies `network_via_proxy_only`. The command can then connect only to the port of the PMG proxy, and not to another port on loopback.

### Limits of MXC

- **New credential files.** MXC accepts paths and no patterns. PMG protects each file that matches a mandatory pattern such as `**/.env.*` when the command starts. A new file that matches the pattern and that the command creates in a subdirectory is not blocked. PMG does not search the Windows and Program Files directories.
- **Search limit.** PMG refuses the command when it cannot read a directory during that search, or when the searched directories hold more than 1000000 files. A large cache adds some seconds to each command.
- **Other patterns.** PMG refuses a profile with any other pattern that MXC cannot enforce, such as `deny_read: ${CWD}/**/*.pem`. The built-in `pnpm` profile has such a pattern, so `pmg pnpm` stops with an error.
- **Project directories.** PMG refuses to run in a directory with a `[` in its path. When the project has no `.github`, `.config` or `.docker` directory, a command cannot create it, because the directory can hold a protected path.
- **Links.** PMG refuses a rule whose path goes through a link that a command can change, when the link leads out of the directories that the rules allow. Name the target of the link in the rule.
- **Python of a virtual environment.** A package can change `pyvenv.cfg`, so PMG does not trust the Python directory that it names. PMG accepts a Python that is on `PATH`, in Program Files, or below `%LOCALAPPDATA%\Programs\Python`, `%LOCALAPPDATA%\Python`, `%APPDATA%\uv\python` or `%USERPROFILE%\.pyenv\pyenv-win\versions`. PMG makes that whole directory readable, because it holds only Python installs. For a Python elsewhere, PMG refuses the command until you add `--sandbox-allow read=<path>`.
- **Listening ports.** Under `network_via_proxy_only`, MXC needs a setting that also lets other machines on a private network connect to a port that the command opens. PMG refuses such a profile unless it also sets `allow_network_bind: true`. The built-in `exec`, `go` and `cargo` profiles set it, so this exposure applies to them. The npm, npx and pip profiles do not use `network_via_proxy_only`.
- **Other package managers.** The profiles for yarn, bun, uv, uvx, pipx, poetry, go and cargo name the cache directories of macOS and Linux. The tool can fail on Windows because it cannot write to its cache.
- **`pmg sandbox exec`.** A program cannot read most of your home directory. Git stops because it cannot read `.gitconfig`, unless you add `--sandbox-allow read=$HOME\.gitconfig`. Under `network_via_proxy_only`, a program cannot connect to a server that it starts on loopback. PMG adds no grant for the Git directory of a linked worktree or a submodule.
- **Program rules.** MXC has no rule for programs. A command can start every program that it can read, so `allow_exec` does not limit it. PMG makes a `deny_exec` path unreadable, which also stops it. A copy of that program is not blocked.
- **No prompt.** MXC does not run in the terminal session that PMG uses for its prompts. PMG blocks a suspicious package and does not ask you to confirm it, also in a terminal. The package manager also gets `CI=true`.
- **Quotes in arguments.** `pmg npm` refuses an argument that holds a double quote or a line break, because `cmd.exe` cannot pass it safely. Use the shim for such an argument.
- **No violation report.** PMG does not record what MXC blocks. The package manager shows an error such as `EPERM` or `Access is denied`.
- **No sandbox probes.** `pmg sandbox doctor` has no MXC probe. Use `pmg setup doctor`.
- **Named pipes.** A program cannot connect to a named pipe of the host, such as the one of the Docker daemon. `allow_unix_sockets` does not open it.
- **Request size.** PMG refuses a command when its environment and rules do not fit in one environment variable, which holds 32767 characters.

## Foreground proxy

To use a foreground proxy from another terminal, import its environment into that terminal. Run both terminals as the same user with the same `PMG_STATE_DIR` and `PMG_CACHE_DIR`, or give both commands the same `--state` file. `pmg proxy env --export` prints POSIX shell syntax. In PowerShell, import the plain `KEY=VALUE` output:

```powershell
pmg proxy env | ForEach-Object {
    $name, $value = $_ -split '=', 2
    [Environment]::SetEnvironmentVariable($name, $value, 'Process')
}
```
