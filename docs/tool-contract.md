# Machine-readable commands

PMG implements the SafeDep tool contract `safedep.tool/1`. The SafeDep CLI, an MDM script or a
fleet tool can drive PMG through these commands. The Go types and the JSON Schemas of the
contract are in the [`toolcontract`](https://pkg.go.dev/github.com/safedep/dry/toolcontract)
package of `safedep/dry`.

| Command | Output |
| --- | --- |
| `pmg version -o json` | The version document |
| `pmg setup install [--system] -o json` | A setup report |
| `pmg setup remove [--system] -o json` | A setup report |
| `pmg status -o json` | A status report |
| `pmg config show --origin -o json` | The effective config with the origin of each value |

Each command prints one JSON document on stdout. PMG prints its messages on stderr. With
`--debug`, PMG writes debug logs only to the `--log` file. A setup command prints its report also
when PMG fails before the command runs. Under `-o json`, PMG starts no background sync. Only
`setup install` and `setup remove` open the event log. Within the major of the contract, PMG only
adds fields and values. A reader must accept a field or a value that it does not know.

## Version

`pmg version -o json` prints the tool, the version, the commit, the OS, the architecture, the
contract and the use cases. PMG serves the use case `packages`. The command reads no saved update
answer and makes no network call.

```json
{ "tool": "pmg", "version": "v0.40.0", "commit": "8957dc6...", "os": "darwin", "arch": "arm64",
  "contract": "safedep.tool/1", "use_cases": ["packages"] }
```

## Setup reports

`pmg setup install` and `pmg setup remove` print a report with the schema
`safedep.tool.report/1`. The report has these fields:

- `result`: `ok`, `failed`, `invalid_input`, `partial` or `not_supported`.
- `changed`: `true` when the command changed a file. A second install with nothing to change
  writes no file and reports `false`.
- `wrote`: each entry that the setup owns after the command. An entry has a `kind`, a `path` and
  a `scope` (`user` or `system`).
- `issues`: a list of problems. Each issue has a stable `code` and a `detail` for a person.

The kinds of `wrote`:

| Kind | Entry |
| --- | --- |
| `directory` | The shim folder |
| `file` | A shim, the alias file, or the `profile.d` file of a system install |
| `shell_block` | A shell startup file of the user, such as `~/.bashrc`, that holds a block of PMG. PMG owns the block and not the file |
| `path_entry` | A folder that PMG adds to the PATH of the user or of the machine on Windows |

`wrote` does not name the config file. `pmg setup remove` keeps the config file unless you give
`--config-file`.

## Status report

`pmg status` reads only local state. It reads no keychain, makes no network call and writes no
file outside the state and cache folders of PMG. `pmg status -o json` prints a report with the
schema `safedep.tool.report/1` and these fields:

- `state`: `ok`, `degraded`, `broken` or `not_set_up`. `not_set_up` means that no user setup and
  no system setup of PMG is on this machine. When PMG cannot read a setup and finds no entry, the
  state is `broken` with the issue `SETUP_UNREADABLE`. The other states map from `health`:
  `protected` is `ok`, `degraded` is `degraded` and `unprotected` is `broken`.
- `checks`, `wrote`, `issues` and `updates.self_update`.
- `cloud`: the cloud link. The keys `tenant`, `fetcher`, `apply_state` and `revision` are the keys
  of the contract. The keys of `pmg setup info --json` stay in place.

The report also keeps each top-level key of `pmg setup info --json`, such as `schema_version`,
`health` and `checks`.

## Config show

`pmg config show` prints the effective config. With `--origin` it prints the origin of each
value. `pmg config show -o json` always has the origin. Each key has a `value`, an `origin` and,
when something keeps the value, `locked`.

The `layer` of an origin is one of these. The last layer that sets a key wins.

| Layer | Source |
| --- | --- |
| `default` | The built-in template |
| `file` | The config file of the user |
| `managed` | The managed config file |
| `env` | The `PMG_*` environment variable |
| `cloud` | The cloud policy of the tenant. The origin names the `contract_path` and the `revision` |
| `flag` | The command-line flag |

Under `global_lockdown: true`, each key that the managed config sets has
`"locked": {"by": "global_lockdown"}`.

## Exit codes

The setup commands exit by the `result` of the report. `pmg status` exits by the `state`. The
text forms of `pmg setup install` and `pmg setup remove` keep their exit codes: 0 for success
and 1 for an error.

| Exit code | Setup result | Status state |
| --- | --- | --- |
| 0 | `ok` | `ok` |
| 1 | `failed` | `broken`, `not_set_up` |
| 3 | `invalid_input`, `not_supported`. PMG changed nothing | |
| 10 | `partial`. PMG changed something and then failed | `degraded` |

For example, `pmg setup install --system -o json` without root exits with 3 and the result
`invalid_input`. On macOS it exits with 3 and the result `not_supported`.
