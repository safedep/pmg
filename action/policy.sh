#!/bin/sh
# Fetch the cloud policy and the enabled bundle before the first install.
#
# The arguments are the command that runs pmg. Shim mode and server mode
# pass `pmg`. Enforce mode passes the sudo prefix and the binary of the root
# daemon, so the fetch fills the cache that the daemon reads.
#
# The policy check waits up to 5 seconds for its lock and up to 20 seconds
# for the fetch. The bundle check has 2 minutes for its lock and download.
# A PMG release without --require-policy runs the full sync, and
# a failure only warns. When pmg cannot run, the step fails. POSIX sh,
# because server mode runs in job containers that have no bash.
set -eu
if [ "${PMG_CLOUD_ENABLED:-}" != "true" ]; then
  exit 0
fi

# pmg starts a background cloud sync when a command exits with cloud on,
# also after --help. That sync would hold the lock that the fetch below
# waits for, so the probe runs with cloud off. sudo keeps the variable.
help="$(PMG_BACKGROUND_SYNC_CHILD=1 PMG_CLOUD_ENABLED=false "$@" cloud sync --help)"
case "$help" in
  *--require-policy*)
    "$@" cloud sync --require-policy --timeout 20s
    ;;
  *)
    if ! "$@" cloud sync --timeout 10s; then
      printf '%s\n' "::warning::The PMG cloud sync failed. See the error above."
    fi
    ;;
esac

# PMG reads the pilot switch from its effective config, including managed files.
case "$help" in
  *--require-malysis-bundle*)
    pilot=$(PMG_BACKGROUND_SYNC_CHILD=1 "$@" config get cloud.malysis_bundle)
    case "$pilot" in
      false|FALSE|False|0|f|F|'"false"'|'"FALSE"'|'"False"'|'"0"'|'"f"'|'"F"') exit 0 ;;
    esac
    # Show a plan error outside the collapsed log group.
    if out=$("$@" cloud sync --require-malysis-bundle --timeout 2m 2>&1); then rc=0; else rc=$?; fi
    printf '%s\n' "$out"
    case "$out" in
      *"does not include the SafeDep Threat Intel bundle"*)
        printf '%s\n' "::warning::The SafeDep Cloud plan of this tenant does not include the SafeDep Threat Intel bundle. PMG cannot get a new bundle in this job."
        ;;
    esac
    [ "$rc" -eq 0 ] || exit "$rc"
    ;;
  *)
    # Older binaries can still read an explicit key from the user's config.
    if ! pilot=$(PMG_BACKGROUND_SYNC_CHILD=1 PMG_CLOUD_ENABLED=false "$@" config get cloud.malysis_bundle 2>/dev/null); then
      pilot=${PMG_CLOUD_MALYSIS_BUNDLE:-}
    fi
    case "$pilot" in
      true|TRUE|True|1|t|T|'"true"')
        printf '%s\n' "::error::Upgrade PMG to fetch the SafeDep Threat Intel bundle before installation." >&2
        exit 1
        ;;
    esac
    ;;
esac
