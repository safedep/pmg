#!/bin/sh
# Fetch the cloud policy, and the bundle when the job requires it, before the
# first install.
#
# The arguments are the command that runs pmg. Shim mode and server mode
# pass `pmg`. Enforce mode passes the sudo prefix and the binary of the root
# daemon, so the fetch fills the cache that the daemon reads.
#
# With cloud and cloud.policy on, the job must get the cloud policy. Without
# it, the job installs with no tenant policy. With cloud.policy off, the step
# prints a warning and goes on. The policy check waits up to 5 seconds for
# its lock and up to 20 seconds for the fetch. The bundle check runs only when
# IN_MALYSIS_BUNDLE is true, and has 2 minutes for its lock and download. A
# failed check fails the step. POSIX sh, because server mode runs in job
# containers that have no bash.
set -eu
if [ "${PMG_CLOUD_ENABLED:-}" != "true" ]; then
  exit 0
fi

# probe runs pmg with cloud off. pmg starts a background cloud sync when a
# command exits with cloud on, also after --help. That sync would hold the
# lock that the fetch below waits for. sudo keeps the variables.
probe() { PMG_BACKGROUND_SYNC_CHILD=1 PMG_CLOUD_ENABLED=false "$@"; }

# is_off reports whether a config key of the remaining arguments is false. A
# failed read counts as on, so the strict check still runs. pmg prints a
# value from an environment variable as a JSON string.
is_off() {
  key="$1"
  shift
  case "$(probe "$@" config get "$key" 2>/dev/null)" in
    false|'"false"') return 0 ;;
    *) return 1 ;;
  esac
}

help="$(probe "$@" cloud sync --help)"
case "$help" in
  *--require-policy*) ;;
  *)
    printf '%s\n' "::error::SafeDep Cloud needs a PMG release with 'pmg cloud sync --require-policy'. Set the version input to v0.36.0 or later." >&2
    exit 1
    ;;
esac
# The user turned the policy off, so the step warns and goes on. The job then
# installs with no cloud policy.
if is_off cloud.policy "$@"; then
  printf '%s\n' "::warning::cloud.policy is off in the PMG config of this job. PMG applies no cloud policy in this job."
else
  "$@" cloud sync --require-policy --timeout 20s
fi

if [ "${IN_MALYSIS_BUNDLE:-false}" != "true" ]; then
  exit 0
fi
case "$help" in
  *--require-malysis-bundle*) ;;
  *)
    printf '%s\n' "::error::malysis-bundle needs a PMG release with 'pmg cloud sync --require-malysis-bundle'. Set the version input to v0.38.0 or later." >&2
    exit 1
    ;;
esac
# With bundle sync disabled, pmg only warns and exits 0, so the step fails here.
if is_off cloud.malysis_bundle "$@"; then
  printf '%s\n' "::error::SafeDep Threat Intel bundle sync is disabled in the PMG config of this job. Remove the malysis-bundle input, or set cloud.malysis_bundle to true in the managed PMG config."
  exit 1
fi
# Show a plan error outside the collapsed log group. PMG v0.38.0 only warns
# about the plan, so the step fails here also when pmg exits 0.
if out=$("$@" cloud sync --require-malysis-bundle --timeout 2m 2>&1); then rc=0; else rc=$?; fi
printf '%s\n' "$out"
case "$out" in
  *"does not include the SafeDep Threat Intel bundle"*)
    printf '%s\n' "::error::The SafeDep Cloud plan of this tenant does not include the SafeDep Threat Intel bundle. Remove the malysis-bundle input, or use a plan that includes the bundle."
    [ "$rc" -ne 0 ] || rc=1
    ;;
esac
exit "$rc"
