package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pmg starts a background cloud sync when a command exits with cloud on, also
// after --help. When policy.sh probed for --require-policy with cloud on, that
// sync held the sync lock, and the policy fetch that followed failed with
// "Another cloud sync is already in progress".
func TestPolicyScriptProbesHelpWithCloudOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the action runs only on Linux")
	}

	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	fakePMG := filepath.Join(dir, "pmg")
	require.NoError(t, os.WriteFile(fakePMG, []byte(`#!/bin/sh
printf '%s %s\n' "${PMG_CLOUD_ENABLED:-}" "$*" >> "$PMG_TEST_CALLS"
case "$*" in
  *--help*) printf '%s\n' '--require-policy   Fetch only the cloud policy' ;;
esac
`), 0o755))

	cmd := exec.Command("sh", "action/policy.sh", fakePMG)
	cmd.Env = append(os.Environ(), "PMG_CLOUD_ENABLED=true", "PMG_TEST_CALLS="+calls)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))

	data, err := os.ReadFile(calls)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"false cloud sync --help",
		"false config get cloud.policy",
		"true cloud sync --require-policy --timeout 20s",
	}, strings.Split(strings.TrimSpace(string(data)), "\n"))
}

// With cloud on, the job must get the cloud policy. A release without
// --require-policy cannot give that check, so the step fails before any sync.
func TestPolicyScriptFailsWithoutRequirePolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the action runs only on Linux")
	}

	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	fakePMG := filepath.Join(dir, "pmg")
	require.NoError(t, os.WriteFile(fakePMG, []byte(`#!/bin/sh
printf '%s\n' "$*" >> "$PMG_TEST_CALLS"
`), 0o755))

	cmd := exec.Command("sh", "action/policy.sh", fakePMG)
	cmd.Env = append(os.Environ(), "PMG_CLOUD_ENABLED=true", "PMG_TEST_CALLS="+calls)
	out, err := cmd.CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(out), "v0.36.0 or later")

	data, err := os.ReadFile(calls)
	require.NoError(t, err)
	assert.Equal(t, []string{"cloud sync --help"}, strings.Split(strings.TrimSpace(string(data)), "\n"))
}

func TestActionPolicyAndBundleChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Action uses POSIX sh")
	}
	for _, tt := range []struct {
		name                  string
		cloud, input          string
		supported             bool
		exit                  int
		output                string
		policyExit            int
		policyOff, bundleOff  bool
		wantStrict, wantError bool
		wantWarning           bool
	}{
		{name: "input on", cloud: "true", input: "true", supported: true, wantStrict: true},
		{name: "input off", cloud: "true", input: "false", supported: true},
		{name: "input on and the fetch fails", cloud: "true", input: "true", supported: true, exit: 1, wantStrict: true, wantError: true},
		{name: "input on and an older release only warns about the plan", cloud: "true", input: "true", supported: true, output: "The tenant plan does not include the SafeDep Threat Intel bundle.", wantStrict: true, wantError: true},
		{name: "input on and bundle sync is disabled in the config", cloud: "true", input: "true", supported: true, bundleOff: true, wantError: true},
		{name: "cloud off", cloud: "false", input: "true", supported: true, exit: 1},
		{name: "input on with a release without the flag", cloud: "true", input: "true", wantError: true},
		{name: "input off with a release without the flag", cloud: "true", input: "false"},
		{name: "cloud.policy off only warns", cloud: "true", input: "true", supported: true, policyOff: true, policyExit: 1, wantStrict: true, wantWarning: true},
		{name: "the policy check fails", cloud: "true", input: "true", supported: true, policyExit: 1, wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := filepath.Join(dir, "calls")
			fake := filepath.Join(dir, "pmg")
			require.NoError(t, os.WriteFile(fake, []byte(`#!/bin/sh
printf '%s\n' "$*" >>"$CALLS"
case "$*" in
  'cloud sync --help') printf '%s\n' '--require-policy'; if [ "$SUPPORTED" = true ]; then echo '--require-malysis-bundle'; fi ;;
  'config get cloud.policy') if [ "$POLICY_OFF" = true ]; then echo false; else echo true; fi ;;
  'config get cloud.malysis_bundle') if [ "$BUNDLE_OFF" = true ]; then echo '"false"'; else echo '"true"'; fi ;;
  'cloud sync --require-policy --timeout 20s') exit "$POLICY_EXIT" ;;
  'cloud sync --require-malysis-bundle --timeout 2m')
    if [ -n "$STRICT_OUTPUT" ]; then printf '%s\n' "$STRICT_OUTPUT"; fi
    exit "$STRICT_EXIT" ;;
esac
`), 0o755))
			cmd := exec.Command("sh", "action/policy.sh", fake)
			cmd.Env = append(os.Environ(), "CALLS="+calls, "PMG_CLOUD_ENABLED="+tt.cloud, "IN_MALYSIS_BUNDLE="+tt.input,
				"SUPPORTED="+strconv.FormatBool(tt.supported), "STRICT_OUTPUT="+tt.output, "STRICT_EXIT="+strconv.Itoa(tt.exit),
				"POLICY_EXIT="+strconv.Itoa(tt.policyExit), "POLICY_OFF="+strconv.FormatBool(tt.policyOff), "BUNDLE_OFF="+strconv.FormatBool(tt.bundleOff))
			out, err := cmd.CombinedOutput()
			if tt.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err, string(out))
			}
			assert.Equal(t, tt.wantWarning, strings.Contains(string(out), "::warning::cloud.policy is off"), string(out))
			if tt.cloud == "false" {
				assert.NoFileExists(t, calls)
				return
			}
			data, err := os.ReadFile(calls)
			require.NoError(t, err)
			assert.Equal(t, tt.wantStrict, strings.Contains(string(data), "cloud sync --require-malysis-bundle --timeout 2m\n"))
			assert.Equal(t, !tt.policyOff, strings.Contains(string(data), "cloud sync --require-policy --timeout 20s\n"))
		})
	}
}

func TestActionShimSuppressesDetachedSyncBeforePreflight(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Action uses POSIX sh")
	}
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".pmg", "bin"), 0o700))
	calls := filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "pmg")
	require.NoError(t, os.WriteFile(bin, []byte(`#!/bin/sh
printf '%s %s\n' "${PMG_BACKGROUND_SYNC_CHILD:-off}" "$*" >>"$CALLS"
case "$*" in
  'setup install') test "${PMG_BACKGROUND_SYNC_CHILD:-}" = 1 ;;
  'cloud sync --help') echo '--require-policy --require-malysis-bundle' ;;
esac
`), 0o755))
	action, err := filepath.Abs("action")
	require.NoError(t, err)
	cmd := exec.Command("sh", "action/shim.sh")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CALLS="+calls, "PMG_CLOUD_ENABLED=true", "IN_MALYSIS_BUNDLE=true", "PMG_ACTION_DIR="+action, "HOME="+dir, "GITHUB_PATH="+filepath.Join(dir, "path"))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	data, err := os.ReadFile(calls)
	require.NoError(t, err)
	assert.Equal(t, []string{"1 setup install", "1 cloud sync --help", "1 config get cloud.policy", "off cloud sync --require-policy --timeout 20s", "1 config get cloud.malysis_bundle", "off cloud sync --require-malysis-bundle --timeout 2m"}, strings.Split(strings.TrimSpace(string(data)), "\n"))
}
