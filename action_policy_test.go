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
		"true cloud sync --require-policy --timeout 20s",
		"false config get cloud.malysis_bundle",
	}, strings.Split(strings.TrimSpace(string(data)), "\n"))
}

func TestActionRequiresMalysisBundle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Action uses POSIX sh")
	}
	for _, tt := range []struct {
		name, cloud, pilot, supported string
		exit                          int
		wantStrict, wantError         bool
	}{
		{"cold CI", "true", "true", "yes", 0, true, false},
		{"bundle off", "true", "false", "yes", 0, false, false},
		{"cold fetch failed", "true", "true", "yes", 1, true, true},
		{"cloud off", "false", "true", "yes", 1, false, false},
		{"older PMG with pilot in config", "true", "true", "no", 0, false, true},
		{"older PMG with pilot off", "true", "false", "no", 0, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := filepath.Join(dir, "calls")
			fake := filepath.Join(dir, "pmg")
			require.NoError(t, os.WriteFile(fake, []byte(`#!/bin/sh
printf '%s\n' "$*" >>"$CALLS"
case "$*" in
  'cloud sync --help') printf '%s\n' '--require-policy'; if [ "$SUPPORTED" = yes ]; then echo '--require-malysis-bundle'; fi ;;
  'config get cloud.malysis_bundle') echo "$PILOT" ;;
  'cloud sync --require-malysis-bundle --timeout 2m') exit "$STRICT_EXIT" ;;
esac
`), 0o755))
			cmd := exec.Command("sh", "action/policy.sh", fake)
			cmd.Env = append(os.Environ(), "CALLS="+calls, "PMG_CLOUD_ENABLED="+tt.cloud, "PILOT="+tt.pilot, "SUPPORTED="+tt.supported, "STRICT_EXIT="+strconv.Itoa(tt.exit))
			out, err := cmd.CombinedOutput()
			if tt.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err, string(out))
			}
			if tt.cloud == "false" {
				assert.NoFileExists(t, calls)
				return
			}
			data, err := os.ReadFile(calls)
			require.NoError(t, err)
			assert.Equal(t, tt.wantStrict, strings.Contains(string(data), "cloud sync --require-malysis-bundle --timeout 2m\n"))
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
  'config get cloud.malysis_bundle') echo true ;;
  'setup install') test "${PMG_BACKGROUND_SYNC_CHILD:-}" = 1 ;;
  'cloud sync --help') echo '--require-policy --require-malysis-bundle' ;;
esac
`), 0o755))
	action, err := filepath.Abs("action")
	require.NoError(t, err)
	cmd := exec.Command("sh", "action/shim.sh")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CALLS="+calls, "PMG_CLOUD_ENABLED=true", "PMG_ACTION_DIR="+action, "HOME="+dir, "GITHUB_PATH="+filepath.Join(dir, "path"))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	data, err := os.ReadFile(calls)
	require.NoError(t, err)
	assert.Equal(t, []string{"1 setup install", "1 cloud sync --help", "off cloud sync --require-policy --timeout 20s", "1 config get cloud.malysis_bundle", "off cloud sync --require-malysis-bundle --timeout 2m"}, strings.Split(strings.TrimSpace(string(data)), "\n"))
}
