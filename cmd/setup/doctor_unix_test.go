//go:build unix

package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/systemtrust"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/doctor"
	"github.com/safedep/pmg/internal/shim"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Windows fix text does not apply off Windows, so the doctor table keeps
// its usual hint for a shadowed manager.
func TestShadowedFixIsEmptyOffWindows(t *testing.T) {
	assert.Equal(t, "", shadowedFix([]shim.ManagerResolution{{Name: "npm", Path: "/usr/bin/npm"}}))
}

// os.Chmod cannot make a directory unwritable on Windows, so the probe
// succeeds there and the failure path never runs. pmg status checks without
// the probe file, and must still see the folder that every other command
// fails on.
func TestCheckEventLogDirResultUnwritable(t *testing.T) {
	configDir := "/home/dev/.config/safedep/pmg"
	if os.Geteuid() == 0 {
		t.Skip("running as root: directory permissions are not enforced")
	}
	_, expectedFix := config.UnwritableConfigDirRemedy(configDir)
	// 0o555 has no write permission. 0o600 has no search permission, so no
	// file can be created in it either.
	for _, mode := range []os.FileMode{0o555, 0o600} {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, mode))
		t.Cleanup(func() {
			require.NoError(t, os.Chmod(dir, 0o755))
		})

		for _, probe := range []bool{true, false} {
			result := checkEventLogDirResult(false, dir, configDir, probe)
			assert.Equal(t, doctor.StatusFail, result.Status, "mode %o, probe %t", mode, probe)
			assert.Equal(t, "Event log directory not writable", result.Message, "mode %o, probe %t", mode, probe)
			assert.Equal(t, expectedFix, result.Fix, "mode %o, probe %t", mode, probe)
		}
	}
}

// A managed config that PMG ignores drops global_lockdown on the machine,
// so its doctor row fails with the reason and the remedy.
func TestCheckManagedConfigResult(t *testing.T) {
	tests := []struct {
		name       string
		content    string
		fileMode   os.FileMode
		checkErr   error
		wantStatus doctor.CheckStatus
		wantText   string
		wantFix    string
		skipAsRoot bool
	}{
		{name: "only the system account can change it", fileMode: 0o644, wantStatus: doctor.StatusPass, wantText: "Only the system account can change the managed config"},
		{name: "the group may write it", fileMode: 0o664, checkErr: fmt.Errorf("%w: config.yml lets its group write it", systemtrust.ErrNotSystemControlled), wantStatus: doctor.StatusFail, wantText: "config.yml lets its group write it", wantFix: "sudo chmod go-w"},
		{name: "the YAML does not load", content: "global_lockdown: [true\n", fileMode: 0o644, wantStatus: doctor.StatusFail, wantText: "Managed config ignored: failed to read config file", wantFix: "Fix the YAML"},
		{name: "the account cannot read it", fileMode: 0o000, wantStatus: doctor.StatusFail, wantText: "permission denied", wantFix: "Let every account read", skipAsRoot: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipAsRoot && os.Geteuid() == 0 {
				t.Skip("root reads a file with no read bits")
			}
			dir := filepath.Join(t.TempDir(), "safedep", "pmg")
			require.NoError(t, os.MkdirAll(dir, 0o755))
			require.NoError(t, os.Chmod(filepath.Dir(dir), 0o755))
			require.NoError(t, os.Chmod(dir, 0o755))
			path := filepath.Join(dir, "config.yml")
			content := tc.content
			if content == "" {
				content = "global_lockdown: true\n"
			}
			require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
			require.NoError(t, os.Chmod(path, tc.fileMode))
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
			t.Cleanup(config.TrustManagedConfigForTest(func(string) error { return tc.checkErr }))
			t.Cleanup(config.SetManagedConfigDirForTest(dir))

			result := checkManagedConfigResult(config.Get())
			assert.Equal(t, tc.wantStatus, result.Status)
			assert.Contains(t, result.Message, tc.wantText)
			assert.Contains(t, result.Fix, tc.wantFix)
		})
	}
}
