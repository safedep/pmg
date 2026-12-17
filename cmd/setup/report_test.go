package setup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/contract"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useTempHome gives the test a home folder of its own and loads the config
// from it.
func useTempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Under sudo, pmg finds the home of SUDO_USER and not HOME.
	t.Setenv("SUDO_USER", "")
	for name, rel := range map[string]string{
		"XDG_CONFIG_HOME": ".config",
		"XDG_DATA_HOME":   ".local/share",
		"XDG_STATE_HOME":  ".local/state",
		"XDG_CACHE_HOME":  ".cache",
		"APPDATA":         "AppData/Roaming",
		"LOCALAPPDATA":    "AppData/Local",
	} {
		t.Setenv(name, filepath.Join(home, rel))
	}
	t.Setenv("PMG_CONFIG_DIR", "")
	t.Setenv("PMG_CACHE_DIR", "")
	config.Reload()
	t.Cleanup(config.Reload)

	// A system setup of pmg on the host is not part of the account.
	saved := systemFootprint
	systemFootprint = func() ([]toolcontract.Wrote, error) { return nil, nil }
	t.Cleanup(func() { systemFootprint = saved })
	return home
}

func usefulErr(code string) error {
	return usefulerror.NewUsefulError().WithCode(code).WithHumanError("refused by " + code).Wrap(errors.New(code))
}

// The SafeDep CLI reads the result and the exit code of a setup report to
// decide what to tell the admin and whether to retry. An error after a
// change must not look like a refusal that changed nothing.
func TestReportSetupResultFollowsTheErrorAndTheChange(t *testing.T) {
	writeConfig := func() error {
		return os.WriteFile(config.Get().UserConfigFilePath(), []byte("paranoid: true\n"), 0o600)
	}

	tests := []struct {
		name        string
		linkConfig  bool
		action      func() error
		wantResult  toolcontract.Result
		wantExit    int
		wantChanged bool
		wantIssue   toolcontract.IssueCode
	}{
		{name: "no change", action: func() error { return nil },
			wantResult: toolcontract.ResultOK, wantExit: 0},
		{name: "a change", action: writeConfig,
			wantResult: toolcontract.ResultOK, wantExit: 0, wantChanged: true},
		{name: "a change through a linked config file", linkConfig: true, action: writeConfig,
			wantResult: toolcontract.ResultOK, wantExit: 0, wantChanged: true},
		{name: "an error after a change", action: func() error { return errors.Join(writeConfig(), errors.New("disk full")) },
			wantResult: toolcontract.ResultPartial, wantExit: 10, wantChanged: true, wantIssue: issueSetupFailed},
		{name: "an error with no change", action: func() error { return errors.New("disk full") },
			wantResult: toolcontract.ResultFailed, wantExit: 1, wantIssue: issueSetupFailed},
		{name: "no privilege", action: func() error { return usefulErr(errcodes.PermissionDenied) },
			wantResult: toolcontract.ResultInvalidInput, wantExit: 3, wantIssue: "PERMISSION_DENIED"},
		{name: "no such action on this OS", action: func() error { return usefulErr(errcodes.UnsupportedPlatform) },
			wantResult: toolcontract.ResultNotSupported, wantExit: 3, wantIssue: "UNSUPPORTED_PLATFORM"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useTempHome(t)
			require.NoError(t, os.MkdirAll(config.Get().ConfigDir(), 0o700))
			if tt.linkConfig {
				target := filepath.Join(t.TempDir(), "config.yml")
				require.NoError(t, os.WriteFile(target, []byte("paranoid: false\n"), 0o600))
				if err := os.Symlink(target, config.Get().UserConfigFilePath()); err != nil {
					t.Skipf("this account cannot create a link: %v", err)
				}
			}

			report := reportSetup(toolcontract.ScopeUser, tt.action)

			assert.Equal(t, tt.wantResult, report.Result)
			assert.Equal(t, tt.wantExit, report.Result.ExitCode())
			require.NotNil(t, report.Changed)
			assert.Equal(t, tt.wantChanged, *report.Changed)
			if tt.wantIssue == "" {
				assert.Empty(t, report.Issues)
			} else {
				require.Len(t, report.Issues, 1)
				assert.Equal(t, tt.wantIssue, report.Issues[0].Code)
				assert.NotEmpty(t, report.Issues[0].Detail)
			}
		})
	}
}

// A system setup that pmg refuses prints one report on stdout and exits 3,
// so an MDM script can tell a refusal from a failure.
func TestSystemInstallJSONReportsARefusal(t *testing.T) {
	useTempHome(t)
	withPrivilege(t, false)

	var stdout bytes.Buffer
	cmd := NewInstallCommand()
	cmd.SetArgs([]string{"--system", "-o", "json"})
	cmd.SetOut(&stdout)
	err := cmd.Execute()

	var exit *contract.ExitError
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, toolcontract.ExitInvalidInput, exit.Code)

	report, err := toolcontract.DecodeReport(stdout.Bytes())
	require.NoError(t, err)
	assert.Equal(t, contract.Tool, report.Tool)
	require.NotNil(t, report.Changed)
	assert.False(t, *report.Changed)
	require.Len(t, report.Issues, 1)
	switch runtime.GOOS {
	case "linux", "windows":
		assert.Equal(t, toolcontract.ResultInvalidInput, report.Result)
		assert.Equal(t, toolcontract.IssueCode("PERMISSION_DENIED"), report.Issues[0].Code)
	default:
		assert.Equal(t, toolcontract.ResultNotSupported, report.Result)
		assert.Equal(t, toolcontract.IssueCode("UNSUPPORTED_PLATFORM"), report.Issues[0].Code)
	}
}
