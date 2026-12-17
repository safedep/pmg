//go:build unix

package setup

import (
	"testing"

	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/internal/shim"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pmg status names the entries of the setup, so the tamper check and the
// uninstall check of the SafeDep CLI need no path of pmg.
func TestStatusNamesTheEntriesOfTheUserSetup(t *testing.T) {
	useTempHome(t)
	t.Setenv("SHELL", "/bin/bash")
	require.NoError(t, install(false))

	report, _, code := runStatusJSON(t)

	assert.NotEqual(t, toolcontract.StateNotSetUp, report.State)
	assert.Equal(t, report.State.ExitCode(), code)
	binDir, err := shim.UserBinDir()
	require.NoError(t, err)
	assert.Contains(t, report.Wrote, toolcontract.Wrote{Kind: toolcontract.WroteDirectory, Path: binDir, Scope: toolcontract.ScopeUser})
}
