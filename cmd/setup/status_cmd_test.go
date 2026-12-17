package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/internal/contract"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runStatusJSON(t *testing.T) (toolcontract.Report, []byte, int) {
	t.Helper()
	var stdout bytes.Buffer
	cmd := NewStatusCommand()
	cmd.SetArgs([]string{"-o", "json"})
	cmd.SetOut(&stdout)
	err := cmd.Execute()

	code := toolcontract.ExitOK
	if err != nil {
		var exit *contract.ExitError
		require.ErrorAs(t, err, &exit)
		code = exit.Code
	}
	report, err := toolcontract.DecodeReport(stdout.Bytes())
	require.NoError(t, err)
	return report, stdout.Bytes(), code
}

// The SafeDep CLI and the fleet view read pmg status. An account where
// setup never ran must read as not set up, and not as a broken install.
// Readers of pmg setup info --json read the same document, so its keys stay.
func TestStatusOfAnAccountWithNoSetup(t *testing.T) {
	useTempHome(t)

	report, raw, code := runStatusJSON(t)

	assert.Equal(t, toolcontract.StateNotSetUp, report.State)
	assert.Equal(t, toolcontract.ExitFailed, code)
	assert.Equal(t, contract.Tool, report.Tool)
	assert.Empty(t, report.Wrote)
	assert.NotEmpty(t, report.Checks)

	var keys map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &keys))
	for _, key := range []string{"schema_version", "health", "protected", "config", "shell_integration", "layers", "checks"} {
		assert.Contains(t, keys, key)
	}
}

// The state of the contract maps from the health of pmg. The exit code of
// pmg status follows the state, so an MDM script reads it without JSON.
func TestContractStateFromHealth(t *testing.T) {
	tests := []struct {
		health health
		setUp  bool
		want   toolcontract.State
	}{
		{health: healthProtected, setUp: true, want: toolcontract.StateOK},
		{health: healthDegraded, setUp: true, want: toolcontract.StateDegraded},
		{health: healthUnprotected, setUp: true, want: toolcontract.StateBroken},
		{health: healthUnprotected, setUp: false, want: toolcontract.StateNotSetUp},
		{health: healthProtected, setUp: false, want: toolcontract.StateNotSetUp},
	}
	for _, tt := range tests {
		t.Run(string(tt.health), func(t *testing.T) {
			assert.Equal(t, tt.want, contractState(tt.health, tt.setUp))
		})
	}
}

// not_set_up tells a fleet that pmg is absent. When pmg cannot read a setup,
// status must not claim that, and it names the error.
func TestStatusOfASetupThatPMGCannotRead(t *testing.T) {
	useTempHome(t)
	systemFootprint = func() ([]toolcontract.Wrote, error) { return nil, errors.New("cannot read the system setup") }

	report, _, code := runStatusJSON(t)

	assert.Equal(t, toolcontract.StateBroken, report.State)
	assert.NotEqual(t, toolcontract.ExitOK, code)
	require.Len(t, report.Issues, 1)
	assert.Equal(t, issueSetupUnreadable, report.Issues[0].Code)
}
