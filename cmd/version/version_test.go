package version

import (
	"bytes"
	"testing"

	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/internal/updatecheck"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdateLine(t *testing.T) {
	tests := []struct {
		name   string
		report updatecheck.Report
		want   string
	}{
		{
			name:   "managed",
			report: updatecheck.OffReport("v1.6.2", updatecheck.OffManaged),
			want:   "Updates: managed by your organization",
		},
		{
			name:   "turned off",
			report: updatecheck.OffReport("v1.6.2", updatecheck.OffCI),
			want:   "Update check: off in CI",
		},
		{
			name:   "no saved answer",
			report: updatecheck.Report{Installed: "v1.6.2", UpdateCheck: "on"},
			want:   "Latest: unknown. Run pmg version --check",
		},
		{
			name:   "up to date",
			report: updatecheck.Report{Installed: "v1.7.0", UpdateCheck: "on", Latest: "v1.7.0"},
			want:   "Latest: v1.7.0 (up to date)",
		},
		{
			name: "update with a command",
			report: updatecheck.Report{Installed: "v1.6.2", UpdateCheck: "on", Latest: "v1.7.0", UpdateAvailable: true,
				UpgradeCommand: "brew upgrade --cask safedep/tap/pmg"},
			want: "Latest: v1.7.0 (update available). Run: brew upgrade --cask safedep/tap/pmg",
		},
		{
			name: "update without a command",
			report: updatecheck.Report{Installed: "v1.6.2", UpdateCheck: "on", Latest: "v1.7.0", UpdateAvailable: true,
				ReleaseURL: "https://example.com/v1.7.0"},
			want: "Latest: v1.7.0 (update available). Release notes: https://example.com/v1.7.0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, updateLine(tt.report))
		})
	}
}

// The SafeDep CLI reads the use cases of pmg from its version document to
// know which endpoint use case pmg serves. The document reads no saved update
// answer, so it is the same on each run.
func TestVersionJSONOutputIsTheContractDocument(t *testing.T) {
	var stdout bytes.Buffer
	cmd := NewVersionCommand()
	cmd.SetArgs([]string{"-o", "json"})
	cmd.SetOut(&stdout)
	require.NoError(t, cmd.Execute())

	v, err := toolcontract.DecodeVersion(stdout.Bytes())
	require.NoError(t, err)
	assert.Equal(t, "pmg", v.Tool)
	assert.Equal(t, []string{toolcontract.UseCasePackages}, v.UseCases)
	c, err := toolcontract.ParseContract(v.Contract)
	require.NoError(t, err)
	assert.Equal(t, toolcontract.CurrentMajor, c.Major)
}

func TestVersionRejectsAnUnknownOutputFormat(t *testing.T) {
	cmd := NewVersionCommand()
	cmd.SetArgs([]string{"-o", "yaml"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	assert.ErrorContains(t, cmd.Execute(), `unknown output format "yaml"`)
}
