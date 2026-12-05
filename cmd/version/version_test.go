package version

import (
	"testing"

	"github.com/safedep/pmg/internal/updatecheck"
	"github.com/stretchr/testify/assert"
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
