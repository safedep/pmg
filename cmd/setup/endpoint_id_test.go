package setup

import (
	"testing"

	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/doctor"
	"github.com/stretchr/testify/assert"
)

// Each cloud command stops when the endpoint id is not valid. Doctor must
// fail the Endpoint id check with the cause, so the user sees why.
func TestEndpointIDResult(t *testing.T) {
	tests := []struct {
		name          string
		pmgEndpointID string
		safedepID     string
		wantStatus    doctor.CheckStatus
		wantMessage   string
		wantFix       string
	}{
		{
			name:        "SAFEDEP_ENDPOINT_ID with white space fails",
			safedepID:   "runner 7",
			wantStatus:  doctor.StatusFail,
			wantMessage: "pmg cannot name this endpoint for SafeDep Cloud. SAFEDEP_ENDPOINT_ID",
			wantFix:     audit.EndpointIDHelp,
		},
		{
			name:        "SAFEDEP_ENDPOINT_ID passes",
			safedepID:   "runner-7",
			wantStatus:  doctor.StatusPass,
			wantMessage: "Endpoint id runner-7 from the SAFEDEP_ENDPOINT_ID variable",
		},
		{
			name:          "the PMG endpoint id passes",
			pmgEndpointID: "team-service",
			safedepID:     "runner 7",
			wantStatus:    doctor.StatusPass,
			wantMessage:   "Endpoint id team-service from the PMG configuration",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
			t.Setenv("PMG_CLOUD_ENDPOINT_ID", tt.pmgEndpointID)
			t.Setenv(endpointsync.EndpointIDEnvVar, tt.safedepID)
			config.Reload()
			t.Cleanup(config.Reload)

			result := endpointIDResult(audit.ResolveEndpointID(config.Get()))

			assert.Equal(t, tt.wantStatus, result.Status, result.Message)
			assert.Contains(t, result.Message, tt.wantMessage)
			assert.Equal(t, tt.wantFix, result.Fix)
		})
	}
}
