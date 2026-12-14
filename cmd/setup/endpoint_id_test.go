package setup

import (
	"fmt"
	"testing"

	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudauth/cloudauthtest"
	"github.com/safedep/pmg/internal/doctor"
	"github.com/stretchr/testify/assert"
)

// Each cloud command stops when the endpoint id is not valid. Doctor must
// fail the Endpoint id check with the cause, so the user sees why. Under
// global_lockdown pmg ignores an id from the environment. Doctor must say so
// and name the endpoint id file, or a pool of machines that a variable named
// merges into one endpoint and nobody sees why.
func TestEndpointIDCheck(t *testing.T) {
	idFile := endpointsync.ManagedEndpointIDFilePath()
	lockedFix := fmt.Sprintf("To name this machine, write its endpoint id to %s, or set cloud.endpoint_id in the managed config", idFile)
	machine := endpointsync.ResolvedEndpointID{Source: endpointsync.EndpointIDSourceMachine}
	hostedRunner := environment.CI{Provider: environment.CIProviderGitHubActions, Hosted: true, Repository: "safedep/pmg"}

	tests := []struct {
		name          string
		pmgEndpointID string
		safedepID     string
		env           *environment.Environment
		locked        bool
		file          endpointsync.ResolvedEndpointID
		fileErr       error
		noMachineID   bool
		loggedIn      bool
		local         bool
		cloudFile     string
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
			name:        "a host with no machine id and a login fails",
			noMachineID: true,
			loggedIn:    true,
			wantStatus:  doctor.StatusFail,
			wantMessage: "pmg cannot name this endpoint for SafeDep Cloud. endpointsync: the host has no machine id",
			wantFix:     audit.NoMachineIDHelp(),
		},
		{
			name:        "a host with no machine id and no login warns",
			noMachineID: true,
			wantStatus:  doctor.StatusWarn,
			wantMessage: "endpointsync: the host has no machine id: open /etc/machine-id: no such file or directory. " + noMachineIDAfterLogin,
			wantFix:     audit.NoMachineIDHelp(),
		},
		{
			name:        "with --local a host with no machine id warns and reads no login",
			noMachineID: true,
			loggedIn:    true,
			local:       true,
			wantStatus:  doctor.StatusWarn,
			wantMessage: "endpointsync: the host has no machine id: open /etc/machine-id: no such file or directory. " + noMachineIDAfterLogin,
			wantFix:     audit.NoMachineIDHelp(),
		},
		{
			name:        "SAFEDEP_ENDPOINT_ID names a host with no machine id",
			safedepID:   "runner-7",
			noMachineID: true,
			wantStatus:  doctor.StatusPass,
			wantMessage: "Endpoint id runner-7 from the SAFEDEP_ENDPOINT_ID variable",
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
		{
			name:        "global_lockdown ignores SAFEDEP_ENDPOINT_ID",
			safedepID:   "runner 7",
			locked:      true,
			file:        machine,
			wantStatus:  doctor.StatusWarn,
			wantMessage: "Endpoint id from the machine id. global_lockdown ignores the SAFEDEP_ENDPOINT_ID variable",
			wantFix:     lockedFix,
		},
		{
			name:          "global_lockdown ignores PMG_CLOUD_ENDPOINT_ID",
			pmgEndpointID: "runner-9",
			locked:        true,
			file:          machine,
			wantStatus:    doctor.StatusWarn,
			wantMessage:   "Endpoint id from the machine id. global_lockdown ignores the PMG_CLOUD_ENDPOINT_ID variable",
			wantFix:       lockedFix,
		},
		{
			name:        "the user cloud file names the endpoint",
			cloudFile:   "cloud:\n  endpoint_id: dev-box\n",
			wantStatus:  doctor.StatusPass,
			wantMessage: "Endpoint id dev-box from the SafeDep user cloud file ",
		},
		{
			name:        "global_lockdown ignores the user cloud file",
			cloudFile:   "cloud:\n  endpoint_id: dev-box\n",
			locked:      true,
			file:        machine,
			wantStatus:  doctor.StatusWarn,
			wantMessage: "Endpoint id from the machine id. global_lockdown ignores the SafeDep user cloud file ",
			wantFix:     lockedFix,
		},
		{
			name:        "global_lockdown ignores the CI job",
			env:         environment.New(hostedRunner),
			locked:      true,
			file:        machine,
			wantStatus:  doctor.StatusWarn,
			wantMessage: "Endpoint id from the machine id. global_lockdown ignores the CI job",
			wantFix:     lockedFix,
		},
		{
			name:        "global_lockdown takes the endpoint id file",
			locked:      true,
			file:        endpointsync.ResolvedEndpointID{ID: "pool-7", Source: endpointsync.EndpointIDSourceFile},
			wantStatus:  doctor.StatusPass,
			wantMessage: "Endpoint id pool-7 from the endpoint id file " + idFile,
		},
		{
			name:        "global_lockdown fails on an invalid endpoint id file",
			locked:      true,
			fileErr:     fmt.Errorf("%s: %w: it is empty", idFile, endpointsync.ErrInvalidEndpointID),
			wantStatus:  doctor.StatusFail,
			wantMessage: idFile,
			wantFix:     audit.LockedEndpointIDHelp,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.cloudFile != "" {
				cloudauthtest.SkipOnManagedEndpoint(t)
				cloudauthtest.WriteUserCloudFileContent(t, cloudauthtest.IsolateKeyStorage(t), tt.cloudFile)
			}
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
			t.Setenv("PMG_CLOUD_ENDPOINT_ID", "")
			t.Setenv(endpointsync.EndpointIDEnvVar, tt.safedepID)
			if !tt.locked {
				t.Setenv("PMG_CLOUD_ENDPOINT_ID", tt.pmgEndpointID)
			}
			config.Reload()
			t.Cleanup(config.Reload)
			cfg := config.Get()
			if tt.locked {
				// A locked config does not read the PMG variables.
				cfg.LockForTest()
				t.Setenv("PMG_CLOUD_ENDPOINT_ID", tt.pmgEndpointID)
			}
			env := tt.env
			if env == nil {
				env = environment.New()
			}
			t.Cleanup(audit.UseEnvironmentForTest(env))
			t.Cleanup(audit.UseManagedEndpointIDForTest(func() (endpointsync.ResolvedEndpointID, error) {
				return tt.file, tt.fileErr
			}))
			if tt.noMachineID {
				t.Cleanup(audit.UseHostWithoutMachineIDForTest())
			}
			t.Cleanup(audit.UseCloudLoginForTest(tt.loggedIn))

			result := endpointIDCheck(cfg, tt.local)

			assert.Equal(t, tt.wantStatus, result.Status, result.Message)
			assert.Contains(t, result.Message, tt.wantMessage)
			assert.Equal(t, tt.wantFix, result.Fix)
		})
	}
}
