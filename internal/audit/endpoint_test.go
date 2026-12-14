package audit

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/endpointidentity"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/cloudauth/cloudauthtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pmg, vet and the other SafeDep tools on one host must check in as one
// endpoint. Otherwise SafeDep Cloud shows one machine as many endpoints.
func TestEndpointIdentityMatchesTheSharedEndpointID(t *testing.T) {
	hostname, err := os.Hostname()
	require.NoError(t, err)

	hostedRunner := environment.CI{
		Provider:   environment.CIProviderGitHubActions,
		Hosted:     true,
		Repository: "safedep/pmg",
	}
	pod := environment.Kubernetes{Cluster: "prod/eu", Namespace: "payments", WorkloadName: "checkout"}

	tests := []struct {
		name           string
		pmgEndpointID  string
		safedepID      string
		env            *environment.Environment
		wantIdentifier string
		wantMachineID  string
	}{
		{
			name:           "SAFEDEP_ENDPOINT_ID wins over the CI job and the Pod",
			safedepID:      "runner-7",
			env:            environment.New(hostedRunner, pod),
			wantIdentifier: "runner-7",
			wantMachineID:  endpointidentity.MachineID("runner-7"),
		},
		{
			name:           "PMG_CLOUD_ENDPOINT_ID wins over SAFEDEP_ENDPOINT_ID",
			pmgEndpointID:  "team/service",
			safedepID:      "runner-7",
			env:            environment.New(hostedRunner, pod),
			wantIdentifier: "team/service",
			wantMachineID:  endpointidentity.MachineID("team/service"),
		},
		{
			name:           "a hosted runner names the repository",
			env:            environment.New(hostedRunner, pod),
			wantIdentifier: "gh:safedep/pmg",
			wantMachineID:  endpointidentity.MachineID("gh:safedep/pmg"),
		},
		{
			name:           "a Pod escapes a slash in the cluster name",
			env:            environment.New(pod),
			wantIdentifier: "k8s:prod%2Feu/payments/checkout",
			wantMachineID:  endpointidentity.MachineID("k8s:prod%2Feu/payments/checkout"),
		},
		{
			name:           "a machine with no id keeps its host name",
			env:            environment.New(),
			wantIdentifier: hostname,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
			t.Setenv("PMG_CLOUD_ENDPOINT_ID", tt.pmgEndpointID)
			t.Setenv(endpointsync.EndpointIDEnvVar, tt.safedepID)
			config.Reload()
			t.Cleanup(config.Reload)

			identity, err := newEndpointIdentityResolver(config.Get(), tt.env).Resolve()
			require.NoError(t, err)

			assert.Equal(t, tt.wantIdentifier, identity.GetIdentifier())
			if tt.wantMachineID != "" {
				assert.Equal(t, tt.wantMachineID, identity.GetMachineId())
			}
		})
	}
}

// An endpoint id that is not valid must stop the check-in. A fall back to the
// machine id would merge a pool of machines that share a cloned machine id.
// The error names the cause, so the user can fix it.
func TestEndpointIdentityRefusesAnInvalidEndpointID(t *testing.T) {
	longPod := environment.Kubernetes{Namespace: "payments", WorkloadName: strings.Repeat("w", 200)}

	tests := []struct {
		name      string
		safedepID string
		env       *environment.Environment
		wantHuman string
	}{
		{
			name:      "SAFEDEP_ENDPOINT_ID with white space",
			safedepID: "runner 7",
			env:       environment.New(),
			wantHuman: endpointsync.EndpointIDEnvVar,
		},
		{
			name:      "a Kubernetes id longer than 200 characters",
			env:       environment.New(longPod),
			wantHuman: "longer than 200 characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
			t.Setenv("PMG_CLOUD_ENDPOINT_ID", "")
			t.Setenv(endpointsync.EndpointIDEnvVar, tt.safedepID)
			config.Reload()
			t.Cleanup(config.Reload)

			_, err := newEndpointIdentityResolver(config.Get(), tt.env).Resolve()

			assert.ErrorIs(t, err, endpointsync.ErrInvalidEndpointID)
			usefulErr, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok)
			assert.Equal(t, errcodes.InvalidEndpointID, usefulErr.Code())
			assert.Contains(t, usefulErr.HumanError(), tt.wantHuman)
			assert.Equal(t, EndpointIDHelp, usefulErr.Help())
		})
	}
}

// With cloud sync on, an endpoint id that is not valid stops each command
// before it checks in. Otherwise the policy cache of the endpoint stops to
// apply and no message says why. pmg's own id wins, so a valid
// PMG_CLOUD_ENDPOINT_ID hides an invalid SAFEDEP_ENDPOINT_ID. Under
// global_lockdown pmg ignores SAFEDEP_ENDPOINT_ID, so a user value cannot
// stop pmg on a locked endpoint. An endpoint id file that is not valid stops
// pmg, and the help names the fix that the administrator makes.
func TestCheckEndpointIDStopsACloudCommand(t *testing.T) {
	fileErr := fmt.Errorf("/etc/safedep/endpoint-id: %w: it is empty", endpointsync.ErrInvalidEndpointID)

	tests := []struct {
		name          string
		cloudEnabled  bool
		locked        bool
		fileErr       error
		pmgEndpointID string
		wantHelp      string
	}{
		{name: "cloud sync on", cloudEnabled: true, wantHelp: EndpointIDHelp},
		{name: "cloud sync off", cloudEnabled: false},
		{name: "PMG_CLOUD_ENDPOINT_ID wins", cloudEnabled: true, pmgEndpointID: "runner-7"},
		{name: "global_lockdown ignores SAFEDEP_ENDPOINT_ID", cloudEnabled: true, locked: true},
		{name: "global_lockdown stops on an invalid endpoint id file", cloudEnabled: true, locked: true, fileErr: fileErr, wantHelp: LockedEndpointIDHelp},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
			t.Setenv("PMG_CLOUD_ENDPOINT_ID", tt.pmgEndpointID)
			t.Setenv(endpointsync.EndpointIDEnvVar, "runner 7")
			config.Reload()
			t.Cleanup(config.Reload)
			config.Get().Config.Cloud.Enabled = tt.cloudEnabled
			if tt.locked {
				config.Get().LockForTest()
			}
			t.Cleanup(UseManagedEndpointIDForTest(func() (endpointsync.ResolvedEndpointID, error) {
				return endpointsync.ResolvedEndpointID{Source: endpointsync.EndpointIDSourceMachine}, tt.fileErr
			}))

			err := CheckEndpointID(config.Get())

			if tt.wantHelp == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, endpointsync.ErrInvalidEndpointID)
			usefulErr, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok)
			assert.Equal(t, errcodes.InvalidEndpointID, usefulErr.Code())
			assert.Equal(t, tt.wantHelp, usefulErr.Help())
		})
	}
}

// The SafeDep CLI stores the endpoint id in the user cloud file, so a shell
// or a scheduled job with no SAFEDEP_ENDPOINT_ID names the same endpoint. A
// file that pmg cannot read, or whose id is not valid, stops a cloud command
// and names the file. The variables come first. global_lockdown ignores the
// file, because the user can write it.
func TestEndpointIDFromTheUserCloudFile(t *testing.T) {
	tests := []struct {
		name       string
		content    string
		safedepID  string
		locked     bool
		wantID     string
		wantSource endpointsync.EndpointIDSource
		wantCode   string
		wantCause  string
	}{
		{name: "the file names the endpoint", content: "cloud:\n  endpoint_id: dev-box\n", wantID: "dev-box", wantSource: endpointsync.EndpointIDSourceUserCloudFile},
		{name: "SAFEDEP_ENDPOINT_ID wins over the file", content: "cloud:\n  endpoint_id: dev-box\n", safedepID: "runner-7", wantID: "runner-7", wantSource: endpointsync.EndpointIDSourceVariable},
		{name: "an invalid id in the file stops", content: "cloud:\n  endpoint_id: \"dev box\"\n", wantCode: errcodes.InvalidUserCloudFile, wantCause: "cloud.endpoint_id is not a valid endpoint id"},
		{name: "a file that pmg cannot read stops", content: "cloud:\n  endpoint_id: [dev box]\n", wantCode: errcodes.InvalidUserCloudFile, wantCause: "is not valid YAML"},
		{name: "an unknown key storage does not stop the id", content: "cloud:\n  key_storage: vault\n  endpoint_id: dev-box\n", wantID: "dev-box", wantSource: endpointsync.EndpointIDSourceUserCloudFile},
		{name: "global_lockdown ignores the file", content: "cloud:\n  endpoint_id: dev-box\n", locked: true, wantSource: endpointsync.EndpointIDSourceMachine},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cloudauthtest.SkipOnManagedEndpoint(t)
			path := cloudauthtest.IsolateKeyStorage(t)
			cloudauthtest.WriteUserCloudFileContent(t, path, tt.content)
			t.Setenv(endpointsync.EndpointIDEnvVar, tt.safedepID)
			t.Cleanup(UseManagedEndpointIDForTest(func() (endpointsync.ResolvedEndpointID, error) {
				return endpointsync.ResolvedEndpointID{Source: endpointsync.EndpointIDSourceMachine}, nil
			}))

			resolved, err := resolveEndpointID("", tt.locked, environment.New())

			if tt.wantCode != "" {
				assert.ErrorIs(t, err, cloud.ErrInvalidUserCloudFile)
				usefulErr, ok := usefulerror.AsUsefulError(err)
				require.True(t, ok)
				assert.Equal(t, tt.wantCode, usefulErr.Code())
				assert.Contains(t, usefulErr.Help(), path)
				assert.Contains(t, usefulErr.HumanError(), tt.wantCause)
				assert.NotContains(t, usefulErr.HumanError(), "dev box", "the message must not quote the file")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, resolved.ID)
			assert.Equal(t, tt.wantSource, resolved.Source)
		})
	}
}

// A container with no /etc/machine-id has no identity when no endpoint id
// names it. With a login, the cached cloud policy then cannot apply, so a
// cloud command stops and names the variable that fixes it. Under
// global_lockdown only the administrator can name the endpoint. With no
// login, nothing checks in, so a container build with no secret goes on.
func TestCheckEndpointIDWithNoMachineID(t *testing.T) {
	tests := []struct {
		name         string
		cloudEnabled bool
		locked       bool
		loggedIn     bool
		safedepID    string
		wantHelp     string
	}{
		{name: "cloud sync on with a login stops", cloudEnabled: true, loggedIn: true, wantHelp: NoMachineIDHelp()},
		{name: "cloud sync on with no login goes on", cloudEnabled: true},
		{name: "cloud sync off", cloudEnabled: false, loggedIn: true},
		{name: "SAFEDEP_ENDPOINT_ID names the endpoint", cloudEnabled: true, loggedIn: true, safedepID: "runner-7"},
		{name: "global_lockdown with a login names the administrator", cloudEnabled: true, locked: true, loggedIn: true, safedepID: "runner-7", wantHelp: LockedEndpointIDHelp},
		{name: "global_lockdown with no login goes on", cloudEnabled: true, locked: true, safedepID: "runner-7"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
			t.Setenv("PMG_CLOUD_ENDPOINT_ID", "")
			t.Setenv(endpointsync.EndpointIDEnvVar, tt.safedepID)
			config.Reload()
			t.Cleanup(config.Reload)
			config.Get().Config.Cloud.Enabled = tt.cloudEnabled
			if tt.locked {
				config.Get().LockForTest()
			}
			t.Cleanup(UseEnvironmentForTest(environment.New()))
			t.Cleanup(UseManagedEndpointIDForTest(func() (endpointsync.ResolvedEndpointID, error) {
				return endpointsync.ResolvedEndpointID{Source: endpointsync.EndpointIDSourceMachine}, nil
			}))
			t.Cleanup(UseHostWithoutMachineIDForTest())
			t.Cleanup(UseCloudLoginForTest(tt.loggedIn))

			err := CheckEndpointID(config.Get())

			if tt.wantHelp == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, endpointsync.ErrNoMachineID)
			usefulErr, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok)
			assert.Equal(t, errcodes.InvalidEndpointID, usefulErr.Code())
			assert.Equal(t, tt.wantHelp, usefulErr.Help())
		})
	}
}

// Each event of a run carries the CI job, the Pod and the agent that the
// process detects. The sink that Initialize builds must get that detection.
func TestInitializeGivesTheCloudSinkTheDetectedEnvironment(t *testing.T) {
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	t.Setenv("PMG_STATE_DIR", t.TempDir())
	config.Reload()
	t.Cleanup(config.Reload)
	cfg := config.Get()
	cfg.Config.Cloud.Enabled = true

	require.NoError(t, Initialize(cfg))
	t.Cleanup(func() {
		assert.NoError(t, Close())
		resetGlobal()
	})

	var sink *cloudSink
	for _, s := range global.sinks {
		if cs, ok := s.(*cloudSink); ok {
			sink = cs
		}
	}
	require.NotNil(t, sink)
	assert.Same(t, detectEnvironment(), sink.env)
}
