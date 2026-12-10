package audit

import (
	"os"
	"testing"

	"github.com/safedep/dry/cloud/endpointidentity"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/pmg/config"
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

// An invalid SAFEDEP_ENDPOINT_ID must stop the check-in. A fall back to the
// machine id would merge a pool of machines that share a cloned machine id.
func TestEndpointIdentityRefusesAnInvalidSharedEndpointID(t *testing.T) {
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	t.Setenv("PMG_CLOUD_ENDPOINT_ID", "")
	t.Setenv(endpointsync.EndpointIDEnvVar, "runner 7")
	config.Reload()
	t.Cleanup(config.Reload)

	_, err := newEndpointIdentityResolver(config.Get(), environment.New()).Resolve()

	assert.ErrorIs(t, err, endpointsync.ErrInvalidEndpointID)
}
