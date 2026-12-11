package audit

import (
	"errors"
	"os"
	"sync"

	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
)

// detectEnvironment runs environment.Detect one time for the process. The
// check-in, the policy fetch and each event then name the same endpoint, CI
// job, Pod and agent.
var detectEnvironment = sync.OnceValue(func() *environment.Environment {
	return environment.Detect()
})

// CheckEndpointID returns an error when cloud sync is on and pmg cannot name
// this endpoint. The root command calls it before the first check-in. An
// endpoint id that is not valid fails each check-in and each policy fetch,
// and the policy cache of the endpoint does not apply. pmg stops instead.
// Under global_lockdown pmg reads no endpoint id from the environment, so a
// value there that is not valid does not stop pmg.
func CheckEndpointID(cfg *config.RuntimeConfig) error {
	if !cfg.Config.Cloud.Enabled {
		return nil
	}
	_, err := ResolveEndpointID(cfg)
	return err
}

// ResolveEndpointID returns the endpoint id that vet and the other SafeDep
// tools on the same host give. cloud.endpoint_id, also set by
// PMG_CLOUD_ENDPOINT_ID, wins over SAFEDEP_ENDPOINT_ID, the CI job and the
// Pod. An id that is not valid is a usefulerror with the code
// errcodes.InvalidEndpointID.
//
// Under global_lockdown the user controls the environment, so an id from it
// could move a locked endpoint to the policy of another endpoint. pmg then
// takes cloud.endpoint_id of the managed config, else the endpoint id file
// that the administrator writes, else the machine id.
func ResolveEndpointID(cfg *config.RuntimeConfig) (endpointsync.ResolvedEndpointID, error) {
	return resolveEndpointID(cfg.Config.Cloud.EndpointID, cfg.IsLocked(), detectEnvironment())
}

// resolveManagedEndpointID is a variable so that a test can give the endpoint
// id file without a write to a system folder.
var resolveManagedEndpointID = endpointsync.ResolveManagedEndpointID

func resolveEndpointID(toolID string, locked bool, env *environment.Environment) (endpointsync.ResolvedEndpointID, error) {
	if locked {
		return resolveLockedEndpointID(toolID)
	}
	resolved, err := endpointsync.ResolveEndpointID(toolID, env)
	if errors.Is(err, endpointsync.ErrInvalidEndpointID) {
		return resolved, invalidEndpointIDError(err, EndpointIDHelp)
	}
	return resolved, err
}

func resolveLockedEndpointID(toolID string) (endpointsync.ResolvedEndpointID, error) {
	if toolID != "" {
		return endpointsync.ResolvedEndpointID{ID: toolID, Source: endpointsync.EndpointIDSourceTool}, nil
	}
	resolved, err := resolveManagedEndpointID()
	if err != nil {
		return resolved, invalidEndpointIDError(err, LockedEndpointIDHelp)
	}
	return resolved, nil
}

func invalidEndpointIDError(err error, help string) error {
	return usefulerror.NewUsefulError().
		Wrap(err).
		WithCode(errcodes.InvalidEndpointID).
		WithHumanError("pmg cannot name this endpoint for SafeDep Cloud. " + err.Error()).
		WithHelp(help)
}

// EndpointIDHelp says how the user fixes an endpoint id that is not valid.
const EndpointIDHelp = "Set " + endpointsync.EndpointIDEnvVar + " or " + ToolEndpointIDEnvVar + " to an id of 1 to 200 characters " +
	"with no white space, control character or format character, or unset " + endpointsync.EndpointIDEnvVar

// LockedEndpointIDHelp says how to fix the endpoint id under global_lockdown.
// pmg ignores the variables there, so only the administrator can fix it.
const LockedEndpointIDHelp = "Ask the administrator to write an id of 1 to 200 characters with no white space, " +
	"control character or format character to the endpoint id file, or to set cloud.endpoint_id in the managed config. " +
	"global_lockdown ignores " + endpointsync.EndpointIDEnvVar + " and " + ToolEndpointIDEnvVar

// ToolEndpointIDEnvVar sets cloud.endpoint_id when the config is not locked.
const ToolEndpointIDEnvVar = "PMG_CLOUD_ENDPOINT_ID"

// LockdownIgnoredEndpointIDSource returns the source of the endpoint id that
// the environment gives and that global_lockdown ignores. ok is false when
// the config is not locked, when cloud.endpoint_id is set, or when the
// environment gives no id.
func LockdownIgnoredEndpointIDSource(cfg *config.RuntimeConfig) (endpointsync.EndpointIDSource, bool) {
	if !cfg.IsLocked() || cfg.Config.Cloud.EndpointID != "" {
		return "", false
	}
	if os.Getenv(ToolEndpointIDEnvVar) != "" {
		return endpointsync.EndpointIDSourceTool, true
	}
	if os.Getenv(endpointsync.EndpointIDEnvVar) != "" {
		return endpointsync.EndpointIDSourceVariable, true
	}
	for _, host := range detectEnvironment().Hosts() {
		if host.EndpointID() != "" {
			return endpointsync.EndpointIDSource(host.Kind()), true
		}
	}
	return "", false
}

// NewEndpointIdentityResolver returns the endpoint identity that the
// check-in and the policy fetch send, so both name one endpoint.
func NewEndpointIdentityResolver(cfg *config.RuntimeConfig) endpointsync.EndpointIdentityResolver {
	return newEndpointIdentityResolver(cfg, detectEnvironment())
}

func newEndpointIdentityResolver(cfg *config.RuntimeConfig, env *environment.Environment) endpointsync.EndpointIdentityResolver {
	return endpointIdentityResolver{toolID: cfg.Config.Cloud.EndpointID, locked: cfg.IsLocked(), env: env}
}

type endpointIdentityResolver struct {
	toolID string
	locked bool
	env    *environment.Environment
}

func (r endpointIdentityResolver) Resolve() (*controltowerv1.EndpointIdentity, error) {
	resolved, err := resolveEndpointID(r.toolID, r.locked, r.env)
	if err != nil {
		return nil, err
	}
	return endpointsync.NewEndpointIdentityResolver(endpointsync.WithEndpointID(resolved.ID)).Resolve()
}
