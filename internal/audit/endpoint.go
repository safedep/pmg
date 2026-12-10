package audit

import (
	"errors"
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
// Under global_lockdown pmg ignores SAFEDEP_ENDPOINT_ID, so a value of it
// that is not valid does not stop pmg.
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
// Pod. Under global_lockdown pmg ignores SAFEDEP_ENDPOINT_ID, because the
// user sets it and a user value must not move a locked endpoint. An id that
// is not valid is a usefulerror with the code errcodes.InvalidEndpointID that
// wraps endpointsync.ErrInvalidEndpointID.
func ResolveEndpointID(cfg *config.RuntimeConfig) (endpointsync.ResolvedEndpointID, error) {
	return resolveEndpointID(cfg.Config.Cloud.EndpointID, cfg.IsLocked(), detectEnvironment())
}

func resolveEndpointID(toolID string, locked bool, env *environment.Environment) (endpointsync.ResolvedEndpointID, error) {
	var opts []endpointsync.ResolveEndpointIDOption
	if locked {
		opts = append(opts, endpointsync.WithoutEndpointIDVariable())
	}
	resolved, err := endpointsync.ResolveEndpointID(toolID, env, opts...)
	if errors.Is(err, endpointsync.ErrInvalidEndpointID) {
		return resolved, usefulerror.NewUsefulError().
			Wrap(err).
			WithCode(errcodes.InvalidEndpointID).
			WithHumanError("pmg cannot name this endpoint for SafeDep Cloud. " + err.Error()).
			WithHelp(EndpointIDHelp)
	}
	return resolved, err
}

// EndpointIDHelp says how the user fixes an endpoint id that is not valid.
const EndpointIDHelp = "Set " + endpointsync.EndpointIDEnvVar + " or PMG_CLOUD_ENDPOINT_ID to an id of 1 to 200 characters " +
	"with no white space, control character or format character, or unset " + endpointsync.EndpointIDEnvVar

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
