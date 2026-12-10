package audit

import (
	"sync"

	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/pmg/config"
)

// detectEnvironment runs environment.Detect once for the process. The
// check-in, the policy fetch and every event then name the same endpoint, CI
// job, Pod and agent.
var detectEnvironment = sync.OnceValue(func() *environment.Environment {
	return environment.Detect()
})

// NewEndpointIdentityResolver returns the endpoint identity that the
// check-in and the policy fetch send, so both name one endpoint.
func NewEndpointIdentityResolver(cfg *config.RuntimeConfig) endpointsync.EndpointIdentityResolver {
	return newEndpointIdentityResolver(cfg, detectEnvironment())
}

func newEndpointIdentityResolver(cfg *config.RuntimeConfig, env *environment.Environment) endpointsync.EndpointIdentityResolver {
	return endpointIdentityResolver{toolID: cfg.Config.Cloud.EndpointID, env: env}
}

// endpointIdentityResolver gives the endpoint id that vet and the other
// SafeDep tools on the same host give. cloud.endpoint_id, also set by
// PMG_CLOUD_ENDPOINT_ID, is the tool id and wins over SAFEDEP_ENDPOINT_ID,
// the CI job and the Pod.
type endpointIdentityResolver struct {
	toolID string
	env    *environment.Environment
}

func (r endpointIdentityResolver) Resolve() (*controltowerv1.EndpointIdentity, error) {
	resolved, err := endpointsync.ResolveEndpointID(r.toolID, r.env)
	if err != nil {
		return nil, err
	}
	return endpointsync.NewEndpointIdentityResolver(endpointsync.WithEndpointID(resolved.ID)).Resolve()
}
