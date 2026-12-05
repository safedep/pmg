package interceptors

import (
	"errors"
	"fmt"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/pmg/analyzer"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/proxy"
)

// InterceptorContext carries per-execution data from the CLI command into
// the interceptor layer. Unlike the factory's long-lived dependencies
// (analyzer, cache, stats), this holds context specific to the current run.
type InterceptorContext struct {
	// Bundle is the optional Store for this execution. The caller owns it.
	Bundle         *malysisbundle.Store
	PinnedVersions map[string]string

	// GoProxyURLs are the module proxies from the GOPROXY of a `pmg go` run,
	// with no credentials. They join the registry catalog as Go endpoints.
	GoProxyURLs []string

	// GoProxyUpstreamOrigin replaces the scheme and host of the out-of-band
	// Go .info fetch. Empty means the origin of the request. Set by the
	// hermetic proxy E2E tests.
	GoProxyUpstreamOrigin string

	// CargoUpstreamOrigin sends the out-of-band Cargo index fetch to
	// <origin>/<endpoint host><base path>. Empty means the endpoint itself.
	// Set by the hermetic proxy E2E tests.
	CargoUpstreamOrigin string

	// Policy gives the package rule index and the cooldown that apply to a
	// request. The interceptors read it for each request, so the proxy daemon
	// can swap in a new policy with no restart. nil means the policy of the
	// process, cloudpolicy.Global.
	Policy cloudpolicy.Source

	// BreakerOpenPeriod overrides the open period of the circuit breaker. Zero
	// keeps the default of the mode.
	BreakerOpenPeriod time.Duration

	// OnNoVerdictBlocked is called for each package that paranoid mode blocks
	// without a malware verdict.
	OnNoVerdictBlocked func(pkg *packagev1.PackageVersion, err error)
}

// currentPolicy returns the policy of src, or the policy of the process when
// src is nil.
func currentPolicy(src cloudpolicy.Source) *cloudpolicy.Policy {
	if src == nil {
		return cloudpolicy.Global().Current()
	}
	return src.Current()
}

// InterceptorFactory creates ecosystem-specific interceptors for the proxy
type InterceptorFactory struct {
	analyzer         analyzer.PackageVersionAnalyzer
	cache            AnalysisCache
	statsCollector   *AnalysisStatsCollector
	confirmationChan chan *ConfirmationRequest
	execContext      InterceptorContext
	registries       *RegistryCatalog
}

// NewInterceptorFactory creates a new interceptor factory with shared dependencies
func NewInterceptorFactory(
	analyzer analyzer.PackageVersionAnalyzer,
	cache AnalysisCache,
	statsCollector *AnalysisStatsCollector,
	confirmationChan chan *ConfirmationRequest,
	execContext InterceptorContext,
	registries []config.ProxyRegistryConfig,
) (*InterceptorFactory, error) {
	catalog, err := NewRegistryCatalog(registries, execContext.GoProxyURLs)
	if err != nil {
		var conflict *config.GoProxyConflictError
		if errors.As(err, &conflict) {
			return nil, config.NewGoProxyConflictError(conflict)
		}
		return nil, config.NewInvalidProxyRegistriesError(err)
	}
	return &InterceptorFactory{
		analyzer:         analyzer,
		cache:            cache,
		statsCollector:   statsCollector,
		confirmationChan: confirmationChan,
		execContext:      execContext,
		registries:       catalog,
	}, nil
}

// GoProxyNotices names the GOPROXY entries of this run that PMG does not
// analyze.
func (f *InterceptorFactory) GoProxyNotices() []string {
	return f.registries.GoProxyNotices()
}

// CreateInterceptor creates an interceptor for the specified ecosystem
// Returns an error if the ecosystem is not supported for proxy-based interception
func (f *InterceptorFactory) CreateInterceptor(ecosystem packagev1.Ecosystem) (proxy.Interceptor, error) {
	switch ecosystem {
	case packagev1.Ecosystem_ECOSYSTEM_NPM:
		return newNpmRegistryInterceptor(
			f.analyzer,
			f.cache,
			f.statsCollector,
			f.confirmationChan,
			f.execContext,
			f.registries.registrySet(packagev1.Ecosystem_ECOSYSTEM_NPM),
		), nil

	case packagev1.Ecosystem_ECOSYSTEM_PYPI:
		return newPypiRegistryInterceptor(
			f.analyzer,
			f.cache,
			f.statsCollector,
			f.confirmationChan,
			f.execContext,
			f.registries.registrySet(packagev1.Ecosystem_ECOSYSTEM_PYPI),
		), nil

	case packagev1.Ecosystem_ECOSYSTEM_GO:
		return newGoRegistryInterceptor(
			f.analyzer,
			f.cache,
			f.statsCollector,
			f.confirmationChan,
			f.execContext,
			f.registries.registrySet(packagev1.Ecosystem_ECOSYSTEM_GO),
		), nil

	case packagev1.Ecosystem_ECOSYSTEM_CARGO:
		return newCargoRegistryInterceptor(
			f.analyzer,
			f.cache,
			f.statsCollector,
			f.confirmationChan,
			f.execContext,
			f.registries.registrySet(packagev1.Ecosystem_ECOSYSTEM_CARGO),
		), nil

	default:
		return nil, fmt.Errorf("proxy-based interception not yet supported for ecosystem: %s", ecosystem.String())
	}
}

func (f *InterceptorFactory) CreateInterceptors(ecosystems ...packagev1.Ecosystem) ([]proxy.Interceptor, error) {
	result := make([]proxy.Interceptor, 0, len(ecosystems)+1)
	for _, ecosystem := range ecosystems {
		interceptor, err := f.CreateInterceptor(ecosystem)
		if err != nil {
			return nil, fmt.Errorf("create interceptor for %s: %w", ecosystem.String(), err)
		}
		result = append(result, interceptor)
	}
	return append(result, NewAuditLoggerInterceptor(f.registries)), nil
}

// SupportedEcosystems returns a list of ecosystems that support proxy-based interception
func SupportedEcosystems() []packagev1.Ecosystem {
	return []packagev1.Ecosystem{
		packagev1.Ecosystem_ECOSYSTEM_NPM,
		packagev1.Ecosystem_ECOSYSTEM_PYPI,
		packagev1.Ecosystem_ECOSYSTEM_GO,
		packagev1.Ecosystem_ECOSYSTEM_CARGO,
	}
}

// IsSupported checks if an ecosystem supports proxy-based interception
func IsSupported(ecosystem packagev1.Ecosystem) bool {
	for _, supported := range SupportedEcosystems() {
		if ecosystem == supported {
			return true
		}
	}

	return false
}
