package interceptors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/policy/match"
	"github.com/safedep/pmg/analyzer"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/proxy"
	gobreaker "github.com/sony/gobreaker/v2"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// baseRegistryInterceptor provides common functionality for registry interceptors
// It contains ecosystem-agnostic methods that can be reused by specific registry implementations
type baseRegistryInterceptor struct {
	analyzer         analyzer.PackageVersionAnalyzer
	statsCollector   *AnalysisStatsCollector
	confirmationChan chan *ConfirmationRequest
	circuitBreaker   *gobreaker.CircuitBreaker[*analyzer.PackageVersionAnalysisResult]
	execContext      InterceptorContext

	snapshotMu sync.Mutex
	snapshot   *analysisSnapshot
}

func newBaseRegistryInterceptor(name string, a analyzer.PackageVersionAnalyzer, cache AnalysisCache,
	stats *AnalysisStatsCollector, confirmations chan *ConfirmationRequest, ctx InterceptorContext) baseRegistryInterceptor {
	return baseRegistryInterceptor{
		analyzer:         a,
		snapshot:         &analysisSnapshot{cache: cache},
		statsCollector:   stats,
		confirmationChan: confirmations,
		circuitBreaker:   newAnalyzerCircuitBreaker(name, ctx.BreakerOpenPeriod),
		execContext:      ctx,
	}
}

const (
	analysisTimeout = 10 * time.Second

	// An open breaker blocks every package in paranoid mode, so it probes the
	// service again sooner. In default mode it allows them without analysis.
	breakerOpenPeriod         = 30 * time.Second
	paranoidBreakerOpenPeriod = 10 * time.Second

	halfOpenPoll = 100 * time.Millisecond

	// minAnalysisBudget is the least time that a query gets after the wait for
	// the probe. A shorter query ends at its deadline and trips the breaker.
	minAnalysisBudget = 2 * time.Second
)

var errNoAnalysisBudget = errors.New("the analysis time ran out while the circuit breaker tested the service")

func newAnalyzerCircuitBreaker(name string, openPeriod time.Duration) *gobreaker.CircuitBreaker[*analyzer.PackageVersionAnalysisResult] {
	if openPeriod > 0 {
		return newAnalyzerCircuitBreakerWithTimeout(name, openPeriod)
	}
	if config.Get().FailClosed() {
		return newAnalyzerCircuitBreakerWithTimeout(name, paranoidBreakerOpenPeriod)
	}
	return newAnalyzerCircuitBreakerWithTimeout(name, breakerOpenPeriod)
}

func newAnalyzerCircuitBreakerWithTimeout(name string, cooldown time.Duration) *gobreaker.CircuitBreaker[*analyzer.PackageVersionAnalysisResult] {
	return gobreaker.NewCircuitBreaker[*analyzer.PackageVersionAnalysisResult](gobreaker.Settings{
		Name:         name,
		MaxRequests:  1,
		Timeout:      cooldown,
		IsSuccessful: analyzerTransportOK,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= 3
		},
		OnStateChange: func(name string, from gobreaker.State, to gobreaker.State) {
			log.Infof("Circuit breaker %s: %s -> %s", name, from, to)
		},
	})
}

// An RPC error can show that the service answered even when it gave no verdict.
func analyzerTransportOK(err error) bool {
	if s, ok := status.FromError(err); ok {
		switch s.Code() {
		case codes.Unavailable, codes.DeadlineExceeded:
			return false
		case codes.Canceled:
			return !errors.Is(err, grpc.ErrClientConnClosing) //nolint:staticcheck // gRPC also uses Canceled when the connection closes.
		default:
			return true
		}
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) {
		return false
	}
	var opErr *net.OpError
	return !errors.As(err, &opErr)
}

func (b *baseRegistryInterceptor) policy() *cloudpolicy.Policy {
	return currentPolicy(b.execContext.Policy)
}

// policyBlock runs before every other step, because a block entry needs no
// verdict and wins over every trust entry, trusted_packages and
// PMG_INSECURE_INSTALLATION. Its result is never cached, so a block that
// arrives later applies to a package that pmg screened before.
func (b *baseRegistryInterceptor) policyBlock(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	name, version string,
) (*proxy.InterceptorResponse, bool) {
	m, ok := b.policy().Block(ecosystem, name, version)
	if !ok {
		return nil, false
	}

	log.Warnf("[%s] Blocking %s/%s@%s by package rule %s", ctx.RequestID, ecosystem.String(), name, version, m.Rule.ID)

	rule := &proxy.PolicyRuleBlock{
		RuleID: m.Rule.ID,
		Reason: m.Rule.Reason,
		Cloud:  m.Cloud(),
		File:   m.Rule.Origin.Path,
	}
	if m.Applied != nil {
		rule.Revision = m.Applied.Revision
		rule.DefaultPolicyRevision = m.Applied.DefaultPolicyRevision
	}
	blockCtx := &proxy.BlockContext{
		Ecosystem:      ecosystem,
		PackageName:    name,
		PackageVersion: version,
		PolicyRule:     rule,
	}

	audit.LogRuleBlocked(&packagev1.PackageVersion{
		Package: &packagev1.Package{Ecosystem: ecosystem, Name: name},
		Version: version,
	}, m.Rule.ID, m.Rule.Reason, m.Citation)

	if b.statsCollector != nil {
		b.statsCollector.RecordRuleBlocked(blockCtx)
	}

	return &proxy.InterceptorResponse{
		Action:       proxy.ActionBlock,
		BlockCode:    http.StatusForbidden,
		BlockReason:  proxy.BlockReasonPolicyRule,
		BlockContext: blockCtx,
	}, true
}

// trustedByPolicy runs only after the malware query, so a trust entry never
// skips the query. It also waives a verdict that paranoid turned into a
// block.
func (b *baseRegistryInterceptor) trustedByPolicy(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	name, version string,
	result *analyzer.PackageVersionAnalysisResult,
) (*proxy.InterceptorResponse, bool) {
	if !result.IsMalware {
		return nil, false
	}
	if result.Action != analyzer.ActionConfirm && result.Action != analyzer.ActionBlock {
		return nil, false
	}

	// match refuses every trust entry for verified malware. pmg checks the
	// verdict again, so a bug in one place cannot allow verified malware.
	m, ok := b.policy().TrustMalware(ecosystem, name, version, result.IsVerified)
	if !ok || result.IsVerified {
		return nil, false
	}

	log.Warnf("[%s] Allowing flagged package %s/%s@%s by trust entry %s of the cloud policy",
		ctx.RequestID, ecosystem.String(), name, version, m.Rule.ID)

	audit.LogRuleTrusted(result.PackageVersion, m.Rule.ID, match.ScopeMalware.String(), m.Citation)
	audit.LogInstallAllowed(result.PackageVersion, 1)

	if b.statsCollector != nil {
		b.statsCollector.RecordAllowed(result)
	}

	return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, true
}

// fastAllow short-circuits the request when no security control should run for
// this concrete version: insecure mode (PMG_INSECURE_INSTALLATION, analysis globally off) or a
// trusted package (waives every control). It returns (response, true) when it
// handled the request; (nil, false) otherwise. Insecure is checked first to
// preserve the previous ordering inside analyzePackage.
func (b *baseRegistryInterceptor) fastAllow(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	name, version string,
) (*proxy.InterceptorResponse, bool) {
	pkgVersion := &packagev1.PackageVersion{
		Package: &packagev1.Package{Ecosystem: ecosystem, Name: name},
		Version: version,
	}

	if config.Get().InsecureInstallation {
		log.Debugf("[%s] Skipping insecure installation", ctx.RequestID)
		audit.LogInstallInsecureBypass(pkgVersion)
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, true
	}

	if config.IsTrustedPackageRef(ecosystem, name, version) {
		log.Debugf("[%s] Skipping trusted package: %s/%s@%s", ctx.RequestID, ecosystem.String(), name, version)
		audit.LogInstallTrustedAllowed(pkgVersion)
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, true
	}

	return nil, false
}

// Each active bundle owns one set of RPC answers and in-flight requests.
// Requests that finish after a swap can only write to their original set.
type analysisSnapshot struct {
	generation malysisbundle.CacheToken
	cache      AnalysisCache
	inflight   singleflight.Group
}

func (b *baseRegistryInterceptor) snapshotFor(generation malysisbundle.CacheToken) *analysisSnapshot {
	if b.execContext.Bundle == nil {
		return b.snapshot
	}
	b.snapshotMu.Lock()
	defer b.snapshotMu.Unlock()
	if b.snapshot.generation == generation {
		return b.snapshot
	}
	next := &analysisSnapshot{generation: generation, cache: NewInMemoryAnalysisCache()}
	if b.execContext.Bundle.State().Generation == generation {
		b.snapshot = next
	}
	return next
}

type packageAnalysis struct {
	*analyzer.PackageVersionAnalysisResult
	generation       malysisbundle.CacheToken
	bundleReadFailed bool
}

// analyzePackage analyzes a package using the configured analyzer with caching
// This method is ecosystem-agnostic and can be used by any registry interceptor
func (b *baseRegistryInterceptor) analyzePackage(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	packageName string,
	packageVersion string,
) (packageAnalysis, error) {
	pkgVersion := &packagev1.PackageVersion{
		Package: &packagev1.Package{
			Ecosystem: ecosystem,
			Name:      packageName,
		},
		Version: packageVersion,
	}

	var decision packageAnalysis
	if store := b.execContext.Bundle; store != nil {
		lookup, err := store.Lookup(pkgVersion)
		decision.generation = lookup.Generation
		switch {
		case err != nil && (lookup.Readable || !errors.Is(err, malysisbundle.ErrNoFile)):
			log.Warnf("Cannot read the Threat Intel bundle for %s@%s: %v", packageName, packageVersion, err)
			decision.bundleReadFailed = true
		case lookup.Found:
			decision.PackageVersionAnalysisResult = analyzer.NewVerifiedMalwareResult(pkgVersion, lookup.AnalysisID.String())
			return decision, nil
		}
	}
	snapshot := b.snapshotFor(decision.generation)
	result, err := b.queryPackage(ctx, pkgVersion, snapshot)
	decision.PackageVersionAnalysisResult = result
	return decision, err
}

func (b *baseRegistryInterceptor) queryPackage(ctx *proxy.RequestContext, pkgVersion *packagev1.PackageVersion, snapshot *analysisSnapshot) (*analyzer.PackageVersionAnalysisResult, error) {
	ecosystem := pkgVersion.GetPackage().GetEcosystem().String()
	packageName, packageVersion := pkgVersion.GetPackage().GetName(), pkgVersion.GetVersion()
	if cached, ok := snapshot.cache.Get(ecosystem, packageName, packageVersion); ok {
		log.Debugf("[%s] Using cached analysis result for %s@%s", ctx.RequestID, packageName, packageVersion)
		return cached, nil
	}

	log.Debugf("[%s] Analyzing package %s@%s", ctx.RequestID, packageName, packageVersion)

	key := ecosystem + ":" + packageName + ":" + packageVersion
	resultAny, err, _ := snapshot.inflight.Do(key, func() (interface{}, error) {
		// Re-check the cache: a previous in-flight analysis for this key may
		// have populated it after our own cache miss above.
		if cached, ok := snapshot.cache.Get(ecosystem, packageName, packageVersion); ok {
			return cached, nil
		}

		analysisCtx, cancel := context.WithTimeout(context.Background(), analysisTimeout)
		defer cancel()

		result, err := b.execute(analysisCtx, func() (*analyzer.PackageVersionAnalysisResult, error) {
			res, err := b.analyzer.Analyze(analysisCtx, pkgVersion)
			if err != nil {
				// NotFound means the package is not in the analysis DB — this is expected
				// and should not count as a circuit breaker failure.
				// Since gRPC v1.75.0, status.FromError unwraps error chains via errors.As.
				if s, ok := status.FromError(err); ok && s.Code() == codes.NotFound {
					log.Debugf("[%s] Package %s@%s not found in analysis DB, allowing", ctx.RequestID, packageName, packageVersion)
					return &analyzer.PackageVersionAnalysisResult{
						PackageVersion: pkgVersion,
						Action:         analyzer.ActionAllow,
					}, nil
				}
			}

			return res, err
		})
		if err != nil {
			return nil, err
		}

		if result == nil {
			return nil, errors.New("analyzer returned no result")
		}
		snapshot.cache.Set(ecosystem, packageName, packageVersion, result)
		return result, nil
	})
	if err != nil {
		return nil, fmt.Errorf("analyzer failed: %w", err)
	}

	// Fail loudly rather than panic in the proxy hot path if a future change to
	// the singleflight closure ever returns a different type or a nil result.
	result, ok := resultAny.(*analyzer.PackageVersionAnalysisResult)
	if !ok || result == nil {
		return nil, fmt.Errorf("analyzer returned unexpected result type %T for %s@%s", resultAny, packageName, packageVersion)
	}

	log.Debugf("[%s] Analysis complete for %s@%s: action=%d", ctx.RequestID, packageName, packageVersion, result.Action)

	return result, nil
}

// execute lets a request in paranoid mode wait for the probe of the half-open
// breaker, so that one short failure does not block a whole burst.
func (b *baseRegistryInterceptor) execute(ctx context.Context,
	analyze func() (*analyzer.PackageVersionAnalysisResult, error)) (*analyzer.PackageVersionAnalysisResult, error) {
	for waited := false; ; waited = true {
		if deadline, ok := ctx.Deadline(); waited && ok && time.Until(deadline) < minAnalysisBudget {
			return nil, errNoAnalysisBudget
		}

		result, err := b.circuitBreaker.Execute(analyze)
		if !errors.Is(err, gobreaker.ErrTooManyRequests) || !config.Get().FailClosed() {
			return result, err
		}

		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(halfOpenPoll):
		}
	}
}

// handleUnanalyzed reports a paranoid block through OnNoVerdictBlocked,
// because the logger is off without --debug.
func (b *baseRegistryInterceptor) handleUnanalyzed(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	name, version string,
	err error,
) *proxy.InterceptorResponse {
	log.Errorf("[%s] Failed to analyze package %s@%s: %v", ctx.RequestID, name, version, err)

	failClosed := config.Get().FailClosed()
	pkgVersion := &packagev1.PackageVersion{
		Package: &packagev1.Package{Ecosystem: ecosystem, Name: name},
		Version: version,
	}
	if b.statsCollector != nil {
		b.statsCollector.RecordUnanalyzed(pkgVersion)
	}
	if !failClosed {
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}
	}

	log.Warnf("[%s] Paranoid mode blocked %s/%s@%s without a malware verdict", ctx.RequestID, ecosystem.String(), name, version)
	block := &proxy.BlockContext{Ecosystem: ecosystem, PackageName: name, PackageVersion: version}
	if b.statsCollector != nil {
		b.statsCollector.RecordNoVerdictBlocked(block)
	}
	audit.LogNoVerdictBlocked(pkgVersion, err)
	if b.execContext.OnNoVerdictBlocked != nil {
		b.execContext.OnNoVerdictBlocked(pkgVersion, err)
	}

	// 503 and not 403, because an outage and not a policy refused the package.
	return &proxy.InterceptorResponse{
		Action:       proxy.ActionBlock,
		BlockCode:    http.StatusServiceUnavailable,
		BlockReason:  proxy.BlockReasonNoVerdict,
		BlockContext: block,
	}
}

// handleAnalysisResult processes the analysis result and returns appropriate response action
// This method is ecosystem agnostic and handles the analysis result uniformly
func (b *baseRegistryInterceptor) handleAnalysisResult(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	packageName string,
	packageVersion string,
	result *analyzer.PackageVersionAnalysisResult,
) (*proxy.InterceptorResponse, error) {
	resp, _, err := b.handleVerdict(ctx, ecosystem, packageName, packageVersion, result)
	return resp, err
}

// handleVerdict is handleAnalysisResult that also reports whether a package
// rule decided the outcome. A caller that reuses an outcome must not reuse
// one that a rule decided, because the policy can change at any time.
func (b *baseRegistryInterceptor) handleVerdict(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	packageName string,
	packageVersion string,
	result *analyzer.PackageVersionAnalysisResult,
) (*proxy.InterceptorResponse, bool, error) {
	if b.statsCollector != nil {
		b.statsCollector.ClearNoVerdictBlock(ecosystem, packageName, packageVersion)
	}
	if resp, ok := b.trustedByPolicy(ctx, ecosystem, packageName, packageVersion, result); ok {
		return resp, true, nil
	}
	resp, err := b.verdictResponse(ctx, ecosystem, packageName, packageVersion, result)
	return resp, false, err
}

func (b *baseRegistryInterceptor) verdictResponse(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	packageName string,
	packageVersion string,
	result *analyzer.PackageVersionAnalysisResult,
) (*proxy.InterceptorResponse, error) {
	switch result.Action {
	case analyzer.ActionBlock:
		log.Warnf("[%s] Blocking malicious package %s@%s", ctx.RequestID, packageName, packageVersion)

		audit.LogMalwareBlocked(result.PackageVersion, result.Summary, result.AnalysisID, result.ReferenceURL, result.IsMalware, result.IsVerified)

		if b.statsCollector != nil {
			b.statsCollector.RecordBlocked(result)
		}

		return &proxy.InterceptorResponse{
			Action:      proxy.ActionBlock,
			BlockCode:   http.StatusForbidden,
			BlockReason: proxy.BlockReasonMalware,
			BlockContext: &proxy.BlockContext{
				Ecosystem:           ecosystem,
				PackageName:         packageName,
				PackageVersion:      packageVersion,
				MalwareSummary:      result.Summary,
				MalwareReferenceURL: result.ReferenceURL,
			},
		}, nil

	case analyzer.ActionConfirm:
		log.Warnf("[%s] Package %s/%s@%s is suspicious, requesting user confirmation", ctx.RequestID, ecosystem.String(), packageName, packageVersion)

		confirmed, err := b.requestUserConfirmation(ctx, result)
		if err != nil {
			log.Errorf("[%s] Failed to get user confirmation: %v", ctx.RequestID, err)

			if b.statsCollector != nil {
				b.statsCollector.RecordBlocked(result)
			}

			return &proxy.InterceptorResponse{
				Action:      proxy.ActionBlock,
				BlockCode:   http.StatusForbidden,
				BlockReason: proxy.BlockReasonConfirmationFailed,
				BlockContext: &proxy.BlockContext{
					Ecosystem:      ecosystem,
					PackageName:    packageName,
					PackageVersion: packageVersion,
				},
			}, nil
		}

		if !confirmed {
			log.Infof("[%s] User declined installation of suspicious package %s/%s@%s", ctx.RequestID, ecosystem.String(), packageName, packageVersion)

			audit.LogMalwareBlocked(result.PackageVersion, result.Summary, result.AnalysisID, result.ReferenceURL, result.IsMalware, result.IsVerified)

			if b.statsCollector != nil {
				b.statsCollector.RecordUserCancelled(result)
			}

			return &proxy.InterceptorResponse{
				Action:      proxy.ActionBlock,
				BlockCode:   http.StatusForbidden,
				BlockReason: proxy.BlockReasonUserDeclined,
				BlockContext: &proxy.BlockContext{
					Ecosystem:           ecosystem,
					PackageName:         packageName,
					PackageVersion:      packageVersion,
					MalwareSummary:      result.Summary,
					MalwareReferenceURL: result.ReferenceURL,
				},
			}, nil
		}

		audit.LogMalwareConfirmed(result.PackageVersion, result.AnalysisID, result.IsMalware, result.IsVerified)
		audit.LogInstallAllowed(result.PackageVersion, 1)

		if b.statsCollector != nil {
			b.statsCollector.RecordConfirmed(result)
		}

		log.Infof("[%s] User confirmed installation of suspicious package %s/%s@%s", ctx.RequestID, ecosystem.String(), packageName, packageVersion)
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, nil

	case analyzer.ActionAllow:
		audit.LogInstallAllowed(result.PackageVersion, 1)

		if b.statsCollector != nil {
			b.statsCollector.RecordAllowed(result)
		}

		// A flagged package allowed only because of a tenant-specific exclusion is
		// a security-relevant trust decision; surface it so it is never silent.
		if result.IsExcluded {
			log.Warnf("[%s] Allowing flagged package %s/%s@%s due to tenant exclusion (%s)",
				ctx.RequestID, ecosystem.String(), packageName, packageVersion, result.ExclusionReason)
		} else {
			log.Debugf("[%s] Package %s/%s@%s is safe, allowing request", ctx.RequestID, ecosystem.String(), packageName, packageVersion)
		}
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, nil

	default:
		if config.Get().FailClosed() {
			return b.handleUnanalyzed(ctx, ecosystem, packageName, packageVersion,
				fmt.Errorf("unknown analysis action %d", result.Action)), nil
		}

		audit.LogInstallAllowed(result.PackageVersion, 1)

		if b.statsCollector != nil {
			b.statsCollector.RecordAllowed(result)
		}

		log.Warnf("[%s] Unknown analysis action %d for package %s/%s@%s, allowing by default", ctx.RequestID, result.Action, ecosystem.String(), packageName, packageVersion)
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, nil
	}
}

// requestUserConfirmation sends a confirmation request and blocks waiting for user response
func (b *baseRegistryInterceptor) requestUserConfirmation(
	ctx *proxy.RequestContext,
	result *analyzer.PackageVersionAnalysisResult,
) (bool, error) {
	req := NewConfirmationRequest(result.PackageVersion, result)

	select {
	case b.confirmationChan <- req:
	case <-time.After(5 * time.Second):
		return false, fmt.Errorf("timeout sending confirmation request")
	}

	// Block waiting for user response
	// Producer is responsible for closing the response channel to prevent goroutine leaks.
	select {
	case confirmed := <-req.ResponseChan:
		return confirmed, nil
	case <-time.After(5 * time.Minute):
		return false, fmt.Errorf("timeout waiting for user confirmation")
	}
}

// registryRequestMatcher gives an ecosystem interceptor its MITM and
// intercept decisions from a registry set. Embed it and the interceptor
// satisfies proxy.MITMDecider and the ShouldIntercept contract.
type registryRequestMatcher struct {
	registries registrySet
}

func (m *registryRequestMatcher) ShouldMITM(ctx *proxy.RequestContext) bool {
	if ctx == nil {
		return false
	}
	return registryHostSupportsAnalysis(m.registries, ctx.Hostname, ctx.Port)
}

func (m *registryRequestMatcher) ShouldIntercept(ctx *proxy.RequestContext) bool {
	return registryRequestMatch(m.registries, ctx) != nil
}

// registryRequestHandler is the ecosystem-specific half of the shared
// registry read-path flow.
type registryRequestHandler interface {
	handleArtifact(ctx *proxy.RequestContext, match *registryMatch, name, version string) (*proxy.InterceptorResponse, error)
	handleMetadataRequest(ctx *proxy.RequestContext, match *registryMatch, pkgInfo packageInfo) (*proxy.InterceptorResponse, error)
}

// handleRegistryRequest is the shared registry request flow: match the
// endpoint, gate on reads, parse the URL, and dispatch to the ecosystem's
// artifact or metadata handler. Paranoid mode blocks unresolved identities.
func handleRegistryRequest(
	ctx *proxy.RequestContext,
	registries registrySet,
	ecosystemLabel string,
	handler registryRequestHandler,
) (*proxy.InterceptorResponse, error) {
	log.Debugf("[%s] Handling %s registry request: %s", ctx.RequestID, ecosystemLabel, ctx.URL.Path)

	matches := registryRequestMatches(registries, ctx)
	if len(matches) == 0 {
		// Shouldn't happen if ShouldIntercept is working correctly
		log.Warnf("[%s] No registry config found for hostname: %s", ctx.RequestID, ctx.Hostname)
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, nil
	}
	match := &matches[0]

	// Analysis and cooldown only ever act on reads. Anything else (publish,
	// registry API calls) passes through untouched: no header rewrites, no
	// response modifiers.
	if ctx.Method != http.MethodGet && ctx.Method != http.MethodHead {
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, nil
	}

	endpoint := match.Endpoint
	if !endpoint.Analyze {
		log.Debugf("[%s] Skipping analysis for %s registry (not supported for analysis): %s",
			ctx.RequestID, endpoint.Host, ctx.URL.String())
		return &proxy.InterceptorResponse{Action: proxy.ActionAllow}, nil
	}

	pkgInfo, parseErr := endpoint.Parser.ParseURL(match.RelativePath)
	for index := 1; index < len(matches); index++ {
		other := &matches[index]
		if !other.Endpoint.Analyze {
			continue
		}
		otherInfo, err := other.Endpoint.Parser.ParseURL(other.RelativePath)
		if err != nil || otherInfo == nil {
			continue
		}
		if parseErr != nil || pkgInfo == nil {
			match, pkgInfo, parseErr = other, otherInfo, nil
			continue
		}
		if otherInfo.GetName() != pkgInfo.GetName() || otherInfo.GetVersion() != pkgInfo.GetVersion() {
			return ambiguousRegistryIdentity(ctx), nil
		}
	}
	endpoint = match.Endpoint

	if parseErr == nil && pkgInfo != nil && packageInfoHasCompleteIdentity(pkgInfo) {
		return handler.handleArtifact(ctx, match, pkgInfo.GetName(), pkgInfo.GetVersion())
	}

	if parseErr != nil {
		logRegistryParseFailure(ctx, endpoint, ecosystemLabel, parseErr)
		return unresolvedRegistryIdentity(ctx), nil
	}
	if pkgInfo == nil {
		return unresolvedRegistryIdentity(ctx), nil
	}

	if !pkgInfo.IsFileDownload() {
		return handler.handleMetadataRequest(ctx, match, pkgInfo)
	}

	return unresolvedRegistryIdentity(ctx), nil
}

// ambiguousRegistryIdentity blocks a request that two nested endpoints on one
// origin read as two packages, for example /example.com/github.com/x/@v/v1.zip
// under the GOPROXY bases "" and "/example.com". PMG cannot tell which base
// the client used, so it cannot pick the package to analyze.
func ambiguousRegistryIdentity(ctx *proxy.RequestContext) *proxy.InterceptorResponse {
	log.Warnf("[%s] Blocked a registry request that nested endpoints read as different packages", ctx.RequestID)
	return &proxy.InterceptorResponse{
		Action:       proxy.ActionBlock,
		BlockCode:    http.StatusForbidden,
		BlockMessage: "PMG blocked this registry request because two registry endpoints on this host read it as different packages. Remove the nested entry from GOPROXY.",
	}
}

func unresolvedRegistryIdentity(ctx *proxy.RequestContext) *proxy.InterceptorResponse {
	if config.Get().FailClosed() {
		log.Warnf("[%s] Paranoid mode blocked a registry request with an unresolved package identity", ctx.RequestID)
		return &proxy.InterceptorResponse{
			Action:       proxy.ActionBlock,
			BlockCode:    http.StatusForbidden,
			BlockMessage: "PMG blocked this registry request because paranoid mode is enabled. PMG could not identify the package from the URL. Check the registry URL or disable paranoid mode to allow requests without analysis.",
		}
	}
	return &proxy.InterceptorResponse{Action: proxy.ActionAllow}
}
