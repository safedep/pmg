package interceptors

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/pmg/analyzer"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/cloudsync/bundletest"
	"github.com/safedep/pmg/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slowAtomicAnalyzer counts calls atomically and blocks briefly so concurrent
// callers overlap inside analyzePackage.
type slowAtomicAnalyzer struct {
	calls atomic.Int64
	delay time.Duration
}

func (s *slowAtomicAnalyzer) Name() string { return "slow-atomic" }

func (s *slowAtomicAnalyzer) Analyze(_ context.Context, pv *packagev1.PackageVersion) (*analyzer.PackageVersionAnalysisResult, error) {
	s.calls.Add(1)
	time.Sleep(s.delay)
	return &analyzer.PackageVersionAnalysisResult{PackageVersion: pv, Action: analyzer.ActionAllow}, nil
}

// TestAnalyzePackageDeduplicatesConcurrentCalls verifies that a burst of
// concurrent analyses for the same package version collapses into a single
// upstream analyzer call (head-of-line mitigation), while distinct packages
// are analyzed independently.
func TestAnalyzePackageDeduplicatesConcurrentCalls(t *testing.T) {
	mock := &slowAtomicAnalyzer{delay: 50 * time.Millisecond}
	base := newTestBaseInterceptor(mock)
	ctx := newTestRequestContext()

	const concurrency = 50

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := base.analyzePackage(ctx, packagev1.Ecosystem_ECOSYSTEM_NPM, "same-pkg", "1.0.0")
			assert.NoError(t, err)
			require.NotNil(t, result.PackageVersionAnalysisResult)
			assert.Equal(t, analyzer.ActionAllow, result.Action)
		}()
	}
	wg.Wait()

	assert.EqualValues(t, 1, mock.calls.Load(),
		"concurrent analyses of the same package version should collapse into one upstream call")

	// A subsequent call for the same package is served from cache (no new call).
	_, err := base.analyzePackage(ctx, packagev1.Ecosystem_ECOSYSTEM_NPM, "same-pkg", "1.0.0")
	require.NoError(t, err)
	assert.EqualValues(t, 1, mock.calls.Load(), "result should be cached after the first analysis")

	// A different package version triggers its own analysis.
	_, err = base.analyzePackage(ctx, packagev1.Ecosystem_ECOSYSTEM_NPM, "other-pkg", "2.0.0")
	require.NoError(t, err)
	assert.EqualValues(t, 2, mock.calls.Load(), "distinct package versions are analyzed independently")
}

type firstCallWaits struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int64
}

func (*firstCallWaits) Name() string { return "first-call-waits" }

func (a *firstCallWaits) Analyze(ctx context.Context, pv *packagev1.PackageVersion) (*analyzer.PackageVersionAnalysisResult, error) {
	if a.calls.Add(1) == 1 {
		close(a.started)
		select {
		case <-a.release:
			return &analyzer.PackageVersionAnalysisResult{PackageVersion: pv, Action: analyzer.ActionAllow}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return analyzer.NewVerifiedMalwareResult(pv, "new-report"), nil
}

func TestRefreshIsolatesInflightGoVerdicts(t *testing.T) {
	dir := t.TempDir()
	store, err := malysisbundle.NewStore(dir, malysisbundle.WithReaderRefreshInterval(time.Millisecond))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	i := newTestGoRegistryInterceptor(t, InterceptorContext{Bundle: store, Policy: cloudpolicy.Static{Policy: &cloudpolicy.Policy{}}})
	rpc := &firstCallWaits{started: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(rpc.release) })
	defer release()
	i.snapshot.cache = NewInMemoryAnalysisCache()
	i.analyzer = rpc
	type answer struct {
		resp *proxy.InterceptorResponse
		err  error
	}
	query := func() answer {
		r, e := i.handleArtifact(newTestRequestContext(), &registryMatch{Endpoint: &registryEndpoint{}}, "example.com/pkg", "v1.0.0")
		return answer{r, e}
	}
	old := make(chan answer, 1)
	go func() { old <- query() }()
	select {
	case <-rpc.started:
	case <-time.After(5 * time.Second):
		t.Fatal("first query did not start")
	}
	_, err = bundletest.Publish(dir, &malysisbundle.Writer{}, 1, time.Now())
	require.NoError(t, err)
	require.Eventually(t, func() bool { return store.State().Readable }, 5*time.Second, time.Millisecond)
	first := query()
	require.NoError(t, first.err)
	require.Equal(t, proxy.ActionBlock, first.resp.Action)
	release()
	previous := <-old
	require.NoError(t, previous.err)
	require.Equal(t, proxy.ActionAllow, previous.resp.Action)
	require.Equal(t, proxy.ActionBlock, query().resp.Action, "a late RPC cannot replace the current ZIP decision")
	i.now = func() time.Time { return time.Now().Add(2 * zipVerdictTTL) }
	require.Equal(t, proxy.ActionBlock, query().resp.Action, "a late RPC cannot replace the current analysis")
	assert.EqualValues(t, 2, rpc.calls.Load())
}
