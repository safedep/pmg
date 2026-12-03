package proxye2e

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/oklog/ulid/v2"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudsync/bundletest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bundleID = "01J00000000000000000000001"

func openTestBundle(t *testing.T, dir string, opts ...malysisbundle.StoreOption) (*malysisbundle.Store, Option) {
	t.Helper()
	store, err := malysisbundle.NewStore(dir, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	return store, func(o *options) { o.bundle = store }
}

func TestBundleBlocksWithOpenBreaker(t *testing.T) {
	const name, version = "bundle-test", "1.0.0"
	pv := &packagev1.PackageVersion{Package: &packagev1.Package{Ecosystem: packagev1.Ecosystem_ECOSYSTEM_NPM, Name: name}, Version: version}
	var w malysisbundle.Writer
	const allID = "01J00000000000000000000002"
	require.NoError(t, w.SetPackage(pv.Package, ulid.MustParse(allID)))
	require.NoError(t, w.SetVersion(pv, ulid.MustParse(bundleID)))
	dir := t.TempDir()
	_, err := bundletest.Publish(dir, &w, 7, time.Unix(1, 0))
	require.NoError(t, err)
	_, bundle := openTestBundle(t, dir)
	for _, paranoid := range []bool{false, true} {
		RunCases(t, []TestCase{{Name: fmt.Sprintf("paranoid=%t", paranoid), Options: []Option{bundle}, Config: func(rc *config.RuntimeConfig) { rc.Config.Paranoid = paranoid },
			Setup: func(h *Harness) {
				h.Analyzer.SetNpm("unknown", version, NotFound())
				for i := range 4 {
					h.Analyzer.SetNpm(fmt.Sprintf("outage-%d", i), version, ServerError())
				}
			},
			Exec: func(h *Harness) ExecResult {
				assert.False(h.t, h.Npm().Download("unknown", version).Blocked)
				for i := range 4 {
					resp := h.Npm().Download(fmt.Sprintf("outage-%d", i), version)
					assert.Equal(h.t, paranoid, resp.Blocked)
				}
				return ExecResult{Requests: []RequestOutcome{h.Npm().Download(name, version), h.Npm().Download(name, "2.0.0")}}
			},
			Assert: func(t *testing.T, h *Harness, r ExecResult) {
				assert.Equal(t, 0, h.Analyzer.AnalyzedCount("outage-3", version), "the transport failures opened the breaker")
				events := h.Audit.Events(audit.EventTypeMalwareBlocked)
				require.Len(t, events, 2)
				for i, id := range []string{bundleID, allID} {
					assert.Equal(t, http.StatusForbidden, r.Requests[i].StatusCode)
					assert.Equal(t, id, events[i].AnalysisID)
					assert.True(t, events[i].IsVerified && events[i].IsMalware)
					assert.Empty(t, events[i].Details["reason"])
					reportURL := "https://app.safedep.io/community/malysis/" + id
					assert.Equal(t, reportURL, events[i].Details["reference_url"])
					assert.Contains(t, r.Requests[i].Body, "Reference: "+reportURL)
					assert.NotContains(t, r.Requests[i].Body, "Reason:")
					v := events[i].PackageVersion.GetVersion()
					assert.Zero(t, h.Analyzer.AnalyzedCount(name, v))
					assert.False(t, h.Registry.DownloadedTarball(name, v))
				}
			},
		}})
	}
}

func TestGoBundleRefresh(t *testing.T) {
	const module, version = "example.com/bundle-test", "v1.0.0"
	pv := &packagev1.PackageVersion{Package: &packagev1.Package{Ecosystem: packagev1.Ecosystem_ECOSYSTEM_GO, Name: module}, Version: version}
	var flagged, empty malysisbundle.Writer
	require.NoError(t, flagged.SetVersion(pv, ulid.MustParse(bundleID)))
	dir := t.TempDir()
	store, bundle := openTestBundle(t, dir, malysisbundle.WithReaderRefreshInterval(10*time.Millisecond))
	publish := func(t *testing.T, w *malysisbundle.Writer) string {
		t.Helper()
		prev := store.State().Generation
		path, err := bundletest.Publish(dir, w, 5, time.Unix(1, 0))
		require.NoError(t, err)
		require.Eventually(t, func() bool { return store.State().Generation != prev }, 5*time.Second, time.Millisecond)
		return path
	}
	RunCases(t, []TestCase{{Name: "first install, failed refresh and repair at the same revision", Options: []Option{bundle},
		Setup: func(h *Harness) {
			h.Registry.AddGoModule(GoModule{Path: module, Versions: []GoVersion{{Version: version, PublishedAt: old()}}})
			h.Analyzer.SetGo(module, version, Clean())
		}, Exec: func(h *Harness) ExecResult {
			zip := func() int { return h.Go().DownloadZip(module, version).StatusCode }
			require.Equal(h.t, http.StatusOK, zip())
			require.Equal(h.t, http.StatusOK, zip())
			require.Equal(h.t, 1, h.Analyzer.AnalyzedCount(module, version))
			publish(h.t, &flagged)
			require.Equal(h.t, http.StatusForbidden, zip())
			require.Equal(h.t, 1, h.Analyzer.AnalyzedCount(module, version))
			// A partial external publication leaves the last verified reader active.
			require.NoError(h.t, os.WriteFile(filepath.Join(dir, "state.json"), []byte("{}"), 0o600))
			require.Never(h.t, func() bool { return zip() != http.StatusForbidden }, 65*time.Millisecond, 10*time.Millisecond)
			publish(h.t, &empty)
			require.Equal(h.t, http.StatusOK, zip())
			require.Equal(h.t, 2, h.Analyzer.AnalyzedCount(module, version), "withdrawal invalidates both caches")
			publish(h.t, &flagged)
			return ExecResult{Requests: []RequestOutcome{h.Go().DownloadZip(module, version)}}
		}, Assert: func(t *testing.T, h *Harness, r ExecResult) {
			assert.Equal(t, http.StatusForbidden, r.Requests[0].StatusCode)
			assert.Equal(t, 2, h.Analyzer.AnalyzedCount(module, version))
		}}})
}

func TestGoBundleRetriesFailedRead(t *testing.T) {
	const module, version = "example.com/bundle-test", "v1.0.0"
	pv := &packagev1.PackageVersion{Package: &packagev1.Package{Ecosystem: packagev1.Ecosystem_ECOSYSTEM_GO, Name: module}, Version: version}
	var w malysisbundle.Writer
	require.NoError(t, w.SetVersion(pv, ulid.MustParse(bundleID)))
	dir := t.TempDir()
	path, err := bundletest.Publish(dir, &w, 5, old())
	require.NoError(t, err)
	_, bundle := openTestBundle(t, dir)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	RunCases(t, []TestCase{{Name: "entry read recovers without a reader swap", Options: []Option{bundle},
		Setup: func(h *Harness) {
			h.Registry.AddGoModule(GoModule{Path: module, Versions: []GoVersion{{Version: version, PublishedAt: old()}}})
			require.NoError(h.t, os.Truncate(path, int64(len(data)-1)))
		}, Exec: func(h *Harness) ExecResult {
			require.Equal(h.t, http.StatusOK, h.Go().DownloadZip(module, version).StatusCode)
			require.NoError(h.t, os.WriteFile(path, data, 0o600))
			return ExecResult{Requests: []RequestOutcome{h.Go().DownloadZip(module, version)}}
		}, Assert: func(t *testing.T, h *Harness, r ExecResult) {
			assert.Equal(t, http.StatusForbidden, r.Requests[0].StatusCode)
			assert.Equal(t, 1, h.Analyzer.AnalyzedCount(module, version))
		}}})
}

func TestBundlePreservesPackageRulesAndBypasses(t *testing.T) {
	const toolchain, version = "golang.org/toolchain", "v0.0.1-go1.27.0.linux-amd64"
	var w malysisbundle.Writer
	for _, pkg := range []*packagev1.Package{
		{Ecosystem: packagev1.Ecosystem_ECOSYSTEM_NPM, Name: "evil"},
		{Ecosystem: packagev1.Ecosystem_ECOSYSTEM_GO, Name: toolchain},
	} {
		require.NoError(t, w.SetPackage(pkg, ulid.MustParse(bundleID)))
	}
	dir := t.TempDir()
	_, err := bundletest.Publish(dir, &w, 4, old())
	require.NoError(t, err)
	_, bundle := openTestBundle(t, dir)
	for _, tc := range []struct {
		name      string
		configure func(*config.RuntimeConfig)
		event     audit.EventType
	}{
		{"insecure", func(rc *config.RuntimeConfig) { rc.InsecureInstallation = true }, audit.EventTypeInstallInsecureBypass},
		{"local trust", func(rc *config.RuntimeConfig) {
			rc.Config.TrustedPackages = []config.TrustedPackage{{Purl: "pkg:npm/evil"}}
		}, audit.EventTypeInstallTrustedAllowed},
		{"package rule block", func(rc *config.RuntimeConfig) {
			rc.InsecureInstallation = true
			rc.Config.BlockedPackages = []config.BlockedPackage{{Purl: "pkg:npm/evil", Reason: "test"}}
		}, audit.EventTypeRuleBlocked},
	} {
		RunCases(t, []TestCase{{Name: tc.name, Options: []Option{bundle}, Config: tc.configure, Setup: func(h *Harness) { addEvil(h, ServerError()) },
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("evil", "1.2.4") },
			Assert: func(t *testing.T, h *Harness, r ExecResult) {
				blocked := tc.event == audit.EventTypeRuleBlocked
				assert.Equal(t, blocked, r.Blocked())
				assert.Equal(t, !blocked, h.Registry.DownloadedTarball("evil", "1.2.4"))
				assert.NotEmpty(t, h.Audit.Events(tc.event))
				assert.Empty(t, h.Audit.Events(audit.EventTypeMalwareBlocked))
				assert.Empty(t, h.Analyzer.Calls())
			}}})
	}
	RunCases(t, []TestCase{{Name: "Go toolchain", Options: []Option{bundle}, Setup: func(h *Harness) {
		h.Registry.AddGoModule(GoModule{Path: toolchain, Versions: []GoVersion{{Version: version, PublishedAt: old()}}})
	}, Exec: func(h *Harness) ExecResult { return h.Go().Install(toolchain, version) },
		Assert: func(t *testing.T, h *Harness, r ExecResult) {
			require.Len(t, r.Requests, 3)
			for _, request := range r.Requests {
				require.NoError(t, request.Err)
				assert.Equal(t, http.StatusOK, request.StatusCode, request.URL)
			}
			assert.True(t, h.Registry.DownloadedGoZip(toolchain, version))
			assert.Empty(t, h.Analyzer.Calls())
			assert.Empty(t, h.Audit.Events(audit.EventTypeMalwareBlocked))
		}}})
}
