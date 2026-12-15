package cloudsync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"buf.build/gen/go/safedep/api/grpc/go/safedep/services/malysis/v1/malysisv1grpc"
	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	v1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/malysis/v1"
	"github.com/oklog/ulid/v2"
	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/cloudsync/bundletest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type manifestFixture struct {
	malysisv1grpc.UnimplementedMalwareAnalysisServiceServer

	manifest *v1.MaliciousPackageBundleManifest
	requests chan metadata.MD
}

func (f *manifestFixture) GetMaliciousPackageBundleManifest(ctx context.Context, _ *v1.GetMaliciousPackageBundleManifestRequest) (*v1.GetMaliciousPackageBundleManifestResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	f.requests <- md
	return &v1.GetMaliciousPackageBundleManifestResponse{Manifest: f.manifest}, nil
}

func serveBundleManifest(t *testing.T, manifest *v1.MaliciousPackageBundleManifest) <-chan metadata.MD {
	t.Helper()
	fixture := &manifestFixture{manifest: manifest, requests: make(chan metadata.MD, 3)}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	malysisv1grpc.RegisterMalwareAnalysisServiceServer(server, fixture)
	go func() { assert.NoError(t, server.Serve(lis)) }()
	t.Cleanup(server.Stop)
	t.Setenv("INSECURE_GRPC_CLIENT_USE_INSECURE_TRANSPORT", "true")
	t.Setenv("SAFEDEP_CLOUD_DATA_ADDR", lis.Addr().String())
	return fixture.requests
}

func TestBundleSyncWithAuthenticatedClient(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.Policy = false
	cfg.Config.Cloud.AutoSync.Enabled = false
	cfg.Config.Cloud.MalysisBundle = true

	var file bytes.Buffer
	var writer malysisbundle.Writer
	require.NoError(t, writer.Write(&file))
	digest := sha256.Sum256(file.Bytes())
	var downloads atomic.Int32
	objects := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Authorization"))
		downloads.Add(1)
		_, err := w.Write(file.Bytes())
		assert.NoError(t, err)
	}))
	t.Cleanup(objects.Close)
	requests := serveBundleManifest(t, &v1.MaliciousPackageBundleManifest{
		Revision: 7, GeneratedAt: timestamppb.New(time.Unix(10000, 0)),
		Base: &v1.MaliciousPackageBundleManifest_BaseObject{Sha256: digest[:], DownloadUrl: objects.URL + "/test"},
	})

	store, err := OpenBundleStore(cfg, malysisbundle.WithDownloadTransport(objects.Client().Transport))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	s := (&recorder{}).steps(t)
	s.fetchBundle = fetchBundle
	plan := Plan{Bundle: StepDue, BundleStore: store, Timeout: 5 * time.Second}
	res, err := s.run(t.Context(), cfg, plan)
	require.NoError(t, err)
	require.NoError(t, res.BundleErr)
	require.True(t, res.Bundle.Readable)
	assert.EqualValues(t, 7, res.Bundle.Revision)
	md := <-requests
	assert.Equal(t, []string{"sk_test"}, md.Get("authorization"))
	assert.Equal(t, []string{"acme.safedep.io"}, md.Get("x-tenant-id"))
	assert.EqualValues(t, 1, downloads.Load())
	res, err = s.run(t.Context(), cfg, plan)
	require.NoError(t, err)
	assert.False(t, res.BundleRan)
	// A recent confirmed file satisfies strict CI without another manifest request.
	state, err := s.requireBundle(t.Context(), cfg, time.Second)
	require.NoError(t, err)
	assert.True(t, state.Readable)
	assert.Empty(t, requests)

	t.Run("reuse a first download that takes more than five seconds", func(t *testing.T) {
		path := filepath.Join(cfg.MalysisBundleDir(), "state.json")
		pending := path + ".pending"
		require.NoError(t, os.Rename(path, pending))
		lock := audit.NewSyncLock(cfg.MalysisBundleLockPath())
		require.NoError(t, lock.Lock())
		t.Cleanup(func() { assert.NoError(t, lock.Unlock()) })
		synctest.Test(t, func(t *testing.T) {
			time.AfterFunc(6*time.Second, func() {
				assert.NoError(t, os.Rename(pending, path))
				recordBundleAttempt(cfg, nil)
				// The file system records the real time, which is in the
				// future of the synctest clock.
				now := time.Now()
				assert.NoError(t, os.Chtimes(cfg.MalysisBundleLastRunPath(), now, now))
				assert.NoError(t, lock.Unlock())
			})
			state, err := s.requireBundle(t.Context(), cfg, 10*time.Second)
			require.NoError(t, err)
			assert.True(t, state.Readable)
			assert.EqualValues(t, 7, state.Revision)
			assert.Empty(t, requests)
		})
	})

	t.Run("GitHub Action workload credential", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("PMG workload credential files are supported on Unix")
		}
		path := filepath.Join(t.TempDir(), "credential")
		require.NoError(t, cloudauth.WriteCredentialFile(path, cloud.WorkloadCredential{
			AccessToken: "workload-test-token", TenantDomain: "ci.safedep.io", ExpiresAt: time.Now().Add(time.Hour),
			EndpointID: "ci", CredentialID: "test-credential",
		}))
		t.Setenv(cloudauth.CredentialFileEnv, path)
		force := plan
		force.Bundle = StepForce
		res, err := Run(t.Context(), cfg, force)
		require.NoError(t, err)
		require.NoError(t, res.BundleErr)
		md := <-requests
		assert.Equal(t, []string{"workload-test-token"}, md.Get("authorization"))
		assert.Equal(t, []string{"ci.safedep.io"}, md.Get("x-tenant-id"))
		assert.EqualValues(t, 1, downloads.Load())
	})

	// Record a new timestamp after a failed refresh. Strict sync must retry a
	// missing file or a rejected format during the background cooldown.
	s.fetchBundle = func(context.Context, *malysisbundle.Store, *cloud.Credentials) (malysisbundle.SyncResult, error) {
		return malysisbundle.SyncResult{}, malysisbundle.ErrUpgradeRequired
	}
	plan.Bundle = StepForce
	res, err = s.run(t.Context(), cfg, plan)
	require.NoError(t, err)
	require.ErrorIs(t, res.BundleErr, malysisbundle.ErrUpgradeRequired)
	state, err = s.requireBundle(t.Context(), cfg, time.Second)
	require.ErrorIs(t, err, malysisbundle.ErrUpgradeRequired)
	assert.True(t, state.Readable)

	// The digest matches the file, but its content kind is wrong. A strict
	// client must try a repair even with a recent successful sync.

	bad := bytes.Clone(file.Bytes())
	bad[12] = 0
	bad[13] = 0
	badDigest := sha256.Sum256(bad)
	badHex := hex.EncodeToString(badDigest[:])
	require.NoError(t, os.WriteFile(filepath.Join(cfg.MalysisBundleDir(), badHex), bad, 0o600))
	cachedState, err := json.Marshal(map[string]any{"version": 1, "revision": 8, "generated_at": time.Unix(20000, 0), "sha256": badHex})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.MalysisBundleDir(), "state.json"), cachedState, 0o600))
	recordBundleAttempt(cfg, nil)
	unavailable := errors.New("download unavailable")
	s.fetchBundle = func(_ context.Context, store *malysisbundle.Store, _ *cloud.Credentials) (malysisbundle.SyncResult, error) {
		assert.False(t, store.State().Readable)
		return malysisbundle.SyncResult{}, unavailable
	}
	state, err = s.requireBundle(t.Context(), cfg, time.Second)
	require.ErrorIs(t, err, unavailable)
	assert.False(t, state.Readable)
	assert.False(t, audit.BundleFetchDue(cfg))
}

func TestBundleSyncFromCachedRevision(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.MalysisBundle = true
	at := time.Unix(10000, 0)
	var writer malysisbundle.Writer
	path, err := bundletest.Publish(cfg.MalysisBundleDir(), &writer, 7, at)
	require.NoError(t, err)
	previous, err := os.ReadFile(path)
	require.NoError(t, err)

	pkg := &packagev1.Package{Ecosystem: packagev1.Ecosystem_ECOSYSTEM_NPM, Name: "bundle-fixture"}
	id := ulid.MustParse("01J00000000000000000000001")
	require.NoError(t, writer.SetPackage(pkg, id))
	var next, encoded bytes.Buffer
	require.NoError(t, writer.Write(&next))
	pack, err := malysisbundle.NewDeltaPack(7, sha256.Sum256(previous))
	require.NoError(t, err)
	require.NoError(t, pack.Append(8, at.Add(time.Hour), bytes.NewReader(previous), bytes.NewReader(next.Bytes())))
	require.NoError(t, pack.Write(&encoded))

	var downloads atomic.Int32
	objects := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		assert.Empty(t, r.Header.Get("Authorization"))
		if r.URL.Path != "/pack" {
			http.NotFound(w, r)
			return
		}
		_, err := w.Write(encoded.Bytes())
		assert.NoError(t, err)
	}))
	t.Cleanup(objects.Close)
	baseSum, packSum := sha256.Sum256(next.Bytes()), sha256.Sum256(encoded.Bytes())
	serveBundleManifest(t, &v1.MaliciousPackageBundleManifest{
		Revision: 8, GeneratedAt: timestamppb.New(at.Add(time.Hour)),
		Base:      &v1.MaliciousPackageBundleManifest_BaseObject{Sha256: baseSum[:], DownloadUrl: objects.URL + "/base"},
		DeltaPack: &v1.MaliciousPackageBundleManifest_DeltaPack{FromRevision: 7, Sha256: packSum[:], DownloadUrl: objects.URL + "/pack"},
	})

	store, err := OpenBundleStore(cfg, malysisbundle.WithDownloadTransport(objects.Client().Transport))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	s := (&recorder{}).steps(t)
	s.fetchBundle = fetchBundle
	res, err := s.run(t.Context(), cfg, Plan{Bundle: StepDue, BundleStore: store, Timeout: 5 * time.Second})
	require.NoError(t, err)
	require.NoError(t, res.BundleErr)
	require.EqualValues(t, 8, res.Bundle.Revision)
	assert.EqualValues(t, 1, downloads.Load())
	hit, err := store.Lookup(&packagev1.PackageVersion{Package: pkg, Version: "1.0.0"})
	require.NoError(t, err)
	require.True(t, hit.Found)
	assert.Equal(t, id, hit.AnalysisID)
}

// Hold a mixed sync inside its object download, then simulate a second PMG
// process fetching policy and delivering audit events through the same state dir.
func TestSlowBundleLeavesPolicyAndEventLockAvailable(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.MalysisBundle = true
	first := (&recorder{}).steps(t)
	downloading := make(chan struct{})
	first.fetchBundle = func(ctx context.Context, _ *malysisbundle.Store, _ *cloud.Credentials) (malysisbundle.SyncResult, error) {
		close(downloading)
		<-ctx.Done()
		return malysisbundle.SyncResult{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = first.run(ctx, cfg, Plan{Policy: StepForce, Bundle: StepForce})
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-downloading:
	case <-time.After(5 * time.Second):
		t.Fatal("bundle download did not start")
	}

	second := &recorder{}
	res, err := second.steps(t).run(t.Context(), cfg, Plan{Policy: StepForce, Events: StepForce, LockTimeout: time.Second})
	require.NoError(t, err)
	assert.Equal(t, []string{"policy", "events", "check-in"}, second.order)
	assert.Equal(t, 3, res.Synced)
	_, err = second.steps(t).run(t.Context(), cfg, Plan{Bundle: StepForce})
	require.ErrorIs(t, err, audit.ErrSyncInProgress)
}

func TestMixedSyncReportsBundleResultWhenPolicyLockIsBusy(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.MalysisBundle = true
	lock := audit.NewSyncLock(cfg.CloudSyncLockPath())
	require.NoError(t, lock.Lock())
	t.Cleanup(func() { assert.NoError(t, lock.Unlock()) })

	s := (&recorder{}).steps(t)
	s.fetchBundle = func(context.Context, *malysisbundle.Store, *cloud.Credentials) (malysisbundle.SyncResult, error) {
		return malysisbundle.SyncResult{}, malysisbundle.ErrUpgradeRequired
	}
	res, err := s.run(t.Context(), cfg, Plan{Policy: StepForce, Bundle: StepForce})
	require.ErrorIs(t, err, audit.ErrSyncInProgress)
	require.NotNil(t, res)
	assert.True(t, res.BundleRan)
	assert.ErrorIs(t, res.BundleErr, malysisbundle.ErrUpgradeRequired)
}

func TestBundleDownloadDeadline(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.MalysisBundle = true
	for _, tt := range []struct {
		name string
		plan Plan
		want time.Duration
	}{
		{"background with a short audit timeout", Plan{Policy: StepDue, Bundle: StepForce, Timeout: time.Second, BundleTimeout: DefaultBundleTimeout}, DefaultBundleTimeout},
		{"explicit CLI timeout", Plan{Policy: StepForce, Bundle: StepForce, Timeout: 2 * time.Minute}, 2 * time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := (&recorder{}).steps(t)
			s.fetchBundle = func(ctx context.Context, _ *malysisbundle.Store, _ *cloud.Credentials) (malysisbundle.SyncResult, error) {
				deadline, ok := ctx.Deadline()
				assert.True(t, ok)
				assert.WithinDuration(t, time.Now().Add(tt.want), deadline, time.Second)
				return malysisbundle.SyncResult{}, nil
			}
			res, err := s.run(t.Context(), cfg, tt.plan)
			require.NoError(t, err)
			require.True(t, res.BundleRan)
			require.NoError(t, res.BundleErr)
		})
	}
}

func TestBundleRetryAfterFailure(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.MalysisBundle = true
	failed := errors.New("offline")
	for _, tt := range []struct {
		name                 string
		resolveErr, fetchErr error
		retry                bool
	}{
		{"download failed", nil, failed, true},
		{"credential lookup failed", failed, nil, true},
		{"success", nil, nil, false},
		{"plan excludes bundle", nil, malysisbundle.ErrNotEntitled, false},
		{"upgrade required", nil, malysisbundle.ErrUpgradeRequired, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := (&recorder{}).steps(t)
			if tt.resolveErr != nil {
				s.resolveCredentials = func() (*cloud.Credentials, func() error, error) { return nil, nil, tt.resolveErr }
			}
			s.fetchBundle = func(context.Context, *malysisbundle.Store, *cloud.Credentials) (malysisbundle.SyncResult, error) {
				return malysisbundle.SyncResult{}, tt.fetchErr
			}
			res, err := s.run(t.Context(), cfg, Plan{Bundle: StepForce})
			require.ErrorIs(t, err, tt.resolveErr)
			if res != nil {
				require.ErrorIs(t, res.BundleErr, tt.fetchErr)
			}
			path := cfg.MalysisBundleLastRunPath()
			for _, check := range []struct {
				age time.Duration
				due bool
			}{
				{4 * time.Minute, false}, {5 * time.Minute, tt.retry}, {time.Hour, true},
			} {
				when := time.Now().Add(-check.age)
				require.NoError(t, os.Chtimes(path, when, when))
				assert.Equal(t, check.due, audit.BundleFetchDue(cfg), "after %v", check.age)
			}
		})
	}
}

func TestColdBundleLockAndFetchShareDeadline(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.MalysisBundle = true
	lock := audit.NewSyncLock(cfg.MalysisBundleLockPath())
	require.NoError(t, lock.Lock())
	t.Cleanup(func() { assert.NoError(t, lock.Unlock()) })
	synctest.Test(t, func(t *testing.T) {
		s := (&recorder{}).steps(t)
		_, err := s.requireBundle(t.Context(), cfg, time.Second)
		require.ErrorIs(t, err, audit.ErrSyncInProgress)
		require.ErrorIs(t, err, context.DeadlineExceeded)

		start := time.Now()
		time.AfterFunc(6*time.Second, func() { assert.NoError(t, lock.Unlock()) })
		s.fetchBundle = func(ctx context.Context, _ *malysisbundle.Store, _ *cloud.Credentials) (malysisbundle.SyncResult, error) {
			<-ctx.Done()
			return malysisbundle.SyncResult{}, ctx.Err()
		}
		_, err = s.requireBundle(t.Context(), cfg, 10*time.Second)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.NotErrorIs(t, err, audit.ErrSyncInProgress)
		assert.Equal(t, 10*time.Second, time.Since(start))
		marker, err := os.ReadFile(cfg.MalysisBundleLastRunPath())
		require.NoError(t, err)
		assert.Equal(t, audit.BundleAttemptFailed, audit.BundleAttemptStatus(marker))
	})
}
