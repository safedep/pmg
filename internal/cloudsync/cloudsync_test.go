package cloudsync

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	recordv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/policy/record/v1"
	servicev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/configsync"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/cloudauth/cloudauthtest"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recorder struct {
	creds       *cloud.Credentials
	order       []string
	fetchErr    error
	syncErr     error
	checkInOpts []endpointsync.CheckInOption
}

func (r *recorder) steps(t *testing.T) steps {
	return steps{
		resolveCredentials: func() (*cloud.Credentials, func() error, error) {
			if r.creds != nil {
				return r.creds, func() error { return nil }, nil
			}
			creds, err := cloud.NewAPIKeyCredential("sk_test", "acme.safedep.io")
			require.NoError(t, err)
			return creds, func() error { return nil }, nil
		},
		fetchPolicy: func(context.Context, *config.RuntimeConfig, *cloud.Credentials) (*configsync.FetchResult, error) {
			r.order = append(r.order, "policy")
			if r.fetchErr != nil {
				return nil, r.fetchErr
			}
			return &configsync.FetchResult{Status: configsync.FetchNotModified, Revision: 48}, nil
		},
		newEventClient: func(*config.RuntimeConfig, *cloud.Credentials) (eventClient, error) {
			return eventStub{r: r}, nil
		},
	}
}

type eventStub struct{ r *recorder }

func (e eventStub) Sync(context.Context) (int, error) {
	e.r.order = append(e.r.order, "events")
	return 3, e.r.syncErr
}

func (e eventStub) CheckIn(_ context.Context, opts ...endpointsync.CheckInOption) error {
	e.r.order = append(e.r.order, "check-in")
	e.r.checkInOpts = opts
	return nil
}

func (e eventStub) Close() error { return nil }

func newSyncConfig(t *testing.T) *config.RuntimeConfig {
	t.Helper()
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	config.Reload()
	t.Cleanup(config.Reload)

	cfg := config.Get()
	cfg.Config.Cloud.Enabled = true
	cfg.Config.Cloud.Policy = true
	cfg.Config.Cloud.EndpointID = "cloudsync-test"
	cfg.Config.Cloud.AutoSync.Enabled = true
	cfg.Config.Cloud.AutoSync.MinInterval = 15 * time.Minute
	return cfg
}

func TestRunOrder(t *testing.T) {
	tests := []struct {
		name      string
		autoSync  bool
		policy    bool
		plan      Plan
		fetchErr  error
		syncErr   error
		wantOrder []string
	}{
		{
			name: "the policy fetch runs first", autoSync: true, policy: true,
			plan:      Plan{Policy: StepDue, Events: StepDue},
			wantOrder: []string{"policy", "events", "check-in"},
		},
		{
			name: "the policy fetch runs with auto_sync off", autoSync: false, policy: true,
			plan:      Plan{Policy: StepDue, Events: StepDue},
			wantOrder: []string{"policy", "check-in"},
		},
		{
			name: "no policy fetch with cloud.policy off", autoSync: true, policy: false,
			plan:      Plan{Policy: StepForce, Events: StepDue},
			wantOrder: []string{"events", "check-in"},
		},
		{
			name: "a forced drain runs with auto_sync off", autoSync: false, policy: false,
			plan:      Plan{Policy: StepForce, Events: StepForce},
			wantOrder: []string{"events", "check-in"},
		},
		{
			name: "no check-in when both steps fail", autoSync: true, policy: true,
			plan:     Plan{Policy: StepDue, Events: StepDue},
			fetchErr: errors.New("unavailable"), syncErr: errors.New("unavailable"),
			wantOrder: []string{"policy", "events"},
		},
		{
			name: "a check-in after a failed fetch and a good drain", autoSync: true, policy: true,
			plan:      Plan{Policy: StepDue, Events: StepDue},
			fetchErr:  errors.New("unavailable"),
			wantOrder: []string{"policy", "events", "check-in"},
		},
		{
			name: "nothing is due", autoSync: false, policy: false,
			plan: Plan{Policy: StepDue, Events: StepDue},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newSyncConfig(t)
			cfg.Config.Cloud.AutoSync.Enabled = tt.autoSync
			cfg.Config.Cloud.Policy = tt.policy
			rec := &recorder{fetchErr: tt.fetchErr, syncErr: tt.syncErr}

			res, err := rec.steps(t).run(context.Background(), cfg, tt.plan)

			require.NoError(t, err)
			assert.Equal(t, tt.wantOrder, rec.order)
			assert.Equal(t, tt.fetchErr, res.PolicyErr)
			assert.Equal(t, tt.wantOrder != nil, res.Key != nil, "a key status only when a step used the credentials")
		})
	}
}

func TestRunReportsTheKeyStatusOfItsCredentials(t *testing.T) {
	expiresAt := time.Now().Add(3 * 24 * time.Hour).Truncate(time.Second)

	t.Run("run", func(t *testing.T) {
		rec := &recorder{creds: cloudauthtest.KeychainKey(t, expiresAt)}

		res, err := rec.steps(t).run(context.Background(), newSyncConfig(t), Plan{Policy: StepForce, Events: StepForce})

		require.NoError(t, err)
		require.NotNil(t, res.Key)
		assert.Equal(t, cloudauth.KeyOriginKeychain, res.Key.Origin)
		assert.Equal(t, cloudauth.KeyStateExpiring, res.Key.State)
		assert.True(t, expiresAt.Equal(res.Key.ExpiresAt))
	})

	t.Run("the fetch of RequirePolicy", func(t *testing.T) {
		rec := &recorder{creds: cloudauthtest.KeychainKey(t, expiresAt)}

		key, err := rec.steps(t).fetchIfNeeded(context.Background(), newSyncConfig(t), nil, DefaultFetchTimeout)

		require.NoError(t, err)
		require.NotNil(t, key)
		assert.Equal(t, cloudauth.KeyStateExpiring, key.State)
	})
}

func TestRunChecksThePacingUnderTheLock(t *testing.T) {
	cfg := newSyncConfig(t)
	require.NoError(t, audit.WriteLastSyncAttempt(cfg.CloudPolicyLastRunPath()))
	require.NoError(t, audit.WriteLastSyncAttempt(cfg.CloudSyncLastRunPath()))
	rec := &recorder{}

	_, err := rec.steps(t).run(context.Background(), cfg, Plan{Policy: StepDue, Events: StepDue})

	require.NoError(t, err)
	assert.Empty(t, rec.order)
}

func TestRunReportsThePolicyStateOnCheckIn(t *testing.T) {
	cfg := newSyncConfig(t)
	rec := &recorder{}

	_, err := rec.steps(t).run(context.Background(), cfg, Plan{Policy: StepForce, Events: StepForce})
	require.NoError(t, err)

	req := &servicev1.CheckInRequest{}
	applyOptions(t, req, rec.checkInOpts)
	require.Len(t, req.GetTools(), 1)
	assert.Equal(t, "pmg", req.GetTools()[0].GetToolName())
	assert.Equal(t, recordv1.ApplyState_APPLY_STATE_NONE, req.GetTools()[0].GetPolicy().GetState(),
		"the stub fetch commits no cache")
	assert.NotEmpty(t, req.GetLabels())
}

// applyOptions reads the check-in options through a stub transport, the only
// view that endpointsync gives of them.
func applyOptions(t *testing.T, req *servicev1.CheckInRequest, opts []endpointsync.CheckInOption) {
	t.Helper()
	transport := &checkInTransport{}
	client, err := endpointsync.NewSyncClient("pmg", "test", transport, staticIdentity{},
		endpointsync.WithWALPath(t.TempDir()+"/wal.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })

	require.NoError(t, client.CheckInWithOptions(context.Background(), opts...))
	require.NotNil(t, transport.req)
	req.SetTools(transport.req.GetTools())
	req.SetLabels(transport.req.GetLabels())
}

func TestRunRefusesWhileAnotherSyncHoldsTheLock(t *testing.T) {
	cfg := newSyncConfig(t)
	lock := audit.NewSyncLock(cfg.CloudSyncLockPath())
	locked, err := lock.TryLock()
	require.NoError(t, err)
	require.True(t, locked)
	t.Cleanup(func() { assert.NoError(t, lock.Unlock()) })

	for _, wait := range []time.Duration{0, 50 * time.Millisecond} {
		rec := &recorder{}
		_, err = rec.steps(t).run(context.Background(), cfg, Plan{Policy: StepForce, Events: StepForce, LockTimeout: wait})

		assert.ErrorIs(t, err, audit.ErrSyncInProgress, "lock wait %v", wait)
		assert.Empty(t, rec.order)
	}
}

func TestRequirePolicyFailsWithCloudOrPolicyOff(t *testing.T) {
	for _, off := range []string{"cloud", "policy"} {
		t.Run(off, func(t *testing.T) {
			cfg := newSyncConfig(t)
			if off == "cloud" {
				cfg.Config.Cloud.Enabled = false
			} else {
				cfg.Config.Cloud.Policy = false
			}

			st, key, err := RequirePolicy(context.Background(), cfg, DefaultFetchTimeout)

			assert.ErrorIs(t, err, ErrPolicySyncDisabled)
			require.NotNil(t, st)
			assert.Nil(t, st.Applied)
			assert.Nil(t, key)
		})
	}
}

func TestRunWithCloudOff(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.Enabled = false
	rec := &recorder{}

	res, err := rec.steps(t).run(context.Background(), cfg, Plan{Policy: StepForce, Events: StepForce})

	require.NoError(t, err)
	assert.False(t, res.PolicyRan)
	assert.Empty(t, rec.order)
}

type checkInTransport struct {
	req *servicev1.CheckInRequest
}

func (c *checkInTransport) Send(context.Context, *servicev1.SyncEventsRequest) (*servicev1.SyncEventsResponse, error) {
	return &servicev1.SyncEventsResponse{}, nil
}

func (c *checkInTransport) CheckIn(_ context.Context, req *servicev1.CheckInRequest) (*servicev1.CheckInResponse, error) {
	c.req = req
	return &servicev1.CheckInResponse{}, nil
}

func (c *checkInTransport) Close() error { return nil }

type staticIdentity struct{}

func (staticIdentity) Resolve() (*controltowerv1.EndpointIdentity, error) {
	return controltowerv1.EndpointIdentity_builder{Identifier: "test", MachineId: "test"}.Build(), nil
}

func TestRunReportsAClientThatDoesNotStart(t *testing.T) {
	cfg := newSyncConfig(t)
	cfg.Config.Cloud.AutoSync.Enabled = false
	rec := &recorder{}
	s := rec.steps(t)
	s.newEventClient = func(*config.RuntimeConfig, *cloud.Credentials) (eventClient, error) {
		return nil, errors.New("wal is locked")
	}

	res, err := s.run(context.Background(), cfg, Plan{Policy: StepForce, Events: StepDue})

	require.NoError(t, err)
	assert.True(t, res.PolicyRan)
	assert.NoError(t, res.PolicyErr)
	assert.False(t, res.EventsRan)
	require.Error(t, res.CheckInErr, "the check-in did not run")
	assert.Contains(t, res.CheckInErr.Error(), "wal is locked")
}

func TestRunCallsAfterPolicyBeforeTheCheckIn(t *testing.T) {
	cfg := newSyncConfig(t)
	rec := &recorder{}

	_, err := rec.steps(t).run(context.Background(), cfg, Plan{
		Policy:      StepForce,
		Events:      StepForce,
		AfterPolicy: func() { rec.order = append(rec.order, "after-policy") },
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"policy", "after-policy", "events", "check-in"}, rec.order)
}

func TestFetchIfNeeded(t *testing.T) {
	applied := &cloudpolicy.Status{Applied: &cloudpolicy.AppliedHeader{Revision: 48}}

	tests := []struct {
		name      string
		st        *cloudpolicy.Status
		policyOff bool
		fetched   bool
		fetchErr  error
		wantFetch bool
		wantErr   string
	}{
		{name: "no status fetches", wantFetch: true},
		{name: "no applied policy fetches", st: &cloudpolicy.Status{}, wantFetch: true},
		{name: "no applied policy fetches also when the fetch is not due", st: &cloudpolicy.Status{}, fetched: true, wantFetch: true},
		{name: "an applied policy fetches when the fetch is due", st: applied, wantFetch: true},
		{name: "an applied policy skips a fetch that is not due", st: applied, fetched: true},
		{name: "cloud policy off makes no fetch", policyOff: true},
		{
			name:      "a failed fetch returns the error",
			st:        &cloudpolicy.Status{},
			fetchErr:  errors.New("unauthenticated"),
			wantFetch: true,
			wantErr:   "unauthenticated",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newSyncConfig(t)
			cfg.Config.Cloud.Policy = !tt.policyOff
			if tt.fetched {
				require.NoError(t, audit.WriteLastSyncAttempt(cfg.CloudPolicyLastRunPath()))
			}
			rec := &recorder{fetchErr: tt.fetchErr}

			key, err := rec.steps(t).fetchIfNeeded(context.Background(), cfg, tt.st, DefaultFetchTimeout)

			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantFetch, slices.Contains(rec.order, "policy"))
			assert.Equal(t, tt.wantFetch, key != nil, "a key status only for a fetch that ran")
			assert.NotContains(t, rec.order, "events", "the required fetch sends no events")
		})
	}
}

func TestCheckPolicy(t *testing.T) {
	offline := fmt.Errorf("fetch policy: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")})
	noEntitlement := fmt.Errorf("fetch policy: %w", usefulerror.NewUsefulError().WithCode(usefulerror.ErrMissingEntitlements))
	rejected := fmt.Errorf("%w: header names another tenant", configsync.ErrRejected)
	applied := &cloudpolicy.Status{Applied: &cloudpolicy.AppliedHeader{Revision: 52}}
	none := &cloudpolicy.Status{}

	tests := []struct {
		name         string
		fetchErr     error
		st           *cloudpolicy.Status
		wantPass     bool
		wantNoPolicy bool
		wantRejected bool
		wantCause    error
	}{
		{name: "a fetched policy that applies passes", st: applied, wantPass: true},
		{name: "a failed fetch fails when the last policy applies", fetchErr: offline, st: applied, wantCause: offline},
		{name: "a rejected fetch fails when the last policy applies", fetchErr: rejected, st: applied, wantRejected: true, wantCause: rejected},
		{name: "a plan without policy management fails", fetchErr: noEntitlement, st: none, wantNoPolicy: true, wantCause: noEntitlement},
		{name: "a failed fetch with no policy fails", fetchErr: offline, st: none, wantNoPolicy: true, wantCause: offline},
		{name: "missing credentials with no policy fail", fetchErr: cloud.ErrMissingCredentials, st: none, wantNoPolicy: true, wantCause: cloud.ErrMissingCredentials},
		{name: "a busy sync lock with no policy fails", fetchErr: audit.ErrSyncInProgress, st: none, wantNoPolicy: true, wantCause: audit.ErrSyncInProgress},
		{name: "a fetched policy that pmg rejects fails", fetchErr: rejected, st: none, wantNoPolicy: true, wantRejected: true, wantCause: rejected},
		{name: "a fetch with no policy after it fails as rejected", st: none, wantNoPolicy: true, wantRejected: true},
		{name: "no status fails as rejected", wantNoPolicy: true, wantRejected: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkPolicy(tt.fetchErr, tt.st)

			if tt.wantPass {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.wantNoPolicy, errors.Is(err, ErrNoPolicy))
			assert.Equal(t, tt.wantRejected, errors.Is(err, ErrPolicyRejected))
			if tt.wantCause != nil {
				assert.ErrorIs(t, err, tt.wantCause)
			}
		})
	}
}
