package proxyserver

import (
	"context"
	"testing"
	"time"

	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/cloudsync"
	"github.com/safedep/pmg/internal/cloudsync/bundletest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDaemonBundleScheduling(t *testing.T) {
	cfg := newReloadConfig(t)
	cfg.Config.Cloud.Policy = false
	cfg.Config.Cloud.AutoSync.Enabled = false
	rt := &cloudpolicy.Runtime{}
	for _, enabled := range []bool{false, true} {
		cfg.Config.Cloud.MalysisBundle = enabled
		store := openDaemonBundle(cfg)
		if enabled {
			require.NotNil(t, store)
			t.Cleanup(func() { assert.NoError(t, store.Close()) })
		} else {
			require.Nil(t, store)
		}
		plans := make(chan cloudsync.Plan, 1)
		stop := startCloudSyncLoop(cfg, rt, store, time.Millisecond, func(_ context.Context, _ *config.RuntimeConfig, p cloudsync.Plan) (*cloudsync.Result, error) {
			select {
			case plans <- p:
			default:
			}
			return &cloudsync.Result{}, nil
		})
		if !enabled {
			stop()
			assert.Empty(t, plans)
			continue
		}
		select {
		case plan := <-plans:
			assert.Equal(t, cloudsync.StepDue, plan.Bundle)
			assert.Equal(t, cloudsync.DefaultBundleTimeout, plan.Timeout)
			assert.Same(t, store, plan.BundleStore)
			assert.Equal(t, cloudsync.StepOff, plan.Events)
		case <-time.After(time.Second):
			t.Error("daemon did not schedule the bundle")
		}
		stop()
	}
}

func TestDaemonKeepsSyncingWhileBundleIsDownloading(t *testing.T) {
	cfg := newReloadConfig(t)
	cfg.Config.Cloud.MalysisBundle = true
	cfg.Config.Cloud.AutoSync.Enabled = true
	downloading := make(chan struct{})
	policyTicks := make(chan struct{}, 2)
	stop := startCloudSyncLoop(cfg, &cloudpolicy.Runtime{}, nil, time.Millisecond, func(ctx context.Context, _ *config.RuntimeConfig, p cloudsync.Plan) (*cloudsync.Result, error) {
		if p.Bundle == cloudsync.StepDue {
			select {
			case <-downloading:
			default:
				close(downloading)
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		assert.Equal(t, cloudsync.StepDue, p.Policy)
		assert.Equal(t, cloudsync.StepForce, p.Events)
		select {
		case <-downloading:
			select {
			case policyTicks <- struct{}{}:
			default:
			}
		default:
		}
		return &cloudsync.Result{Synced: 1}, nil
	})
	defer stop()
	deadline := time.After(5 * time.Second)
	for range 2 {
		select {
		case <-policyTicks:
		case <-deadline:
			t.Fatal("policy and audit events stopped during the bundle download")
		}
	}
}

func TestOnlyDaemonRefreshesLocalBundle(t *testing.T) {
	cfg := newReloadConfig(t)
	cfg.Config.Cloud.Enabled = false
	cfg.Config.Cloud.MalysisBundle = true
	daemon := openDaemonBundle(cfg)
	t.Cleanup(func() { assert.NoError(t, daemon.Close()) })
	short := cloudsync.OpenLocalBundle(cfg)
	t.Cleanup(func() { assert.NoError(t, short.Close()) })
	require.False(t, daemon.State().Readable)
	require.False(t, short.State().Readable)
	_, err := bundletest.Publish(cfg.MalysisBundleDir(), &malysisbundle.Writer{}, 5, time.Unix(1234, 0))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return daemon.State().Readable }, 10*time.Second, 50*time.Millisecond)
	assert.EqualValues(t, 5, daemon.State().Revision)
	assert.False(t, short.State().Readable)
}
