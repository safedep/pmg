package audit

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/safedep/pmg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// spawnRecorder is a detachedSpawner stub that captures invocations instead
// of actually forking. We swap it in via withMockSpawner.
type spawnRecorder struct {
	mu    sync.Mutex
	calls []spawnCall
	err   error
}

type spawnCall struct {
	name string
	args []string
}

func (r *spawnRecorder) spawn(name string, args ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]string, len(args))
	copy(cp, args)
	r.calls = append(r.calls, spawnCall{name: name, args: cp})
	return r.err
}

func (r *spawnRecorder) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func withMockSpawner(t *testing.T) *spawnRecorder {
	t.Helper()
	rec := &spawnRecorder{}
	prev := spawnDetached
	spawnDetached = rec.spawn
	t.Cleanup(func() { spawnDetached = prev })
	return rec
}

func newAutoSyncConfig(t *testing.T) *config.RuntimeConfig {
	t.Helper()
	tmpDir := t.TempDir()
	t.Setenv("PMG_CONFIG_DIR", tmpDir)
	// Make sure no PMG_DISABLE_TELEMETRY leak from the host environment can
	// fool the analytics short-circuit in MaybeSpawnBackgroundSync.
	t.Setenv("PMG_DISABLE_TELEMETRY", "false")
	t.Setenv(backgroundSyncChildEnv, "")

	// Re-init the config so configDir picks up the tmpDir we just set.
	// Without this, cfg.CloudSyncLastRunPath() points at the user's real
	// config dir, which may not even exist in CI.
	config.Reload()
	t.Cleanup(config.Reload)

	cfg := config.Get()
	cfg.Config.Cloud.Enabled = true
	// The policy fetch spawns the child on a schedule of its own. These tests
	// cover the event sync alone, so the policy is off.
	cfg.Config.Cloud.Policy = false
	cfg.Config.Cloud.AutoSync.Enabled = true
	cfg.Config.Cloud.AutoSync.MinInterval = 15 * time.Minute
	cfg.Config.Cloud.AutoSync.Timeout = time.Minute
	cfg.Config.DisableTelemetry = false
	return cfg
}

func TestMaybeSpawnBackgroundSyncSpawnsByDefault(t *testing.T) {
	rec := withMockSpawner(t)
	cfg := newAutoSyncConfig(t)

	MaybeSpawnBackgroundSync(cfg)

	require.Equal(t, 1, rec.callCount())
	assert.Equal(t, []string{"cloud", "sync-background"}, rec.calls[0].args)
	assert.NotEmpty(t, rec.calls[0].name, "spawned name should be a resolved binary path")
}

func TestMaybeSpawnBackgroundSyncIgnoresTelemetryDisabled(t *testing.T) {
	rec := withMockSpawner(t)
	cfg := newAutoSyncConfig(t)
	cfg.Config.DisableTelemetry = true

	MaybeSpawnBackgroundSync(cfg)
	assert.Equal(t, 1, rec.callCount())
}

func TestMaybeSpawnBackgroundSyncShortCircuits(t *testing.T) {
	t.Run("nil config", func(t *testing.T) {
		rec := withMockSpawner(t)
		MaybeSpawnBackgroundSync(nil)
		assert.Equal(t, 0, rec.callCount())
	})

	t.Run("cloud disabled", func(t *testing.T) {
		rec := withMockSpawner(t)
		cfg := newAutoSyncConfig(t)
		cfg.Config.Cloud.Enabled = false

		MaybeSpawnBackgroundSync(cfg)
		assert.Equal(t, 0, rec.callCount())
	})

	t.Run("auto_sync disabled", func(t *testing.T) {
		rec := withMockSpawner(t)
		cfg := newAutoSyncConfig(t)
		cfg.Config.Cloud.AutoSync.Enabled = false

		MaybeSpawnBackgroundSync(cfg)
		assert.Equal(t, 0, rec.callCount())
	})

	t.Run("config directory unresolved", func(t *testing.T) {
		rec := withMockSpawner(t)
		cfg := &config.RuntimeConfig{}
		cfg.Config.Cloud.Enabled = true
		cfg.Config.Cloud.AutoSync.Enabled = true

		MaybeSpawnBackgroundSync(cfg)
		assert.Equal(t, 0, rec.callCount())
	})

	t.Run("we are the sync-background child", func(t *testing.T) {
		rec := withMockSpawner(t)
		cfg := newAutoSyncConfig(t)

		t.Setenv(backgroundSyncChildEnv, "1")

		MaybeSpawnBackgroundSync(cfg)
		assert.Equal(t, 0, rec.callCount())
	})
}

// spawnEnvOutEnv names the file where the helper child writes the mark that
// it got from spawnDetachedExec.
const spawnEnvOutEnv = "PMG_TEST_SPAWN_ENV_OUT"

func TestSpawnDetachedExecMarksTheChild(t *testing.T) {
	out := filepath.Join(t.TempDir(), "child-env")
	t.Setenv(spawnEnvOutEnv, out)
	t.Setenv(backgroundSyncChildEnv, "")

	require.NoError(t, spawnDetachedExec(os.Args[0], "-test.run=^TestSpawnDetachedExecHelper$"))

	require.Eventually(t, func() bool {
		_, err := os.Stat(out)
		return err == nil
	}, 10*time.Second, 50*time.Millisecond)
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "1", string(got))
}

// TestSpawnDetachedExecHelper is the child of TestSpawnDetachedExecMarksTheChild.
// It does nothing in a normal test run.
func TestSpawnDetachedExecHelper(t *testing.T) {
	out := os.Getenv(spawnEnvOutEnv)
	if out == "" {
		return
	}
	tmp := out + ".tmp"
	require.NoError(t, os.WriteFile(tmp, []byte(os.Getenv(backgroundSyncChildEnv)), 0o600))
	require.NoError(t, os.Rename(tmp, out))
}

func TestMaybeSpawnBackgroundSyncRespectsCooldown(t *testing.T) {
	rec := withMockSpawner(t)
	cfg := newAutoSyncConfig(t)

	// Recent attempt → cooldown still in effect → no spawn.
	require.NoError(t, WriteLastSyncAttempt(cfg.CloudSyncLastRunPath()))

	MaybeSpawnBackgroundSync(cfg)
	assert.Equal(t, 0, rec.callCount())
}

func TestMaybeSpawnBackgroundSyncSpawnsAfterCooldownElapses(t *testing.T) {
	rec := withMockSpawner(t)
	cfg := newAutoSyncConfig(t)

	old := time.Now().Add(-time.Hour).Unix()
	require.NoError(t, os.WriteFile(cfg.CloudSyncLastRunPath(),
		[]byte(strconv.FormatInt(old, 10)), 0o600))

	MaybeSpawnBackgroundSync(cfg)
	assert.Equal(t, 1, rec.callCount())
}

func TestMaybeSpawnBackgroundSyncSwallowsSpawnError(t *testing.T) {
	rec := withMockSpawner(t)
	rec.err = os.ErrPermission
	cfg := newAutoSyncConfig(t)

	// We can't observe log.Warnf directly, but we can assert the function
	// neither panics nor blocks when the underlying spawn fails.
	assert.NotPanics(t, func() { MaybeSpawnBackgroundSync(cfg) })
	assert.Equal(t, 1, rec.callCount(), "spawner should still be invoked once")
}

func TestMaybeSpawnBackgroundSyncForThePolicyFetch(t *testing.T) {
	recent := func(t *testing.T, path string) {
		require.NoError(t, WriteLastSyncAttempt(path))
	}
	old := func(t *testing.T, path string) {
		at := time.Now().Add(-time.Hour).Unix()
		require.NoError(t, os.WriteFile(path, []byte(strconv.FormatInt(at, 10)), 0o600))
	}

	tests := []struct {
		name      string
		autoSync  bool
		policy    bool
		eventRun  func(*testing.T, string)
		policyRun func(*testing.T, string)
		wantSpawn bool
	}{
		{name: "the policy fetch is due with auto_sync off", autoSync: false, policy: true, policyRun: old, wantSpawn: true},
		{name: "the policy fetch is due and never ran", autoSync: false, policy: true, wantSpawn: true},
		{name: "the policy pacing has not passed", autoSync: false, policy: true, policyRun: recent},
		{name: "cloud.policy off and auto_sync off", autoSync: false, policy: false},
		{name: "the event pacing passed and the policy pacing has not", autoSync: true, policy: true, eventRun: old, policyRun: recent, wantSpawn: true},
		{name: "neither pacing passed", autoSync: true, policy: true, eventRun: recent, policyRun: recent},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := withMockSpawner(t)
			cfg := newAutoSyncConfig(t)
			cfg.Config.Cloud.AutoSync.Enabled = tt.autoSync
			cfg.Config.Cloud.Policy = tt.policy
			if tt.eventRun != nil {
				tt.eventRun(t, cfg.CloudSyncLastRunPath())
			}
			if tt.policyRun != nil {
				tt.policyRun(t, cfg.CloudPolicyLastRunPath())
			}

			MaybeSpawnBackgroundSync(cfg)

			assert.Equal(t, tt.wantSpawn, rec.callCount() == 1)
		})
	}
}

func TestShimSchedulesOnlyDueMalysisBundle(t *testing.T) {
	rec := withMockSpawner(t)
	cfg := newAutoSyncConfig(t)
	cfg.Config.Cloud.AutoSync.Enabled = false
	cfg.Config.Cloud.Policy = false
	cfg.Config.Cloud.Enabled = true
	cfg.Config.Cloud.MalysisBundle = false
	MaybeSpawnBackgroundSync(cfg)
	require.Zero(t, rec.callCount())

	cfg.Config.Cloud.MalysisBundle = true
	MaybeSpawnBackgroundSync(cfg)
	require.Equal(t, 1, rec.callCount())
	require.NoError(t, WriteBundleAttempt(cfg.MalysisBundleLastRunPath(), BundleAttemptOK))
	MaybeSpawnBackgroundSync(cfg)
	require.Equal(t, 1, rec.callCount())
	before := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(cfg.MalysisBundleLastRunPath(), before, before))
	MaybeSpawnBackgroundSync(cfg)
	assert.Equal(t, 2, rec.callCount())

	// An interrupted write can leave the marker empty.
	path := cfg.MalysisBundleLastRunPath()
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	before = time.Now().Add(-5 * time.Minute)
	require.NoError(t, os.Chtimes(path, before, before))
	MaybeSpawnBackgroundSync(cfg)
	assert.Equal(t, 3, rec.callCount())
}
