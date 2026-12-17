//go:build unix

package updatecheck

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/systemtrust"
	"github.com/safedep/pmg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGateIsOffForAManagedConfig(t *testing.T) {
	cfg := loadManagedConfig(t, nil)
	require.True(t, cfg.IsManaged())
	assert.Equal(t, OffManaged, Gate(cfg, fakeEnv(nil)))
}

// PMG ignores a managed config that another account can write. The endpoint
// is still managed, so the gate fails closed.
func TestGateIsOffForARefusedManagedConfig(t *testing.T) {
	cfg := loadManagedConfig(t, fmt.Errorf("%w: config.yml lets every user write it", systemtrust.ErrNotSystemControlled))
	require.False(t, cfg.IsManaged())
	require.Error(t, cfg.ManagedConfigError())
	assert.Equal(t, OffManaged, Gate(cfg, fakeEnv(nil)))
}

func loadManagedConfig(t *testing.T, checkErr error) *config.RuntimeConfig {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "safedep", "pmg")
	file := filepath.Join(dir, "config.yml")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.Chmod(filepath.Dir(dir), 0o755))
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.WriteFile(file, []byte("disable_update_check: false\n"), 0o644))
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	t.Cleanup(config.TrustManagedConfigForTest(func(string) error { return checkErr }))
	t.Cleanup(config.SetManagedConfigDirForTest(dir))
	return config.Get()
}
