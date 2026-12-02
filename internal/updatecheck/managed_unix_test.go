//go:build unix

package updatecheck

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/platform/platformtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGateIsOffForAManagedConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "safedep", "pmg")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.Chmod(filepath.Dir(dir), 0o755))
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yml"), []byte("disable_update_check: false\n"), 0o644))
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	platformtest.TrustCurrentUser(t)
	t.Cleanup(config.SetManagedConfigDirForTest(dir))

	cfg := config.Get()
	require.True(t, cfg.IsManaged())
	assert.Equal(t, OffManaged, Gate(cfg, fakeEnv(nil)))
}
