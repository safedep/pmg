//go:build unix

package platform

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProtectSystemPathIsANoOpWithoutPrivilege(t *testing.T) {
	withPrivilege(t, false)
	file := filepath.Join(t.TempDir(), "config.yml")
	require.NoError(t, os.WriteFile(file, []byte("paranoid: false\n"), 0o600))

	require.NoError(t, ProtectSystemPath(file, 0o644))

	info, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}
