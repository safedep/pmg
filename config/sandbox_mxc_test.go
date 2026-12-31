package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSandboxMXCIsASeparateOptIn(t *testing.T) {
	originalConfig := globalConfig
	t.Cleanup(func() {
		globalConfig = originalConfig
		configLoadErr = nil
	})
	assert.False(t, DefaultConfig().Config.Sandbox.MXC)

	tests := []struct {
		name     string
		contents string
		env      string
		want     bool
	}{
		{name: "the sandbox alone does not turn on MXC", contents: "sandbox:\n  enabled: true\n  enforce_always: true\n"},
		{name: "from the file", contents: "sandbox:\n  enabled: true\n  mxc: true\n", want: true},
		{name: "from the environment", contents: "sandbox:\n  enabled: true\n", env: "true", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configDir := t.TempDir()
			t.Setenv(pmgConfigDirEnvKey, configDir)
			t.Setenv("PMG_SANDBOX_MXC", tt.env)
			require.NoError(t, os.WriteFile(filepath.Join(configDir, pmgConfigFileName), []byte(tt.contents), 0o644))

			initConfig()

			require.NoError(t, LoadError())
			assert.True(t, Get().Config.Sandbox.Enabled)
			assert.Equal(t, tt.want, Get().Config.Sandbox.MXC)
		})
	}
}
