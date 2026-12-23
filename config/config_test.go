package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigIsNeverNil(t *testing.T) {
	config := Get()
	assert.NotNil(t, config)
}

func TestConfigHasDefaultValues(t *testing.T) {
	t.Run("with non-existent config directory", func(t *testing.T) {
		t.Setenv("PMG_CONFIG_DIR", "/tmp/pmg-test/random-does-not-exist")
		initConfig()

		config := Get()
		assert.Equal(t, false, config.Config.Paranoid)
		assert.Len(t, config.Config.TrustedPackages, 1)
		assert.Equal(t, "/tmp/pmg-test/random-does-not-exist", config.configDir)
		assert.Equal(t, filepath.Join("/tmp/pmg-test/random-does-not-exist", "config.yml"), config.configFilePath)
		assert.Equal(t, false, config.Config.Proxy.InstallOnly)
	})

	t.Run("when no config directory is set", func(t *testing.T) {
		t.Setenv("PMG_CONFIG_DIR", "")
		initConfig()

		config := Get()

		userConfigDir, err := os.UserConfigDir()
		if err != nil {
			t.Fatal(err)
		}

		assert.Equal(t, filepath.Join(userConfigDir, "safedep/pmg"), config.configDir)
		assert.Equal(t, filepath.Join(userConfigDir, "safedep/pmg/config.yml"), config.configFilePath)
	})
}

func TestPartialConfigFallsBackToDefaults(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("PMG_CONFIG_DIR", tmpDir)

	configPath := filepath.Join(tmpDir, "config.yml")

	// Write a minimal config that only sets a couple of fields,
	// simulating a user who upgraded PMG without re-running setup
	partialConfig := []byte("skip_event_logging: true\nparanoid: true\n")
	err := os.WriteFile(configPath, partialConfig, 0o644)
	require.NoError(t, err)

	initConfig()
	config := Get()

	// Explicitly set values should be respected
	assert.Equal(t, true, config.Config.SkipEventLogging)
	assert.Equal(t, true, config.Config.Paranoid)

	// Missing keys should fall back to DefaultConfig() values, not Go zero values
	defaults := DefaultConfig().Config
	assert.Equal(t, defaults.Verbosity, config.Config.Verbosity)
	assert.Equal(t, defaults.EventLogRetentionDays, config.Config.EventLogRetentionDays)
	assert.Equal(t, defaults.DependencyCooldown.Enabled, config.Config.DependencyCooldown.Enabled)
	assert.Equal(t, defaults.DependencyCooldown.Days, config.Config.DependencyCooldown.Days)
	assert.Equal(t, defaults.Sandbox.Enabled, config.Config.Sandbox.Enabled)
}

func TestPartialConfigWithNestedOverride(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("PMG_CONFIG_DIR", tmpDir)

	configPath := filepath.Join(tmpDir, "config.yml")

	// Override only one nested field; other nested and top-level fields should keep defaults
	partialConfig := []byte("dependency_cooldown:\n  days: 10\n")
	err := os.WriteFile(configPath, partialConfig, 0o644)
	require.NoError(t, err)

	initConfig()
	config := Get()

	defaults := DefaultConfig().Config

	// Explicitly set nested value should be respected
	assert.Equal(t, 10, config.Config.DependencyCooldown.Days)

	// Sibling nested field should fall back to default
	assert.Equal(t, defaults.DependencyCooldown.Enabled, config.Config.DependencyCooldown.Enabled)

	// Top-level fields should fall back to defaults
	assert.Equal(t, defaults.Paranoid, config.Config.Paranoid)
	assert.Equal(t, defaults.EventLogRetentionDays, config.Config.EventLogRetentionDays)
}

func TestProxyInstallOnlyConfig(t *testing.T) {
	t.Run("defaults to false", func(t *testing.T) {
		t.Setenv("PMG_CONFIG_DIR", "/tmp/pmg-test/random-does-not-exist")
		initConfig()
		assert.Equal(t, false, Get().Config.Proxy.InstallOnly)
	})

	t.Run("can be set to true via config file", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)

		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte("proxy:\n  install_only: true\n"), 0o644)
		require.NoError(t, err)

		initConfig()
		assert.Equal(t, true, Get().Config.Proxy.InstallOnly)
	})
}

// TestConfigPrecedence verifies the expected override order:
// flags > env var > config file > default
func TestConfigPrecedence(t *testing.T) {
	t.Run("env var sets legacy flat field", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)
		t.Setenv("PMG_PROXY_INSTALL_ONLY", "true")

		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte("proxy_install_only: false\n"), 0o644)
		require.NoError(t, err)

		initConfig()
		// PMG_PROXY_INSTALL_ONLY maps to the flat proxy_install_only key, not nested proxy.install_only
		assert.Equal(t, true, Get().Config.ProxyInstallOnly, "env var should set legacy flat field")
	})

	t.Run("config file overrides default", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)
		t.Setenv("PMG_PROXY_INSTALL_ONLY", "")

		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte("proxy:\n  install_only: true\n"), 0o644)
		require.NoError(t, err)

		initConfig()
		assert.Equal(t, true, Get().Config.Proxy.InstallOnly, "config file should override default")
	})

	t.Run("telemetry can be disabled via config", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)
		t.Setenv("PMG_DISABLE_TELEMETRY", "")

		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte("disable_telemetry: true\n"), 0o644)
		require.NoError(t, err)

		initConfig()
		assert.Equal(t, true, Get().Config.DisableTelemetry, "config file should disable telemetry")
	})

	t.Run("env var works without a config file", func(t *testing.T) {
		t.Setenv("PMG_CONFIG_DIR", "/tmp/pmg-test/random-does-not-exist")
		t.Setenv("PMG_PARANOID", "true")

		initConfig()
		assert.Equal(t, true, Get().Config.Paranoid, "env var should work even without a config file")
	})

	t.Run("default is used when neither env var nor config file sets the key", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)
		t.Setenv("PMG_PROXY_INSTALL_ONLY", "")

		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte("paranoid: false\n"), 0o644)
		require.NoError(t, err)

		initConfig()
		assert.Equal(t, false, Get().Config.Proxy.InstallOnly, "should use default when key absent from config and env")
		assert.Equal(t, false, Get().Config.ProxyInstallOnly, "legacy flat field should also default to false")
	})

	t.Run("cobra flag overrides env var", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)
		t.Setenv("PMG_PARANOID", "true")

		initConfig()
		assert.Equal(t, true, Get().Config.Paranoid, "env var should set paranoid=true")

		// Simulate cobra flag parsing — BoolVar writes directly to the struct
		// field after Viper, giving flags the highest effective precedence.
		cmd := &cobra.Command{}
		ApplyCobraFlags(cmd)
		require.NoError(t, cmd.ParseFlags([]string{"--paranoid=false"}))

		assert.Equal(t, false, Get().Config.Paranoid, "cobra flag should override env var")
	})
}

func TestConfigureSandbox(t *testing.T) {
	tests := []struct {
		name                 string
		sandboxEnabled       bool
		enforceAlways        bool
		mayDownloadPackages  bool
		expectedSandboxState bool
	}{
		{
			name:                 "sandbox disabled stays disabled regardless of command",
			sandboxEnabled:       false,
			mayDownloadPackages:  true,
			expectedSandboxState: false,
		},
		{
			name:                 "sandbox enabled with download command stays enabled",
			sandboxEnabled:       true,
			mayDownloadPackages:  true,
			expectedSandboxState: true,
		},
		{
			name:                 "sandbox enabled with non-download command gets disabled",
			sandboxEnabled:       true,
			mayDownloadPackages:  false,
			expectedSandboxState: false,
		},
		{
			name:                 "enforce_always keeps sandbox enabled for non-download command",
			sandboxEnabled:       true,
			enforceAlways:        true,
			mayDownloadPackages:  false,
			expectedSandboxState: true,
		},
		{
			name:                 "enforce_always with download command stays enabled",
			sandboxEnabled:       true,
			enforceAlways:        true,
			mayDownloadPackages:  true,
			expectedSandboxState: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PMG_CONFIG_DIR", "/tmp/pmg-test/random-does-not-exist")
			initConfig()

			cfg := Get()
			cfg.Config.Sandbox.Enabled = tc.sandboxEnabled
			cfg.Config.Sandbox.EnforceAlways = tc.enforceAlways

			ConfigureSandbox(tc.mayDownloadPackages)

			assert.Equal(t, tc.expectedSandboxState, cfg.Config.Sandbox.Enabled)
		})
	}
}

func TestLocalDBLocation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PMG_CACHE_DIR", dir)
	initConfig()

	cfg := Get()
	assert.Equal(t, filepath.Join(dir, "localdb"), cfg.LocalDBDir())
	assert.Equal(t, "pmg.db", cfg.LocalDBFileName())
}

func TestWriteTemplateConfigMergesExistingConfig(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("PMG_CONFIG_DIR", tmpDir)

	configPath := filepath.Join(tmpDir, "config.yml")

	// Write a partial user config
	userConfig := []byte("paranoid: true\nevent_log_retention_days: 10\n")
	err := os.WriteFile(configPath, userConfig, 0o644)
	require.NoError(t, err)

	// Re-init so paths point to tmpDir
	initConfig()

	// Run WriteTemplateConfig — should merge, not skip
	err = WriteTemplateConfig()
	require.NoError(t, err)

	// Read back
	result, err := os.ReadFile(configPath)
	require.NoError(t, err)

	raw := string(result)

	// User values preserved
	assert.Contains(t, raw, "paranoid: true")
	assert.Contains(t, raw, "event_log_retention_days: 10")

	// New keys from template added
	assert.Contains(t, raw, "proxy:")
	assert.Contains(t, raw, "sandbox:")
	assert.Contains(t, raw, "verbosity:")
}

func TestWriteTemplateConfigCreatesNewFile(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("PMG_CONFIG_DIR", tmpDir)

	initConfig()

	err := WriteTemplateConfig()
	require.NoError(t, err)

	configPath := filepath.Join(tmpDir, "config.yml")
	result, err := os.ReadFile(configPath)
	require.NoError(t, err)

	// Should be the full template
	assert.Equal(t, templateConfig, string(result))
}

func TestProxyConfigSection(t *testing.T) {
	t.Run("defaults to install_only false", func(t *testing.T) {
		t.Setenv("PMG_CONFIG_DIR", "/tmp/pmg-test/random-does-not-exist")
		initConfig()

		cfg := Get()
		assert.Equal(t, false, cfg.Config.Proxy.InstallOnly)
		assert.NotNil(t, cfg.Config.Proxy.SkipCommands)
	})

	t.Run("reads proxy section from config file", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)

		configYAML := `proxy:
  install_only: true
  skip_commands:
    npm: ["my-script", "dev"]
`
		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte(configYAML), 0o644)
		require.NoError(t, err)

		initConfig()
		cfg := Get()

		assert.Equal(t, true, cfg.Config.Proxy.InstallOnly)
		assert.Equal(t, []string{"my-script", "dev"}, cfg.Config.Proxy.SkipCommands["npm"])
	})

	t.Run("falls back to legacy keys from config file", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)

		configYAML := `proxy_install_only: true
`
		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte(configYAML), 0o644)
		require.NoError(t, err)

		initConfig()
		cfg := Get()

		assert.Equal(t, true, cfg.Config.Proxy.InstallOnly)
	})

	t.Run("falls back to legacy keys from env vars", func(t *testing.T) {
		t.Setenv("PMG_CONFIG_DIR", "/tmp/pmg-test/random-does-not-exist")
		t.Setenv("PMG_PROXY_INSTALL_ONLY", "true")

		initConfig()
		cfg := Get()

		assert.Equal(t, true, cfg.Config.Proxy.InstallOnly, "PMG_PROXY_INSTALL_ONLY=true should set Proxy.InstallOnly=true")
	})

	t.Run("new proxy section takes precedence over old keys", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("PMG_CONFIG_DIR", tmpDir)

		configYAML := `proxy_install_only: true
proxy:
  install_only: false
`
		configPath := filepath.Join(tmpDir, "config.yml")
		err := os.WriteFile(configPath, []byte(configYAML), 0o644)
		require.NoError(t, err)

		initConfig()
		cfg := Get()

		assert.Equal(t, false, cfg.Config.Proxy.InstallOnly, "new proxy.install_only should win over old proxy_install_only")
	})
}

func TestProxyEnforceConfigLoadsFromFileAndEnv(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("PMG_CONFIG_DIR", tmpDir)
	t.Setenv("PMG_PROXY_SERVER_ENFORCE_ENABLED", "true")
	t.Setenv("PMG_PROXY_SERVER_ENFORCE_EXEMPT_USERS", "root,65534")
	t.Setenv("PMG_PROXY_SERVER_ENFORCE_PORTS", "8080,8443")
	t.Cleanup(initConfig)

	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "config.yml"), []byte(`
proxy:
  server:
    enforce:
      enabled: false
      ports: [80, 443, 8443]
      eligible_users: [runner]
      exempt_executables:
        - /opt/agent/bin/agent-*
      skip_destinations: [10.20.0.0/16]
      cgroup: /sys/fs/cgroup/system.slice
      deny_udp: false
`), 0o644))

	initConfig()
	got := Get().Config.Proxy.Server.Enforce
	assert.True(t, got.Enabled, "the env var wins over the file")
	assert.Equal(t, []int{8080, 8443}, got.Ports, "a comma-separated variable replaces a list")
	assert.Equal(t, []string{"root", "65534"}, got.ExemptUsers)
	assert.Equal(t, []string{"runner"}, got.EligibleUsers)
	assert.Equal(t, []string{"/opt/agent/bin/agent-*"}, got.ExemptExecutables)
	assert.Equal(t, []string{"10.20.0.0/16"}, got.SkipDestinations)
	assert.Equal(t, "/sys/fs/cgroup/system.slice", got.Cgroup)
	assert.False(t, got.DenyUDP)
}

func TestConfigSourceNamesTheOrigin(t *testing.T) {
	t.Cleanup(initConfig)

	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	initConfig()
	assert.Equal(t, ConfigSourceEnvDir, Get().ConfigSource())

	t.Setenv("PMG_CONFIG_DIR", "")
	initConfig()
	if !Get().IsManaged() {
		assert.Equal(t, ConfigSourceUser, Get().ConfigSource(), "no sudo marker in a test")
	}

	assert.Equal(t, ConfigSourceManaged, resolveConfigSource(true))
}

func TestProxyEnforceConfigDefaults(t *testing.T) {
	got := DefaultConfig().Config.Proxy.Server.Enforce
	assert.False(t, got.Enabled)
	assert.Equal(t, []int{80, 443}, got.Ports)
	assert.True(t, got.DenyUDP)
	assert.Empty(t, got.EligibleUsers)
	assert.Empty(t, got.ExemptExecutables)
	assert.False(t, got.TrustECHOuterName)
}

// trust_ech_outer_name weakens enforcement, so only the sources that own
// the config can turn it on.
func TestProxyEnforceTrustECHOuterNameSources(t *testing.T) {
	const on = "proxy:\n  server:\n    enforce:\n      trust_ech_outer_name: true\n"

	cases := []struct {
		name    string
		user    string
		managed string
		env     string
		want    bool
	}{
		{name: "off without a source"},
		{name: "the user file turns it on", user: on, want: true},
		{name: "the variable turns it on", env: "true", want: true},
		{name: "the managed file turns it on", managed: on, want: true},
		{name: "a managed file hides the user file", managed: "paranoid: true\n", user: on},
		{name: "the variable overrides a managed file without lockdown", managed: "paranoid: true\n", env: "true", want: true},
		{name: "lockdown ignores the variable and the user file", managed: "global_lockdown: true\n", user: on, env: "true"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			globalDir, userDir := t.TempDir(), t.TempDir()
			if tc.managed != "" {
				require.NoError(t, os.WriteFile(filepath.Join(globalDir, "config.yml"), []byte(tc.managed), 0o644))
			}
			if tc.user != "" {
				require.NoError(t, os.WriteFile(filepath.Join(userDir, "config.yml"), []byte(tc.user), 0o644))
			}
			useManagedConfigDir(t, globalDir)
			t.Setenv("PMG_CONFIG_DIR", userDir)
			if tc.env != "" {
				t.Setenv("PMG_PROXY_SERVER_ENFORCE_TRUST_ECH_OUTER_NAME", tc.env)
			}
			initConfig()

			assert.Equal(t, tc.want, Get().Config.Proxy.Server.Enforce.TrustECHOuterName)
		})
	}
}

func TestIgnoredConfigFile(t *testing.T) {
	originalConfig := globalConfig
	t.Cleanup(func() {
		globalConfig = originalConfig
		configLoadErr = nil
	})

	configDir := t.TempDir()
	t.Setenv(pmgConfigDirEnvKey, configDir)
	path := filepath.Join(configDir, pmgConfigFileName)

	require.NoError(t, os.WriteFile(path, []byte("paranoid: true\ncloud:\n  malysis_bundle_refresh_interval: abc\n"), 0o644))
	initConfig()
	require.NoError(t, LoadError())
	assert.False(t, Get().Config.Paranoid)
	require.Error(t, Get().IgnoredConfigError())
	assert.Contains(t, Get().ConfigWarning(), "Cannot load the config file")
	assert.Nil(t, Get().ManagedConfigError())

	Get().managedConfigErr = errors.New("untrusted managed config")
	assert.Contains(t, Get().ConfigWarning(), "untrusted managed config")
	assert.Contains(t, Get().ConfigWarning(), "Cannot load the config file")

	require.NoError(t, os.WriteFile(path, []byte("paranoid: true\n"), 0o644))
	initConfig()
	assert.True(t, Get().Config.Paranoid)
	assert.NoError(t, Get().IgnoredConfigError())
	assert.Empty(t, Get().ConfigWarning())
}
