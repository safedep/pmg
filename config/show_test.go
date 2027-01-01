package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/toolcontract"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func showKey(t *testing.T, show toolcontract.ConfigShow, key string) toolcontract.ConfigKey {
	t.Helper()
	for _, k := range show.Keys {
		if k.Key == key {
			return k
		}
	}
	require.Failf(t, "key not shown", "config show has no key %s", key)
	return toolcontract.ConfigKey{}
}

// The SafeDep CLI renders config show to tell an admin why pmg runs with a
// value. A wrong layer sends the admin to the wrong file, environment or
// policy.
func TestShowNamesTheLayerOfEachValue(t *testing.T) {
	userDir := t.TempDir()
	configPath := filepath.Join(userDir, "config.yml")
	require.NoError(t, os.WriteFile(configPath, []byte("paranoid: true\nevent_log_retention_days: 10\n"), 0o644))
	t.Setenv("PMG_CONFIG_DIR", userDir)
	t.Setenv("PMG_SKIP_EVENT_LOGGING", "true")
	t.Setenv("PMG_EVENT_LOG_RETENTION_DAYS", "")
	initConfig()
	t.Cleanup(initConfig)

	cfg := Get()
	cfg.Config.DependencyCooldown.Days = 3
	cfg.SetCloudKeys([]CloudKey{{Key: "dependency_cooldown.days", Path: "package_admission.cooldown.min_age", Revision: 7}})
	cfg.Config.Sandbox.Enabled = true

	show := Show(func(name string) bool { return name == "sandbox" })

	tests := []struct {
		key        string
		wantValue  any
		wantOrigin toolcontract.Origin
	}{
		{key: "verbosity", wantValue: "normal", wantOrigin: toolcontract.Origin{Layer: toolcontract.LayerDefault}},
		{key: "paranoid", wantValue: true, wantOrigin: toolcontract.Origin{Layer: toolcontract.LayerFile, Source: configPath}},
		{key: "event_log_retention_days", wantValue: 10, wantOrigin: toolcontract.Origin{Layer: toolcontract.LayerFile, Source: configPath}},
		{key: "skip_event_logging", wantValue: true, wantOrigin: toolcontract.Origin{Layer: toolcontract.LayerEnv, Source: "PMG_SKIP_EVENT_LOGGING"}},
		{key: "dependency_cooldown.days", wantValue: 3, wantOrigin: toolcontract.Origin{
			Layer: toolcontract.LayerCloud, ContractPath: "package_admission.cooldown.min_age", Revision: 7,
		}},
		{key: "sandbox.enabled", wantValue: true, wantOrigin: toolcontract.Origin{Layer: toolcontract.LayerFlag, Source: "--sandbox"}},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			k := showKey(t, show, tt.key)
			assert.EqualValues(t, tt.wantValue, k.Value)
			assert.Equal(t, tt.wantOrigin, k.Origin)
			assert.Nil(t, k.Locked)
		})
	}

	assert.Equal(t, configPath, show.File)
	data, err := json.Marshal(show)
	require.NoError(t, err)
	assert.NoError(t, toolcontract.Validate(toolcontract.KindConfigShow, data))
}

// Under global_lockdown the managed file keeps each key that it sets. config
// show must say so, and must not name an environment variable that pmg
// ignores.
func TestShowMarksTheKeysThatGlobalLockdownKeeps(t *testing.T) {
	globalDir := t.TempDir()
	managedPath := filepath.Join(globalDir, "config.yml")
	require.NoError(t, os.WriteFile(managedPath, []byte("global_lockdown: true\nparanoid: true\n"), 0o644))
	useManagedConfigDir(t, globalDir)
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	t.Setenv("PMG_PARANOID", "false")
	t.Setenv("PMG_SKIP_EVENT_LOGGING", "true")
	initConfig()
	require.True(t, Get().IsLocked())

	show := Show(func(string) bool { return false })

	paranoid := showKey(t, show, "paranoid")
	assert.Equal(t, true, paranoid.Value)
	assert.Equal(t, toolcontract.Origin{Layer: toolcontract.LayerManaged, Source: managedPath}, paranoid.Origin)
	assert.Equal(t, &toolcontract.Locked{By: LockedByGlobalLockdown, Source: managedPath}, paranoid.Locked)

	skip := showKey(t, show, "skip_event_logging")
	assert.Equal(t, false, skip.Value)
	assert.Equal(t, toolcontract.Origin{Layer: toolcontract.LayerDefault}, skip.Origin)
	assert.Nil(t, skip.Locked)
}

// pmg runs on DefaultConfig when it ignores a config file that does not
// decode. config show must show those values, must not send an admin to that
// file for a value, and must not say that the file locks a key.
func TestShowNamesNoIgnoredFileAsTheOrigin(t *testing.T) {
	const content = "global_lockdown: true\nparanoid: true\ndependency_cooldown:\n  days: abc\n"
	tests := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"per-user file", func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yml"), []byte(content), 0o644))
			t.Setenv("PMG_CONFIG_DIR", dir)
		}},
		{"managed file", func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yml"), []byte(content), 0o644))
			useManagedConfigDir(t, dir)
			t.Setenv("PMG_CONFIG_DIR", t.TempDir())
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PMG_SKIP_EVENT_LOGGING", "true")
			tt.setup(t)
			initConfig()
			t.Cleanup(initConfig)
			require.Error(t, errors.Join(Get().IgnoredConfigError(), Get().ManagedConfigError()))

			show := Show(func(string) bool { return false })
			paranoid := showKey(t, show, "paranoid")

			assert.Equal(t, false, paranoid.Value)
			assert.Equal(t, toolcontract.Origin{Layer: toolcontract.LayerDefault}, paranoid.Origin)
			assert.Nil(t, paranoid.Locked)
			// pmg runs on DefaultConfig, which trusts no package. The template
			// that names the keys trusts pmg itself.
			assert.Empty(t, showKey(t, show, "trusted_packages").Value)
		})
	}
}
