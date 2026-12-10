package cloudauthtest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/stretchr/testify/require"
)

// IsolateKeyStorage points the user config and state directories of every OS
// at a temp folder, and selects a keychain profile that no real login uses.
// It clears the credential variables, so only the user cloud file and the
// key storage that it names can give credentials. It returns the path of the
// user cloud file, which does not exist yet.
func IsolateKeyStorage(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for name, value := range map[string]string{
		"HOME":                      home,
		"XDG_CONFIG_HOME":           filepath.Join(home, "config"),
		"XDG_STATE_HOME":            filepath.Join(home, "state"),
		"APPDATA":                   filepath.Join(home, "AppData", "Roaming"),
		"LOCALAPPDATA":              filepath.Join(home, "AppData", "Local"),
		"SAFEDEP_PROFILE":           "pmg-test-" + filepath.Base(home),
		"SAFEDEP_API_KEY":           "",
		"SAFEDEP_TENANT_ID":         "",
		"PMG_CLOUD_CREDENTIAL_FILE": "",
	} {
		t.Setenv(name, value)
	}

	path, err := cloud.UserCloudFilePath()
	require.NoError(t, err)
	return path
}

// WriteUserCloudFile writes the user cloud file at path with
// cloud.key_storage set to storage, as the SafeDep CLI writes it.
func WriteUserCloudFile(t *testing.T, path, storage string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("cloud:\n  key_storage: "+storage+"\n"), 0o600))
}
