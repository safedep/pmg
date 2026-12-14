package cloudauthtest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/managed"
	"github.com/stretchr/testify/require"
)

// SkipOnManagedEndpoint skips a test that reads the user cloud file on a
// machine with a managed source, such as /etc/safedep/cloud.yml. dry ignores
// the user cloud file there, and a test cannot remove a system file.
func SkipOnManagedEndpoint(t *testing.T) {
	t.Helper()
	source, err := ManagedSource()
	require.NoError(t, err)
	if source != "" {
		t.Skipf("%s makes a managed endpoint, so dry ignores the user cloud file", source)
	}
}

// ManagedSource returns the first managed source that exists on this
// machine, or an empty string when none exists.
func ManagedSource() (string, error) {
	sources, err := managed.Sources()
	if err != nil {
		return "", err
	}
	for _, source := range sources {
		if _, err := os.Lstat(source); err == nil {
			return source, nil
		}
	}
	return "", nil
}

// WriteUserCloudFileContent writes content as the user cloud file at path.
func WriteUserCloudFileContent(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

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
	WriteUserCloudFileContent(t, path, "cloud:\n  key_storage: "+storage+"\n")
}

// SetTenantWithoutAPIKey sets SAFEDEP_TENANT_ID and the token endpoint of a
// GitHub Actions job, and unsets SAFEDEP_API_KEY. The shared resolver then
// selects the workload identity of the job, which pmg refuses.
func SetTenantWithoutAPIKey(t *testing.T, tenant string) {
	t.Helper()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.example/token")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
	t.Setenv("SAFEDEP_TENANT_ID", tenant)
	t.Setenv("SAFEDEP_API_KEY", "")
	require.NoError(t, os.Unsetenv("SAFEDEP_API_KEY"))
}
