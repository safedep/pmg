package cloudauth

import (
	"errors"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/cloudauth/cloudauthtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// saveKeyInFile saves an API key in the plaintext key file, as the SafeDep CLI
// does on a machine with no OS keychain. It leaves the user cloud file at
// key_storage: file.
func saveKeyInFile(t *testing.T, userCloudFile, apiKey string) {
	t.Helper()
	cloudauthtest.WriteUserCloudFile(t, userCloudFile, "file")
	store, err := NewCredentialStore()
	require.NoError(t, err)
	require.NoError(t, store.SaveAPIKeyCredential(apiKey, testTenant))
	require.NoError(t, store.Close())
}

// A machine with no OS keychain keeps the key in a file. Every SafeDep tool
// must find it there, and must never read the file when the user chose the
// keychain.
func TestResolveCredentialsFollowsTheKeyStorage(t *testing.T) {
	tests := []struct {
		name       string
		storage    string
		envKey     string
		wantKey    string
		wantSource cloud.CredentialSource
	}{
		{name: "key storage file reads the key file", storage: "file", wantKey: "sk-file", wantSource: cloud.CredentialSourceKeychain},
		{name: "the environment wins over the key file", storage: "file", envKey: "sk-env", wantKey: "sk-env", wantSource: cloud.CredentialSourceEnvironment},
		{name: "key storage keychain never reads the key file", storage: "keychain"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userCloudFile := cloudauthtest.IsolateKeyStorage(t)
			saveKeyInFile(t, userCloudFile, "sk-file")
			cloudauthtest.WriteUserCloudFile(t, userCloudFile, tt.storage)
			if tt.envKey != "" {
				t.Setenv("SAFEDEP_API_KEY", tt.envKey)
				t.Setenv("SAFEDEP_TENANT_ID", testTenant)
			}

			creds, closeFn, err := ResolveCredentials()
			require.NotNil(t, closeFn)
			defer func() { assert.NoError(t, closeFn()) }()

			if tt.wantKey == "" {
				require.Error(t, err)
				assert.Nil(t, creds)
				assert.NotErrorIs(t, err, cloud.ErrInvalidUserCloudFile)
				return
			}
			require.NoError(t, err)
			apiKey, err := creds.GetAPIKey()
			require.NoError(t, err)
			assert.Equal(t, tt.wantKey, apiKey)
			assert.Equal(t, tt.wantSource, creds.Source())
		})
	}
}

// An invalid user cloud file hides where the key is. pmg must say so and name
// the file, not report "not logged in" and run without the login.
func TestInvalidUserCloudFileNamesTheFile(t *testing.T) {
	open := map[string]func() error{
		"resolve": func() error {
			_, closeFn, err := ResolveCredentials()
			require.NoError(t, closeFn())
			return err
		},
		"credential store": func() error {
			_, err := NewCredentialStore()
			return err
		},
	}

	for name, openFn := range open {
		t.Run(name, func(t *testing.T) {
			userCloudFile := cloudauthtest.IsolateKeyStorage(t)
			cloudauthtest.WriteUserCloudFile(t, userCloudFile, "vault")

			err := openFn()

			require.ErrorIs(t, err, cloud.ErrInvalidUserCloudFile)
			assert.False(t, errors.Is(err, cloud.ErrMissingCredentials), "an invalid file is not a missing login")
			usefulErr, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok)
			assert.Equal(t, errcodes.InvalidUserCloudFile, usefulErr.Code())
			assert.Contains(t, usefulErr.HumanError(), userCloudFile)
			assert.Contains(t, usefulErr.Help(), userCloudFile)
		})
	}
}

// pmg has no step that revokes a workload credential. An exchange in each pmg
// process would leave one live credential for each command. One half of the
// credentials must name the fix, not ask for a login.
func TestResolveCredentialsRefusesIncompleteCredentials(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T)
		wantHuman string
		wantHelp  string
	}{
		{
			name:      "a tenant with no API key selects no workload identity exchange",
			setup:     func(t *testing.T) { cloudauthtest.SetTenantWithoutAPIKey(t, testTenant) },
			wantHuman: "pmg does not exchange the workload identity of the job itself",
			wantHelp:  WorkloadIdentityHelp,
		},
		{
			name: "a tenant with no API key and no workload identity",
			setup: func(t *testing.T) {
				cloudauthtest.SetTenantWithoutAPIKey(t, testTenant)
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
			},
			wantHuman: "pmg does not exchange the workload identity of the job itself",
			wantHelp:  WorkloadIdentityHelp,
		},
		{
			name:      "an API key with no tenant",
			setup:     func(t *testing.T) { t.Setenv("SAFEDEP_API_KEY", "sfd_test_key") },
			wantHuman: "SAFEDEP_API_KEY is set but SAFEDEP_TENANT_ID is not",
			wantHelp:  "Set both SAFEDEP_API_KEY and SAFEDEP_TENANT_ID, or unset both and run 'pmg cloud login'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cloudauthtest.IsolateKeyStorage(t)
			tt.setup(t)

			creds, closeFn, err := ResolveCredentials()
			require.NoError(t, closeFn())

			assert.Nil(t, creds)
			require.ErrorIs(t, err, cloud.ErrIncompleteCredentials)
			usefulErr, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok)
			assert.Equal(t, errcodes.IncompleteCloudCredentials, usefulErr.Code())
			assert.Contains(t, usefulErr.HumanError(), tt.wantHuman)
			assert.NotContains(t, usefulErr.HumanError(), "id-token")
			assert.Equal(t, tt.wantHelp, usefulErr.Help())
		})
	}
}
