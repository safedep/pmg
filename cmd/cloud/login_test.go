package cloud

import (
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/cloudauth/cloudauthtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pmg cloud login and logout must name the user cloud file to fix. A generic
// keychain error would send the user to the wrong fix.
func TestLoginAndLogoutNameAnInvalidUserCloudFile(t *testing.T) {
	path := cloudauthtest.IsolateKeyStorage(t)
	cloudauthtest.WriteUserCloudFile(t, path, "vault")

	for name, run := range map[string]func() error{
		"login": func() error {
			_, err := saveLogin("sk-test", "acme.safedep.io")
			return err
		},
		"logout": func() error {
			_, err := clearLogin()
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := run()

			require.ErrorIs(t, err, cloud.ErrInvalidUserCloudFile)
			usefulErr, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok)
			assert.Equal(t, errcodes.InvalidUserCloudFile, usefulErr.Code())
			assert.Contains(t, usefulErr.HumanError(), path)
		})
	}
}

// A user who chose the plaintext key file must not read that the key is
// stored securely. The message names the file that chose it.
func TestSaveLoginNamesThePlaintextKeyFile(t *testing.T) {
	path := cloudauthtest.IsolateKeyStorage(t)
	cloudauthtest.WriteUserCloudFile(t, path, "file")

	message, err := saveLogin("sk-test", "acme.safedep.io")
	require.NoError(t, err)

	assert.Equal(t, "Credentials saved in the plaintext key file. "+path+" sets cloud.key_storage to file", message)
	creds, closeFn, err := cloudauth.ResolveCredentials()
	require.NoError(t, err)
	defer func() { assert.NoError(t, closeFn()) }()
	apiKey, err := creds.GetAPIKey()
	require.NoError(t, err)
	assert.Equal(t, "sk-test", apiKey)

	_, err = clearLogin()
	require.NoError(t, err)
	_, closeFn, err = cloudauth.ResolveCredentials()
	require.NoError(t, closeFn())
	assert.ErrorIs(t, err, cloud.ErrMissingCredentials)
}

// A user can change cloud.key_storage after a login. Logout must still clear
// the plaintext key file, or the API key stays on disk after a message that
// says it is gone.
func TestLogoutClearsTheKeyFileAfterASwitchToTheKeychain(t *testing.T) {
	path := cloudauthtest.IsolateKeyStorage(t)
	cloudauthtest.WriteUserCloudFile(t, path, "file")
	_, err := saveLogin("sk-test", "acme.safedep.io")
	require.NoError(t, err)

	cloudauthtest.WriteUserCloudFile(t, path, "keychain")
	message, err := clearLogin()
	require.NoError(t, err)
	assert.Contains(t, message, "the plaintext key file")

	cloudauthtest.WriteUserCloudFile(t, path, "file")
	_, closeFn, err := cloudauth.ResolveCredentials()
	require.NoError(t, closeFn())
	assert.ErrorIs(t, err, cloud.ErrMissingCredentials)
}

// pmg reads SAFEDEP_API_KEY and SAFEDEP_TENANT_ID before the saved login. A
// user who logs in while one of them is set must know that the login does
// not apply yet.
func TestEnvCredentialWarning(t *testing.T) {
	tests := []struct {
		name     string
		apiKey   string
		tenant   string
		wantWarn bool
	}{
		{name: "no variable"},
		{name: "both variables", apiKey: "sk-env", tenant: "acme.safedep.io", wantWarn: true},
		{name: "only the tenant", tenant: "acme.safedep.io", wantWarn: true},
		{name: "only the API key", apiKey: "sk-env", wantWarn: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SAFEDEP_API_KEY", tt.apiKey)
			t.Setenv("SAFEDEP_TENANT_ID", tt.tenant)

			warning := envCredentialWarning()

			if !tt.wantWarn {
				assert.Empty(t, warning)
				return
			}
			assert.Contains(t, warning, "pmg reads these variables before the saved login")
		})
	}
}
