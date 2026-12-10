package analyzer

import (
	"bytes"
	"testing"

	"github.com/safedep/dry/cloud"
	drylog "github.com/safedep/dry/log"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/cloudauth/cloudauthtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A cloud setup error hides the login. The install still runs with the
// community analyzer, but the user must see why the tenant exclusions of the
// login do not apply. No login at all needs no warning.
func TestNewMalysisAnalyzer_CommunityWhenCredentialsUnavailable(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T)
		wantWarn string
	}{
		{name: "no credentials", setup: func(t *testing.T) {}},
		{
			name: "invalid user cloud file",
			setup: func(t *testing.T) {
				cloudauthtest.WriteUserCloudFile(t, userCloudFilePath(t), "vault")
			},
			wantWarn: "Set cloud.key_storage",
		},
		{
			name:     "a tenant with no API key",
			setup:    func(t *testing.T) { cloudauthtest.SetTenantWithoutAPIKey(t, "acme.safedep.io") },
			wantWarn: cloudauth.WorkloadIdentityHelp,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cloudauthtest.IsolateKeyStorage(t)
			tt.setup(t)
			var logs bytes.Buffer
			restore := drylog.SwapGlobalForTest(&logs)
			defer restore()

			var warnings []string
			an, err := newMalysisAnalyzer(MalysisQueryAnalyzerConfig{
				Warn: func(message string) { warnings = append(warnings, message) },
			}, cloudauth.ResolveCredentials)
			require.NoError(t, err)

			community, ok := an.(*malysisQueryAnalyzer)
			require.True(t, ok, "must be the plain community analyzer, got %T", an)
			assert.False(t, community.honorExclusions)
			if tt.wantWarn == "" {
				assert.Empty(t, warnings)
				assert.NotContains(t, logs.String(), "login does not apply")
				return
			}
			require.Len(t, warnings, 1)
			assert.Contains(t, warnings[0], "PMG uses the community malware analysis")
			assert.Contains(t, warnings[0], tt.wantWarn)
			assert.Contains(t, logs.String(), "login does not apply")
		})
	}
}

func userCloudFilePath(t *testing.T) string {
	t.Helper()
	path, err := cloud.UserCloudFilePath()
	require.NoError(t, err)
	return path
}

func TestNewMalysisAnalyzer_FallbackWrappedWhenCredentialsAvailable(t *testing.T) {
	creds, err := cloud.NewAPIKeyCredential("test-key", "test-tenant")
	require.NoError(t, err)

	resolverClosed := false
	resolver := func() (*cloud.Credentials, func() error, error) {
		return creds, func() error { resolverClosed = true; return nil }, nil
	}

	an, err := newMalysisAnalyzer(MalysisQueryAnalyzerConfig{}, resolver)
	require.NoError(t, err)

	fb, ok := an.(*malysisFallbackAnalyzer)
	require.True(t, ok, "credentialed analyzer must carry a community fallback, got %T", an)

	primary, ok := fb.primary.(*malysisQueryAnalyzer)
	require.True(t, ok)
	assert.True(t, primary.honorExclusions, "primary must be the authenticated analyzer")

	fallback, ok := fb.fallback.(*malysisQueryAnalyzer)
	require.True(t, ok)
	assert.False(t, fallback.honorExclusions, "fallback must be the community analyzer")

	assert.True(t, resolverClosed, "credential resolver must be closed after analyzer creation")
}
