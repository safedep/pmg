package analyzer

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/safedep/dry/cloud"
	drylog "github.com/safedep/dry/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An invalid user cloud file hides the login. The install still runs with the
// community analyzer, but the log must say why the login does not apply.
func TestNewMalysisAnalyzer_CommunityWhenCredentialsUnavailable(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantWarn bool
	}{
		{name: "no credentials", err: errors.New("no credentials")},
		{name: "invalid user cloud file", err: fmt.Errorf("cloud: no credentials: %w", cloud.ErrInvalidUserCloudFile), wantWarn: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			restore := drylog.SwapGlobalForTest(&logs)
			defer restore()

			resolver := func() (*cloud.Credentials, func() error, error) {
				return nil, func() error { return nil }, tt.err
			}

			an, err := newMalysisAnalyzer(MalysisQueryAnalyzerConfig{}, resolver)
			require.NoError(t, err)

			community, ok := an.(*malysisQueryAnalyzer)
			require.True(t, ok, "must be the plain community analyzer, got %T", an)
			assert.False(t, community.honorExclusions)
			assert.Equal(t, tt.wantWarn, strings.Contains(logs.String(), "cannot read the key storage"))
		})
	}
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
