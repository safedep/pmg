package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/cloudauth/cloudauthtest"
	"github.com/safedep/pmg/internal/doctor"
	pmgplatform "github.com/safedep/pmg/internal/platform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCloudCredentialsResult(t *testing.T) {
	day := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	keychain := func(state cloudauth.KeyState) cloudauth.KeyStatus {
		return cloudauth.KeyStatus{Origin: cloudauth.KeyOriginKeychain, State: state, ExpiresAt: day}
	}

	tests := []struct {
		name        string
		status      cloudauth.KeyStatus
		resolveErr  error
		wantStatus  doctor.CheckStatus
		wantMessage string
		wantFix     string
	}{
		{
			name:        "no credentials",
			resolveErr:  fmt.Errorf("failed to resolve cloud credentials: %w", cloud.ErrMissingCredentials),
			wantStatus:  doctor.StatusWarn,
			wantMessage: "Cloud sync is on, but pmg finds no SafeDep Cloud credentials",
			wantFix:     "Run 'pmg cloud login', or set SAFEDEP_API_KEY and SAFEDEP_TENANT_ID",
		},
		{
			name:        "a credential file that pmg cannot use",
			status:      cloudauth.KeyStatus{Origin: cloudauth.KeyOriginCredentialFile},
			resolveErr:  errors.New("open /run/pmg/credential.json: no such file or directory"),
			wantStatus:  doctor.StatusFail,
			wantMessage: "pmg cannot use the credential file that PMG_CLOUD_CREDENTIAL_FILE names (open /run/pmg/credential.json: no such file or directory)",
			wantFix:     "Run the job again to get a new credential in the file that PMG_CLOUD_CREDENTIAL_FILE names",
		},
		{
			name:        "an invalid user cloud file fails and names the fix of the file",
			resolveErr:  fmt.Errorf("cloud: no credentials in the environment, and the key storage is unknown: %w", cloud.ErrInvalidUserCloudFile),
			wantStatus:  doctor.StatusFail,
			wantMessage: "pmg cannot read the key storage from the SafeDep user cloud file (cloud: no credentials in the environment, and the key storage is unknown: cloud: invalid user cloud file)",
			wantFix:     cloudauth.UserCloudFileHelp(),
		},
		{
			name:        "expired key",
			status:      keychain(cloudauth.KeyStateExpired),
			wantStatus:  doctor.StatusFail,
			wantMessage: "The API key from the keychain expired on 2026-11-20 09:00 UTC",
			wantFix:     "Run 'pmg cloud login' with a new API key",
		},
		{
			name:        "key that expires soon",
			status:      keychain(cloudauth.KeyStateExpiring),
			wantStatus:  doctor.StatusWarn,
			wantMessage: "The API key from the keychain expires on 2026-11-20 09:00 UTC",
			wantFix:     "Run 'pmg cloud login' with a new API key",
		},
		{
			name:        "valid key",
			status:      keychain(cloudauth.KeyStateValid),
			wantStatus:  doctor.StatusPass,
			wantMessage: "API key from the keychain, expires on 2026-11-20 09:00 UTC",
		},
		{
			name:        "key in the key file",
			status:      cloudauth.KeyStatus{Origin: cloudauth.KeyOriginKeyFile},
			wantStatus:  doctor.StatusPass,
			wantMessage: "Credentials from the key file",
		},
		{
			name:        "key with no recorded expiry",
			status:      cloudauth.KeyStatus{Origin: cloudauth.KeyOriginEnvironment},
			wantStatus:  doctor.StatusPass,
			wantMessage: "Credentials from the environment",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cloudCredentialsResult(tt.status, tt.resolveErr)
			assert.Equal(t, tt.wantStatus, got.Status)
			assert.Equal(t, tt.wantMessage, got.Message)
			assert.Equal(t, tt.wantFix, got.Fix)
		})
	}
}

// One half of the credentials stops the credential chain, so a login does
// not help. Doctor must fail the check and name the fix of that source.
func TestCloudCredentialsResultOfIncompleteCredentials(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(t *testing.T)
		wantMessage string
		wantFix     string
	}{
		{
			name:        "a tenant with no API key",
			setup:       func(t *testing.T) { cloudauthtest.SetTenantWithoutAPIKey(t, "acme.safedep.io") },
			wantMessage: "SAFEDEP_TENANT_ID is set but SAFEDEP_API_KEY is not",
			wantFix:     cloudauth.WorkloadIdentityHelp,
		},
		{
			name:        "an API key with no tenant",
			setup:       func(t *testing.T) { t.Setenv("SAFEDEP_API_KEY", "sfd_test_key") },
			wantMessage: "The SafeDep Cloud credentials are incomplete",
			wantFix:     "Set both SAFEDEP_API_KEY and SAFEDEP_TENANT_ID, or unset both and run 'pmg cloud login'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cloudauthtest.IsolateKeyStorage(t)
			tt.setup(t)

			got := cloudCredentialsResult(cloudauth.ResolveStatus(time.Now()))

			assert.Equal(t, doctor.StatusFail, got.Status)
			assert.Contains(t, got.Message, tt.wantMessage)
			assert.Equal(t, tt.wantFix, got.Fix)
		})
	}
}

func TestCredentialsLabel(t *testing.T) {
	day := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	keychain := func(state cloudauth.KeyState) cloudauth.KeyStatus {
		return cloudauth.KeyStatus{Origin: cloudauth.KeyOriginKeychain, State: state, ExpiresAt: day}
	}

	tests := []struct {
		name       string
		status     cloudauth.KeyStatus
		resolveErr error
		want       string
	}{
		{name: "expired keychain key", status: keychain(cloudauth.KeyStateExpired), want: "keychain (API key expired on 2026-11-20 09:00 UTC)"},
		{name: "keychain key that expires soon", status: keychain(cloudauth.KeyStateExpiring), want: "keychain (API key expires on 2026-11-20 09:00 UTC)"},
		{name: "valid keychain key", status: keychain(cloudauth.KeyStateValid), want: "keychain (API key expires on 2026-11-20 09:00 UTC)"},
		{name: "keychain key with no recorded expiry", status: keychain(cloudauth.KeyStateUnknown), want: "keychain"},
		{name: "key file", status: cloudauth.KeyStatus{Origin: cloudauth.KeyOriginKeyFile}, want: "key file"},
		{name: "expired key in the key file", status: cloudauth.KeyStatus{Origin: cloudauth.KeyOriginKeyFile, State: cloudauth.KeyStateExpired, ExpiresAt: day}, want: "key file (API key expired on 2026-11-20 09:00 UTC)"},
		{name: "environment", status: cloudauth.KeyStatus{Origin: cloudauth.KeyOriginEnvironment}, want: "environment (SAFEDEP_API_KEY, SAFEDEP_TENANT_ID)"},
		{name: "credential file", status: cloudauth.KeyStatus{Origin: cloudauth.KeyOriginCredentialFile}, want: "credential file (PMG_CLOUD_CREDENTIAL_FILE)"},
		{
			name:       "credential file that pmg cannot use",
			status:     cloudauth.KeyStatus{Origin: cloudauth.KeyOriginCredentialFile},
			resolveErr: errors.New("open the credential file"),
			want:       "credential file (PMG_CLOUD_CREDENTIAL_FILE), not usable. Run 'pmg setup doctor' for the error",
		},
		{
			name:       "invalid user cloud file",
			resolveErr: fmt.Errorf("key storage: %w", cloud.ErrInvalidUserCloudFile),
			want:       "unknown, the SafeDep user cloud file is not valid. Run 'pmg setup doctor' for the error",
		},
		{
			name:       "only one of the environment pair",
			resolveErr: cloudauth.IncompleteCredentialsError(fmt.Errorf("%w: SAFEDEP_API_KEY is set but SAFEDEP_TENANT_ID is not", cloud.ErrIncompleteCredentials)),
			want:       "environment (SAFEDEP_API_KEY, SAFEDEP_TENANT_ID), not usable. Set both or unset both",
		},
		{
			name:       "no credentials",
			resolveErr: cloud.ErrMissingCredentials,
			want:       "not configured (run 'pmg cloud login' or set SAFEDEP_API_KEY and SAFEDEP_TENANT_ID)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, credentialsLabel(tt.status, tt.resolveErr))
		})
	}
}

func TestCloudCredentialsCheckRunsOnlyWithCloudOn(t *testing.T) {
	// Cleanups run in reverse order. This reload runs after t.Setenv restores
	// the environment, so a later test does not keep the temporary config dir.
	t.Cleanup(config.Reload)
	// The credential file makes the result the same on every host. pmg then
	// reads no keychain and no environment key.
	t.Setenv(cloudauth.CredentialFileEnv, filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	config.Reload()

	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("cloud.enabled=%v", enabled), func(t *testing.T) {
			cfg := config.Get()
			cfg.Config.Cloud.Enabled = enabled

			results := runCoreChecks(cfg, nil, false)
			idx := slices.IndexFunc(results, func(r doctor.CheckResult) bool { return r.Name == checkCloudCredentials })

			if !enabled {
				assert.Equal(t, -1, idx)
				return
			}
			require.NotEqual(t, -1, idx)
			result := results[idx]
			assert.Equal(t, doctor.StatusFail, result.Status)
			// The cause differs by platform. Windows does not support the file.
			assert.True(t, strings.HasPrefix(result.Message, "pmg cannot use the credential file that PMG_CLOUD_CREDENTIAL_FILE names ("), result.Message)
		})
	}
}

// A status screen runs pmg setup info --local --json. It must not read the
// keychain, which can show a prompt.
func TestSetupInfoLocalSkipsKeychainChecks(t *testing.T) {
	t.Cleanup(config.Reload)
	// The credential file makes the result the same on every host. A
	// credential check that runs fails on the missing file.
	t.Setenv(cloudauth.CredentialFileEnv, filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("PMG_CONFIG_DIR", t.TempDir())
	config.Reload()
	config.Get().Config.Cloud.Enabled = true

	for _, local := range []bool{true, false} {
		t.Run(fmt.Sprintf("local=%v", local), func(t *testing.T) {
			args := []string{"--json"}
			if local {
				args = append(args, "--local")
			}
			var out bytes.Buffer
			cmd := NewInfoCommand()
			cmd.SetArgs(args)
			cmd.SetOut(&out)
			require.NoError(t, cmd.Execute())

			var report statusReport
			require.NoError(t, json.Unmarshal(out.Bytes(), &report))
			assert.Equal(t, local, LocalOnly(cmd))

			idx := slices.IndexFunc(report.Checks, func(c statusCheck) bool { return c.Name == checkCloudCredentials })
			require.NotEqual(t, -1, idx)
			credentials := report.Checks[idx]
			require.NotNil(t, report.Cloud)
			if local {
				assert.Equal(t, statusCheck{
					Name:     checkCloudCredentials,
					Category: categoryCloud,
					Status:   "off",
					Message:  "Not checked with --local. The check reads the credentials in the keychain",
					Fix:      "Run pmg setup info without --local",
				}, credentials)
				assert.Equal(t, "not checked with --local", report.Cloud.Credentials)
			} else {
				assert.Equal(t, "fail", credentials.Status)
				assert.True(t, strings.HasPrefix(credentials.Message, "pmg cannot use the credential file"), credentials.Message)
				assert.NotEqual(t, "not checked with --local", report.Cloud.Credentials)
			}

			// On macOS the CA trust check reads the keychain too.
			idx = slices.IndexFunc(report.Checks, func(c statusCheck) bool { return c.Name == checkCA })
			require.NotEqual(t, -1, idx)
			ca := report.Checks[idx]
			wantCASkipped := local && pmgplatform.Supports(pmgplatform.KeychainTrustStore)
			assert.Equal(t, wantCASkipped, ca.Status == "off" && strings.HasPrefix(ca.Message, "Not checked with --local"), ca.Message)
			assert.Equal(t, wantCASkipped, report.Layers.CA.Scope == "unknown")
		})
	}
}
