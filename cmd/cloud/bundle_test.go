package cloud

import (
	"errors"
	"io/fs"
	"syscall"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudsync"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBundleOutcome(t *testing.T) {
	failed := errors.New("offline")
	_, invalidFile := invalidUserCloudFileErr(t)
	incomplete := incompleteCredentialsErr(t)
	for _, tt := range []struct {
		name              string
		readable          bool
		fetchErr          error
		warning, guidance string
	}{
		{"current", true, nil, "", ""},
		// action/policy.sh matches this text to annotate the job.
		{"unentitled", false, malysisbundle.ErrNotEntitled, "does not include the SafeDep Threat Intel bundle", ""},
		{"old file", true, failed, "revision 7", ""},
		{"missing", false, failed, "", "connection"},
		{"old file without write access", true, fs.ErrPermission, "read and write access", ""},
		{"no write access", false, &fs.PathError{Op: "open", Path: "/state/malysis-bundle", Err: syscall.EACCES}, "", "read and write access"},
		{"disk full", false, &fs.PathError{Op: "write", Path: "/state/malysis-bundle/x", Err: syscall.ENOSPC}, "", "Free disk space"},
		{"no credentials", false, cloud.ErrMissingCredentials, "", "pmg cloud login"},
		{"invalid user cloud file", false, invalidFile, "", "Set cloud.key_storage"},
		{"tenant with no API key", false, incomplete, "", "Use the PMG GitHub Action"},
		{"rejected key", false, usefulerror.NewUsefulError().WithCode(usefulerror.ErrAuthenticationFailed), "", "credentials"},
		{"another downloader", false, audit.ErrSyncInProgress, "", "Wait for the other bundle sync"},
		{"missing despite successful fetch", false, nil, "", "connection"},
		{"unsupported with retained file", true, malysisbundle.ErrUpgradeRequired, "", "Upgrade PMG"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			warning, err := bundleOutcome(malysisbundle.State{Readable: tt.readable, Revision: 7}, tt.fetchErr, false)
			_, strictErr := bundleOutcome(malysisbundle.State{Readable: tt.readable}, tt.fetchErr, true)
			if tt.readable && tt.fetchErr == nil {
				assert.NoError(t, strictErr)
			} else {
				assert.Error(t, strictErr)
			}
			if tt.guidance != "" {
				require.Error(t, err)
				u, ok := usefulerror.AsUsefulError(err)
				require.True(t, ok)
				assert.Contains(t, u.Help(), tt.guidance)
				if tt.fetchErr != nil && !errors.Is(tt.fetchErr, malysisbundle.ErrUpgradeRequired) {
					assert.Contains(t, u.HumanError(), tt.fetchErr.Error())
				}
			} else {
				require.NoError(t, err)
			}
			if tt.warning != "" {
				assert.Contains(t, warning, tt.warning)
			} else {
				assert.Empty(t, warning)
			}
		})
	}
}

func TestBundleOutcomeSyncDisabled(t *testing.T) {
	for _, required := range []bool{true, false} {
		warning, err := bundleOutcome(malysisbundle.State{}, cloudsync.ErrBundleSyncDisabled, required)
		require.NoError(t, err)
		// action/policy.sh matches this text to fail a job that sets malysis-bundle.
		assert.Contains(t, warning, "bundle sync is disabled")
	}
}
