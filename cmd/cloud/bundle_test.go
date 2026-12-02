package cloud

import (
	"errors"
	"testing"

	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/internal/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequireBundleOutcome(t *testing.T) {
	failed := errors.New("offline")
	for _, tt := range []struct {
		name              string
		readable          bool
		fetchErr          error
		warning, guidance string
	}{
		{"current", true, nil, "", ""},
		{"unentitled", false, malysisbundle.ErrNotEntitled, "tenant plan", ""},
		{"old file", true, failed, "revision 7", ""},
		{"missing", false, failed, "", "connection"},
		{"another downloader", false, audit.ErrSyncInProgress, "", "Wait for the other bundle sync"},
		{"missing despite successful fetch", false, nil, "", "connection"},
		{"unsupported with retained file", true, malysisbundle.ErrUpgradeRequired, "", "Upgrade PMG"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			warning, err := bundleOutcome(malysisbundle.State{Readable: tt.readable, Revision: 7}, tt.fetchErr)
			if tt.guidance != "" {
				require.Error(t, err)
				u, ok := usefulerror.AsUsefulError(err)
				require.True(t, ok)
				assert.Contains(t, u.Help(), tt.guidance)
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
