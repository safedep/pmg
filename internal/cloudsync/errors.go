package cloudsync

import (
	"errors"
	"fmt"

	"github.com/safedep/dry/cloud/configsync"
	"github.com/safedep/pmg/internal/cloudpolicy"
)

// ErrNoPolicy means that no cloud policy applies after the fetch. It wraps
// the error of the fetch when the fetch failed.
var ErrNoPolicy = errors.New("no cloud policy applies")

// ErrPolicyRejected means that pmg got a policy from the cloud and did not
// accept it.
var ErrPolicyRejected = errors.New("pmg did not accept the cloud policy")

var ErrPolicySyncDisabled = errors.New("cloud policy sync is disabled")

// checkPolicy turns the result of the fetch into the decision of
// RequirePolicy. It returns nil only when a cloud policy applies and no fetch
// failed. A failed fetch is an error also when the last policy still applies.
// The error wraps ErrNoPolicy when no cloud policy applies.
func checkPolicy(fetchErr error, st *cloudpolicy.Status) error {
	applies := st != nil && st.Applied != nil
	if isRejectedPolicy(fetchErr) {
		fetchErr = fmt.Errorf("%w: %w", ErrPolicyRejected, fetchErr)
	}
	switch {
	case fetchErr == nil && applies:
		return nil
	case fetchErr == nil:
		return fmt.Errorf("%w: %w", ErrNoPolicy, ErrPolicyRejected)
	case applies:
		return fetchErr
	default:
		return fmt.Errorf("%w: %w", ErrNoPolicy, fetchErr)
	}
}

// isRejectedPolicy reports whether pmg got a policy from the cloud and did
// not accept it.
func isRejectedPolicy(err error) bool {
	for _, rejected := range []error{
		configsync.ErrRejected, configsync.ErrDigestMismatch, configsync.ErrInvalidDigest,
		configsync.ErrLowerRevision, configsync.ErrTooLarge, configsync.ErrTenantMismatch,
	} {
		if errors.Is(err, rejected) {
			return true
		}
	}
	return false
}
