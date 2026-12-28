package cloud

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"time"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/cloudsync"
	"github.com/safedep/pmg/internal/ui"
	"github.com/spf13/cobra"
)

// manualSyncLockTimeout caps how long `pmg cloud sync` waits to acquire the
// shared sync lock when an auto-sync child is already running. Long enough to
// let a normal background drain complete, short enough that a stuck process
// surfaces as a usefulerror rather than an indefinite hang.
const manualSyncLockTimeout = 30 * time.Second

// policyOffExitCode is the exit code of --require-policy when cloud is on and
// only cloud.policy is off. action/policy.sh reads it.
const policyOffExitCode = 4

var (
	syncTimeout   time.Duration
	requirePolicy bool
	requireBundle bool
)

func newSyncCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Fetch enabled cloud policy and SafeDep Threat Intel data and sync pending audit events",
		RunE:  runSync,
	}

	cmd.Flags().DurationVar(&syncTimeout, "timeout", cloudsync.DefaultBundleTimeout, "Maximum time to spend on the sync")
	cmd.Flags().BoolVar(&requirePolicy, "require-policy", false,
		"Require a current cloud policy. Fetch only the cloud policy. Fail if policy sync is disabled or the fetch fails. Exit code 4 means that only cloud.policy is off. Run it before the first install of a CI job. With this flag, --timeout defaults to 10s")

	cmd.Flags().BoolVar(&requireBundle, "require-malysis-bundle", false,
		"Require a readable Malysis (SafeDep Threat Intel) bundle. Fail if a required refresh fails. With bundle sync disabled, print a warning and do no check.")
	return cmd
}

func runSync(cmd *cobra.Command, args []string) error {
	cfg := config.Get()
	ctx := cmd.Context()
	if requirePolicy && requireBundle && syncTimeout > 0 && cmd.Flags().Changed("timeout") {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, syncTimeout)
		defer cancel()
	}

	if requirePolicy || requireBundle {
		audit.SuppressBackgroundSync()
	}
	if requirePolicy {
		timeout := cloudsync.DefaultFetchTimeout
		if cmd.Flags().Changed("timeout") {
			timeout = syncTimeout
		}
		st, key, fetchErr := cloudsync.RequirePolicy(ctx, cfg, timeout)
		var applied uint64
		if st.Applied != nil {
			applied = st.Applied.Revision
		}
		warning, err := requirePolicyOutcome(fetchErr, key, applied)
		if err != nil {
			ui.ErrorExitWithCode(err, requirePolicyExitCode(fetchErr, cfg.Config.Cloud.Enabled))
		}
		if warning != "" {
			ui.ShowWarning(warning)
		}
		if st.Applied != nil {
			ui.Successf("Cloud policy revision %d applies", st.Applied.Revision)
		}
	}
	if requireBundle {
		state, fetchErr := cloudsync.RequireBundle(ctx, cfg, syncTimeout)
		if err := reportBundle(state, fetchErr, true); err != nil {
			ui.ErrorExit(err)
		}
	}
	if requirePolicy || requireBundle {
		return nil
	}

	if !cfg.Config.Cloud.Enabled {
		ui.ErrorExit(usefulerror.NewUsefulError().
			WithCode(errcodes.Lifecycle).
			WithHumanError("Cloud sync is not enabled").
			WithHelp("Set 'cloud.enabled: true' in PMG config to enable cloud sync"))
	}

	// The policy fetch runs first, so a user or IT can force a fetch.
	res, runErr := cloudsync.Run(cmd.Context(), cfg, cloudsync.Plan{
		Policy:      cloudsync.StepForce,
		Bundle:      cloudsync.StepForce,
		Events:      cloudsync.StepForce,
		LockTimeout: manualSyncLockTimeout,
		Timeout:     syncTimeout,
	})
	if res == nil {
		ui.ErrorExit(syncFailureError(runErr, nil))
	}

	if res.PolicyRan && res.PolicyErr == nil {
		ui.Successf("Fetched the cloud policy: revision %d (%s)", res.Policy.Revision, res.Policy.Status)
	}
	if res.EventsRan && res.EventsErr == nil {
		ui.Successf("Synced %d events to SafeDep Cloud", res.Synced)
	}

	var bundleErr error
	if res.BundleRan {
		bundleErr = reportBundle(res.Bundle, res.BundleErr, false)
	}
	warning, err := syncOutcome(res, appliedPolicyRevision(cfg))
	if runErr != nil {
		err = syncFailureError(runErr, res.Key)
	}
	if warning != "" {
		ui.ShowWarning(warning)
	}
	if err != nil {
		if bundle, ok := usefulerror.AsUsefulError(bundleErr); ok {
			ui.ShowWarning(bundle.HumanError() + ". " + bundle.Help())
		}
		ui.ErrorExit(err)
	}
	if bundleErr != nil {
		ui.ErrorExit(bundleErr)
	}
	return nil
}

func reportBundle(state malysisbundle.State, fetchErr error, required bool) error {
	warning, err := bundleOutcome(state, fetchErr, required)
	if warning != "" {
		ui.ShowWarning(warning)
	} else if err == nil {
		ui.Successf("%s", cloudsync.DescribeBundle(state))
	}
	return err
}

func bundleOutcome(state malysisbundle.State, fetchErr error, required bool) (string, error) {
	// The Action script of v0.38.0 runs this check in each job with cloud on,
	// so disabled bundle sync must not fail the command. action/policy.sh
	// matches the text.
	if errors.Is(fetchErr, cloudsync.ErrBundleSyncDisabled) {
		return "SafeDep Threat Intel bundle sync is disabled, so PMG did not check the bundle. To use the bundle, set cloud.enabled and cloud.malysis_bundle to true.", nil
	}
	if errors.Is(fetchErr, malysisbundle.ErrNotEntitled) {
		if required {
			return "", usefulerror.NewUsefulError().WithCode(usefulerror.ErrMissingEntitlements).Wrap(fetchErr).
				WithHumanError("The tenant plan does not include the SafeDep Threat Intel bundle").
				WithHelp("Use a tenant plan that includes the bundle.")
		}
		return "The tenant plan does not include the SafeDep Threat Intel bundle.", nil
	}
	if fetchErr == nil && state.Readable {
		return "", nil
	}
	if errors.Is(fetchErr, malysisbundle.ErrUpgradeRequired) {
		return "", usefulerror.NewUsefulError().WithCode(errcodes.Lifecycle).Wrap(fetchErr).
			WithHumanError("SafeDep Cloud no longer serves this bundle format").WithHelp("Upgrade PMG and run 'pmg cloud sync' again.")
	}
	help := bundleFailureHelp(fetchErr, config.Get().MalysisBundleDir())
	if state.Readable && !required {
		return fmt.Sprintf("SafeDep Threat Intel bundle refresh failed (%v). %s. %s", fetchErr, cloudsync.DescribeBundle(state), help), nil
	}
	human := "PMG has no readable SafeDep Threat Intel bundle"
	if state.Readable {
		human = "SafeDep Threat Intel bundle refresh failed"
	}
	if fetchErr != nil {
		human = fmt.Sprintf("%s: %v", human, fetchErr)
	}
	return "", usefulerror.NewUsefulError().WithCode(errcodes.Lifecycle).Wrap(fetchErr).
		WithHumanError(human).WithHelp(help)
}

// bundleFailureHelp names the fix for the cause of a failed bundle sync. dir
// is the bundle directory.
func bundleFailureHelp(err error, dir string) string {
	switch {
	case errors.Is(err, audit.ErrSyncInProgress):
		return "Wait for the other bundle sync to finish, then run 'pmg cloud sync' again."
	case errors.Is(err, fs.ErrPermission):
		return fmt.Sprintf("Give your user read and write access to %s and its parent directory, then run 'pmg cloud sync' again.", dir)
	case errors.Is(err, syscall.ENOSPC):
		return fmt.Sprintf("Free disk space for %s, then run 'pmg cloud sync' again.", dir)
	case errors.Is(err, cloud.ErrIncompleteCredentials):
		return cloudauth.IncompleteCredentialsError(err).Help() + ", then run 'pmg cloud sync' again."
	case errors.Is(err, cloud.ErrMissingCredentials), isRejection(err):
		return cloudauth.CredentialHelp(cloudauth.KeyOriginUnknown) + ", then run 'pmg cloud sync' again."
	case errors.Is(err, cloud.ErrInvalidUserCloudFile):
		return cloudauth.UserCloudFileHelp() + ", then run 'pmg cloud sync' again."
	default:
		return "Check your connection to SafeDep Cloud, then run 'pmg --debug cloud sync' to see each step."
	}
}

// requirePolicyOutcome maps the result of cloudsync.RequirePolicy to the
// warning and the error of pmg cloud sync --require-policy. applied is the
// revision of the cloud policy that applies, or 0.
func requirePolicyOutcome(err error, key *cloudauth.KeyStatus, applied uint64) (string, error) {
	if err != nil {
		return "", requirePolicyError(err, key, applied)
	}
	return keyExpiryWarning(key, nil), nil
}

// requirePolicyExitCode returns the exit code for err, the error of
// cloudsync.RequirePolicy.
func requirePolicyExitCode(err error, cloudEnabled bool) int {
	if cloudEnabled && errors.Is(err, cloudsync.ErrPolicySyncDisabled) {
		return policyOffExitCode
	}
	return 1
}

// syncOutcome maps the result of a sync to its warning and its error. applied
// is the revision of the cloud policy that applies, or 0.
func syncOutcome(res *cloudsync.Result, applied uint64) (string, error) {
	warning := keyExpiryWarning(res.Key, res.Err())
	switch {
	case res.PolicyErr != nil:
		return warning, policyFetchFailureError(res.PolicyErr, applied, res.Key)
	case res.EventsErr != nil:
		return warning, syncFailureError(res.EventsErr, res.Key)
	default:
		return warning, nil
	}
}

// keyExpiryWarning warns about a key that expires within
// cloudauth.KeyExpiryWarning. key is the status of the credentials that the
// sync used, or nil when no step used them. It gives no warning when SafeDep
// Cloud rejected the key with err, because the error of the rejection then
// tells the user what to do.
func keyExpiryWarning(key *cloudauth.KeyStatus, err error) string {
	if key == nil || key.State != cloudauth.KeyStateExpiring || isRejection(err) {
		return ""
	}
	return fmt.Sprintf("The SafeDep Cloud API key expires on %s. Replace it before that date. %s.",
		key.ExpiryText(), cloudauth.CredentialHelp(key.Origin))
}

// expiredKeyRejected reports whether SafeDep Cloud rejected the credentials
// with err and the keychain records that the key expired. SafeDep Cloud
// rejects an expired key with a generic authentication error that does not
// give the date.
func expiredKeyRejected(err error, key *cloudauth.KeyStatus) bool {
	return key != nil && key.State == cloudauth.KeyStateExpired && isRejection(err)
}

// isRejection reports whether SafeDep Cloud rejected the credentials with err.
func isRejection(err error) bool {
	usefulErr, ok := usefulerror.AsUsefulError(err)
	return ok && isRejectionCode(usefulErr.Code())
}

func keyOrigin(key *cloudauth.KeyStatus) cloudauth.KeyOrigin {
	if key == nil {
		return cloudauth.KeyOriginUnknown
	}
	return key.Origin
}

// requirePolicyError maps the error of pmg cloud sync --require-policy to a
// user-facing error. applied is the revision of the cloud policy that
// applies, or 0.
func requirePolicyError(err error, key *cloudauth.KeyStatus, applied uint64) error {
	switch {
	case errors.Is(err, cloudsync.ErrPolicySyncDisabled):
		return usefulerror.NewUsefulError().
			Wrap(err).
			WithCode(errcodes.Lifecycle).
			WithHumanError("Cloud policy sync is disabled").
			WithHelp("Enable cloud.enabled and cloud.policy in the PMG config")
	case errors.Is(err, cloudsync.ErrPolicyRejected):
		human := "No cloud policy applies. pmg did not accept the policy that it fetched"
		if applied > 0 {
			human = fmt.Sprintf("pmg did not accept the cloud policy that it fetched. The last policy still applies (revision %d)", applied)
		}
		return usefulerror.NewUsefulError().
			Wrap(err).
			WithCode(errcodes.Lifecycle).
			WithHumanError(human).
			WithHelp("Run 'pmg setup doctor' to see why the cloud policy does not apply")
	case errors.Is(err, audit.ErrSyncInProgress), errors.Is(err, cloud.ErrMissingCredentials):
		return syncFailureError(err, key)
	default:
		return policyFetchFailureError(err, applied, key)
	}
}

// policyFetchFailureError maps a failed policy fetch to a user-facing error.
// pmg keeps the last policy that it applied. applied is the revision of that
// policy, or 0 when no policy applies. A credential or entitlement error keeps
// its own text, because the user must fix the login. Every other error says
// which policy still applies.
func policyFetchFailureError(err error, applied uint64, key *cloudauth.KeyStatus) error {
	usefulErr, ok := usefulerror.AsUsefulError(err)
	if ok && isCredentialCode(usefulErr.Code()) {
		return withCredentialGuidance(usefulErr, err, key)
	}

	code := errcodes.Network
	help := "Check your network connectivity and ensure SafeDep Cloud is reachable"
	if ok {
		code = usefulErr.Code()
		if !isNetworkCode(code) && usefulErr.Help() != "" {
			help = usefulErr.Help()
		}
	}
	human := "Cannot fetch the cloud policy from SafeDep Cloud. No cloud policy applies yet"
	if applied > 0 {
		human = fmt.Sprintf("Cannot fetch the cloud policy from SafeDep Cloud. The last policy still applies (revision %d)", applied)
	}
	return usefulerror.NewUsefulError().
		Wrap(err).
		WithCode(code).
		WithHumanError(human).
		WithHelp(help).
		WithAdditionalHelp("Run 'pmg setup doctor' to see the policy that pmg applies")
}

// isCredentialCode reports whether the user must fix the login or the key
// storage, so the error keeps its own text and help.
func isCredentialCode(code string) bool {
	switch code {
	case usefulerror.ErrMissingEntitlements, errcodes.InvalidUserCloudFile, errcodes.IncompleteCloudCredentials:
		return true
	}
	return isRejectionCode(code)
}

// isRejectionCode reports whether SafeDep Cloud rejected the credentials.
func isRejectionCode(code string) bool {
	return code == usefulerror.ErrAuthenticationFailed || code == usefulerror.ErrAuthorizationFailed
}

func isNetworkCode(code string) bool {
	switch code {
	case errcodes.Network, errcodes.Timeout, usefulerror.ErrNetworkError:
		return true
	}
	return false
}

// appliedPolicyRevision returns the revision of the cloud policy that pmg
// applies, or 0 when no policy applies.
func appliedPolicyRevision(cfg *config.RuntimeConfig) uint64 {
	st := cloudpolicy.Global().Status()
	if st == nil {
		st = cloudpolicy.Load(cfg, "")
	}
	if st.Applied == nil {
		return 0
	}
	return st.Applied.Revision
}

// syncFailureError maps a failed sync to a user-facing error. Errors
// the backend already classified (entitlements, quota — via gRPC status and
// usefulerror converters) pass through so the real cause is shown, except
// auth failures which get credential setup guidance; the network-flavored
// message is only a fallback for errors nothing can classify.
func syncFailureError(err error, key *cloudauth.KeyStatus) error {
	if errors.Is(err, audit.ErrSyncInProgress) {
		return usefulerror.NewUsefulError().
			WithCode(errcodes.Lifecycle).
			WithHumanError("Another cloud sync is already in progress").
			WithHelp("Wait for the in-progress sync to finish, then try again")
	}

	// One half of the credentials wraps cloud.ErrMissingCredentials too. A
	// login does not fix it, so it keeps its own help.
	if errors.Is(err, cloud.ErrIncompleteCredentials) {
		return cloudauth.IncompleteCredentialsError(err)
	}

	if errors.Is(err, cloud.ErrMissingCredentials) {
		return usefulerror.NewUsefulError().
			Wrap(err).
			WithCode(errcodes.CloudCredentialsNotFound).
			WithHumanError("SafeDep Cloud credentials are not configured").
			WithHelp("Run 'pmg cloud login' to store credentials, or set the SAFEDEP_API_KEY and SAFEDEP_TENANT_ID environment variables")
	}

	if usefulErr, ok := usefulerror.AsUsefulError(err); ok {
		return withCredentialGuidance(usefulErr, err, key)
	}

	return usefulerror.NewUsefulError().
		Wrap(err).
		WithCode(errcodes.Network).
		WithHumanError("Failed to sync events to SafeDep Cloud").
		WithHelp("Check your network connectivity and ensure SafeDep Cloud is reachable").
		WithAdditionalHelp("Override the cloud endpoint with SAFEDEP_CLOUD_DATA_ADDR if needed")
}

// withCredentialGuidance rebrands generic auth failures (invalid API key,
// wrong tenant, gateway 401/403) with how to fix the credentials in pmg, for
// the origin of key. It gives the date when the keychain records that the key
// expired. Richer classifications like missing entitlements keep their own
// code and help.
func withCredentialGuidance(usefulErr usefulerror.UsefulError, err error, key *cloudauth.KeyStatus) error {
	code := usefulErr.Code()
	if !isRejectionCode(code) {
		return usefulErr
	}

	human := "SafeDep Cloud rejected your credentials"
	if expiredKeyRejected(err, key) {
		human = fmt.Sprintf("SafeDep Cloud rejected the API key. The API key expired on %s", key.ExpiryText())
	}
	return usefulerror.NewUsefulError().
		Wrap(err).
		WithCode(code).
		WithHumanError(human).
		WithHelp(cloudauth.CredentialHelp(keyOrigin(key))).
		WithAdditionalHelp(usefulErr.AdditionalHelp())
}
