// Package cloudsync coordinates policy, event, check-in and Malysis bundle
// sync for the CLI, background child and proxy daemon.
package cloudsync

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/configsync"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/cloudpolicy"
)

// Step says when a step of a sync runs.
type Step int

const (
	// StepOff skips the step.
	StepOff Step = iota

	// StepDue runs the step when its switch is on and its pacing passed. The
	// sync checks the pacing again under the lock.
	StepDue

	// StepForce runs the step when its switch is on, with no pacing.
	StepForce

	// stepRequireBundle repairs a cold CI cache even during the automatic cooldown.
	stepRequireBundle
)

// Plan says which steps a sync runs.
type Plan struct {
	// Policy is the policy fetch. Its switch is cloud.policy.
	Policy Step

	// Events is the event drain. Its switch is cloud.auto_sync.enabled for
	// StepDue. StepForce drains also with auto_sync off, as `pmg cloud sync`
	// does.
	Events Step

	Bundle Step
	// BundleTimeout, when positive, overrides Timeout for the bundle download.
	BundleTimeout time.Duration
	// BundleStore lets the daemon sync the same reader it keeps between ticks.
	BundleStore *malysisbundle.Store

	// LockTimeout bounds the wait for each cross-process lock. Zero tries once.
	LockTimeout time.Duration

	// Timeout bounds the steps after the lock.
	Timeout time.Duration

	// AfterPolicy runs after the policy step and before the check-in. The
	// proxy daemon reloads the cache there, so the check-in never reports a
	// revision that the daemon does not yet enforce.
	AfterPolicy func()
}

// Result is what a sync did.
type Result struct {
	// PolicyRan is true when the policy fetch ran. Policy is its result and
	// PolicyErr its error.
	PolicyRan bool
	Policy    *configsync.FetchResult
	PolicyErr error

	// EventsRan is true when the event drain ran. Synced counts the events
	// and EventsErr is its error.
	EventsRan bool
	Synced    int
	EventsErr error

	BundleRan bool
	Bundle    malysisbundle.State
	BundleErr error

	// CheckInErr is the error of the check-in, or the error that kept pmg
	// from sending it.
	CheckInErr error

	// Key is the status of the credentials that the steps used. It is nil
	// when no step ran.
	Key *cloudauth.KeyStatus
}

// steps are the cloud calls of a sync. A test replaces them.
type steps struct {
	resolveCredentials func() (*cloud.Credentials, func() error, error)
	fetchBundle        func(context.Context, *malysisbundle.Store, *cloud.Credentials) (malysisbundle.SyncResult, error)
	fetchPolicy        func(ctx context.Context, cfg *config.RuntimeConfig, creds *cloud.Credentials) (*configsync.FetchResult, error)
	newEventClient     func(cfg *config.RuntimeConfig, creds *cloud.Credentials) (eventClient, error)
}

type eventClient interface {
	Sync(ctx context.Context) (int, error)
	CheckIn(ctx context.Context, opts ...endpointsync.CheckInOption) error
	Close() error
}

var defaultSteps = steps{
	resolveCredentials: cloudauth.ResolveCredentials,
	fetchPolicy:        cloudpolicy.Fetch,
	fetchBundle:        fetchBundle,
	newEventClient: func(cfg *config.RuntimeConfig, creds *cloud.Credentials) (eventClient, error) {
		return audit.NewSyncClientBundleWithCredentials(cfg, creds)
	},
}

// Run downloads a due bundle under its own lock. The other steps share
// cloud-sync.lock and run in this order.
//  1. The policy fetch, when cloud.policy applies. It runs also when
//     cloud.auto_sync.enabled is false.
//  2. The event drain.
//  3. The check-in with the cloud policy state, when step 1 or step 2
//     succeeded, with the rate limit of cloud-checkin.lastrun.
//
// It returns audit.ErrSyncInProgress when another process holds the lock,
// and an error when pmg cannot reach the cloud at all. A mixed sync can
// return a bundle result alongside an error from the policy/event lock.
func Run(ctx context.Context, cfg *config.RuntimeConfig, plan Plan) (*Result, error) {
	return defaultSteps.run(ctx, cfg, plan)
}

// The fetch runs before the first install of a CI job. An unreachable cloud
// must not hold the job for long.
const (
	fetchLockWait = 5 * time.Second

	// DefaultFetchTimeout caps the fetch of RequirePolicy when the caller
	// sets no timeout.
	DefaultFetchTimeout = 10 * time.Second
)

// RequirePolicy is for a CI job that must not install without a current cloud
// policy. It fetches the policy when no cloud policy applies, or when the
// fetch of the policy that applies is due. The fetch runs for at most
// timeout, after a wait of at most 5 seconds for the sync lock. It returns the
// status after the fetch. It returns ErrPolicySyncDisabled with cloud or
// cloud.policy off. A failed fetch is an error also when the last policy
// still applies. The error wraps ErrNoPolicy when no cloud policy applies.
// The key status is that of the credentials of the fetch, or nil when no
// fetch ran.
func RequirePolicy(ctx context.Context, cfg *config.RuntimeConfig, timeout time.Duration) (*cloudpolicy.Status, *cloudauth.KeyStatus, error) {
	policy := cloudpolicy.Global()
	if !cfg.CloudPolicyEnabled() {
		return policy.Peek(cfg), nil, ErrPolicySyncDisabled
	}

	key, fetchErr := defaultSteps.fetchIfNeeded(ctx, cfg, policy.Status(), timeout)
	st := policy.Peek(cfg)
	return st, key, checkPolicy(fetchErr, st)
}

func (s steps) fetchIfNeeded(ctx context.Context, cfg *config.RuntimeConfig, st *cloudpolicy.Status, timeout time.Duration) (*cloudauth.KeyStatus, error) {
	if !cfg.CloudPolicyEnabled() {
		return nil, nil
	}
	if st != nil && st.Applied != nil && !audit.PolicyFetchDue(cfg) {
		return nil, nil
	}

	res, err := s.run(ctx, cfg, Plan{Policy: StepForce, LockTimeout: fetchLockWait, Timeout: timeout})
	if err != nil {
		return nil, err
	}
	return res.Key, res.PolicyErr
}

func (s steps) run(ctx context.Context, cfg *config.RuntimeConfig, plan Plan) (*Result, error) {
	if !cfg.Config.Cloud.Enabled {
		return &Result{}, nil
	}

	if !cfg.MalysisBundleSyncEnabled() || plan.Bundle == StepOff {
		plan.Bundle = StepOff
		return s.runLocked(ctx, cfg, plan, cfg.CloudSyncLockPath())
	}

	bundlePlan := Plan{Bundle: plan.Bundle, BundleStore: plan.BundleStore, Timeout: plan.Timeout, LockTimeout: plan.LockTimeout}
	if plan.BundleTimeout > 0 {
		bundlePlan.Timeout = plan.BundleTimeout
	}
	if plan.Events == StepOff && plan.Policy == StepOff {
		return s.runLocked(ctx, cfg, bundlePlan, cfg.MalysisBundleLockPath())
	}

	// Manual sync and the detached child request both. A slow object download
	// must leave the policy/event lock available to other processes.
	var bundle *Result
	var bundleErr error
	var downloads sync.WaitGroup
	downloads.Go(func() {
		bundle, bundleErr = s.runLocked(ctx, cfg, bundlePlan, cfg.MalysisBundleLockPath())
	})
	plan.Bundle = StepOff
	res, err := s.runLocked(ctx, cfg, plan, cfg.CloudSyncLockPath())
	downloads.Wait()
	if res == nil {
		res = &Result{}
	}
	if bundleErr != nil {
		res.BundleRan = true
		state, readErr := BundleState(cfg)
		res.Bundle, res.BundleErr = state, errors.Join(bundleErr, readErr)
	} else {
		res.BundleRan, res.Bundle, res.BundleErr = bundle.BundleRan, bundle.Bundle, bundle.BundleErr
		if res.Key == nil {
			res.Key = bundle.Key
		}
	}
	return res, err
}

// A plan under one lock contains either a bundle or the policy/event steps.
func (s steps) runLocked(ctx context.Context, cfg *config.RuntimeConfig, plan Plan, lockPath string) (*Result, error) {
	lock := audit.NewSyncLock(lockPath)
	var locked bool
	var err error
	if plan.LockTimeout > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lockCtx, cancel := context.WithTimeout(ctx, plan.LockTimeout)
		defer cancel()
		locked, err = lock.TryLockContext(lockCtx, 250*time.Millisecond)
		// flock reports the end of the wait as the error of the context.
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.Join(audit.ErrSyncInProgress, err)
		}
	} else {
		locked, err = lock.TryLock()
	}
	if err != nil {
		return nil, fmt.Errorf("acquire cloud sync lock: %w", err)
	}
	if !locked {
		return nil, audit.ErrSyncInProgress
	}
	defer func() {
		if err := lock.Unlock(); err != nil {
			log.Warnf("failed to release cloud sync lock: %v", err)
		}
	}()

	// The pacing is checked again under the lock, so two processes that
	// both saw a due step do not both run it.
	runPolicy := cfg.CloudPolicyEnabled() &&
		(plan.Policy == StepForce || (plan.Policy == StepDue && audit.PolicyFetchDue(cfg)))
	runEvents := plan.Events == StepForce || (plan.Events == StepDue && audit.EventSyncDue(cfg))
	runBundle := cfg.MalysisBundleSyncEnabled() && (plan.Bundle == StepForce || (plan.Bundle == StepDue && audit.BundleFetchDue(cfg)))
	if plan.Bundle == stepRequireBundle && cfg.MalysisBundleSyncEnabled() {
		state, err := BundleState(cfg)
		if err != nil {
			return nil, err
		}
		runBundle = !bundleCurrent(cfg, state)
	}
	if !runPolicy && !runEvents && !runBundle {
		log.Debugf("cloud sync: no step is due")
		return &Result{}, nil
	}

	creds, closeResolver, err := s.resolveCredentials()
	if err != nil {
		if runBundle {
			recordBundleAttempt(cfg, err)
		}
		if runEvents {
			recordEventAttempt(cfg)
		}
		if runPolicy {
			recordPolicyAttempt(cfg)
		}
		return nil, err
	}
	defer func() {
		if err := closeResolver(); err != nil {
			log.Warnf("failed to close keychain resolver: %v", err)
		}
	}()

	runCtx := ctx
	if plan.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, plan.Timeout)
		defer cancel()
	}

	key := cloudauth.StatusOf(creds, time.Now())
	res := &Result{Key: &key}
	if runBundle {
		res.BundleRan = true
		res.Bundle, res.BundleErr = s.syncBundle(runCtx, cfg, creds, plan.BundleStore)
		if ctx.Err() != context.Canceled {
			recordBundleAttempt(cfg, res.BundleErr)
		}
		return res, nil
	}
	if runPolicy {
		res.PolicyRan = true
		res.Policy, res.PolicyErr = s.fetchPolicy(runCtx, cfg, creds)
	}
	if plan.AfterPolicy != nil {
		plan.AfterPolicy()
	}

	s.syncEventsAndCheckIn(runCtx, cfg, creds, runEvents, res)
	return res, nil
}

func (s steps) syncEventsAndCheckIn(ctx context.Context, cfg *config.RuntimeConfig, creds *cloud.Credentials, runEvents bool, res *Result) {
	client, err := s.newEventClient(cfg, creds)
	if err != nil {
		err = fmt.Errorf("init cloud sync client: %w", err)
		log.Warnf("cloud sync: %v", err)
		if runEvents {
			recordEventAttempt(cfg)
			res.EventsRan = true
			res.EventsErr = err
		}
		res.CheckInErr = err
		return
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Warnf("failed to close cloud sync client: %v", err)
		}
	}()

	if runEvents {
		res.EventsRan = true
		res.Synced, res.EventsErr = client.Sync(ctx)
		// Record the attempt on every outcome, so a stuck endpoint does not
		// make the next invocation retry at once.
		recordEventAttempt(cfg)
	}

	policyOK := res.PolicyRan && res.PolicyErr == nil
	eventsOK := res.EventsRan && res.EventsErr == nil
	if policyOK || eventsOK {
		res.CheckInErr = client.CheckIn(ctx, checkInOptions(cfg, creds)...)
		if res.CheckInErr != nil {
			log.Warnf("cloud check-in failed: %v", res.CheckInErr)
		}
	}
}

// checkInOptions adds the cloud policy state of pmg and the reported labels
// to the check-in.
func checkInOptions(cfg *config.RuntimeConfig, creds *cloud.Credentials) []endpointsync.CheckInOption {
	labels := endpointsync.WithLabels(endpointsync.ReportedLabels())

	// A tenant of "" skips the tenant check of the cache, so the check-in
	// could report the policy of another tenant. Report no policy state.
	tenant, err := creds.GetTenantDomain()
	if err != nil {
		log.Warnf("cloud sync: the login has no tenant, so the check-in reports no policy state: %v", err)
		return []endpointsync.CheckInOption{labels}
	}
	return []endpointsync.CheckInOption{
		endpointsync.WithToolPolicy(cloudpolicy.CheckInState(cfg, tenant)),
		labels,
	}
}

func recordEventAttempt(cfg *config.RuntimeConfig) {
	if err := audit.WriteLastSyncAttempt(cfg.CloudSyncLastRunPath()); err != nil {
		log.Warnf("failed to update cloud sync lastrun: %v", err)
	}
}

func recordPolicyAttempt(cfg *config.RuntimeConfig) {
	if err := audit.WriteLastSyncAttempt(cfg.CloudPolicyLastRunPath()); err != nil {
		log.Warnf("failed to update cloud policy lastrun: %v", err)
	}
}

// Err returns the first error of the steps that ran, so `pmg cloud sync` can
// report it.
func (r *Result) Err() error {
	return errors.Join(r.PolicyErr, r.EventsErr, r.BundleErr)
}
