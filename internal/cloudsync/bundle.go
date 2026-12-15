package cloudsync

import (
	"context"
	"errors"
	"fmt"
	"time"

	"buf.build/gen/go/safedep/api/grpc/go/safedep/services/malysis/v1/malysisv1grpc"
	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudpolicy"
)

var ErrBundleSyncDisabled = errors.New("SafeDep Threat Intel bundle sync is disabled")

const DefaultBundleTimeout = 15 * time.Minute

// BundleStaleAfter is the age of the bundle after which PMG reports it as
// stale. SafeDep Cloud exports a new bundle every hour, and new verdicts
// arrive every day.
const BundleStaleAfter = cloudpolicy.StaleAfter

func OpenBundleStore(cfg *config.RuntimeConfig, opts ...malysisbundle.StoreOption) (*malysisbundle.Store, error) {
	if cfg.StateDir() == "" {
		return nil, errors.New("missing PMG state directory for the SafeDep Threat Intel bundle")
	}
	return malysisbundle.NewStore(cfg.MalysisBundleDir(), opts...)
}

// OpenLocalBundle opens the optional reader for one proxy session.
func OpenLocalBundle(cfg *config.RuntimeConfig, opts ...malysisbundle.StoreOption) *malysisbundle.Store {
	if !cfg.Config.Cloud.MalysisBundle {
		return nil
	}
	store, err := OpenBundleStore(cfg, opts...)
	if err != nil {
		log.Warnf("Cannot open the SafeDep Threat Intel bundle: %v", err)
	}
	return store
}

func CloseLocalBundle(store *malysisbundle.Store) {
	if store != nil {
		if err := store.Close(); err != nil {
			log.Warnf("Cannot close the SafeDep Threat Intel bundle: %v", err)
		}
	}
}

// BundleState reads the current local publication without contacting SafeDep Cloud.
func BundleState(cfg *config.RuntimeConfig) (malysisbundle.State, error) {
	store, err := OpenBundleStore(cfg)
	if err != nil {
		return malysisbundle.State{}, err
	}
	return store.State(), store.Close()
}

func fetchBundle(ctx context.Context, store *malysisbundle.Store, creds *cloud.Credentials) (res malysisbundle.SyncResult, err error) {
	client, err := cloud.NewDataPlaneClient("pmg-malysis-query", creds)
	if err != nil {
		return res, err
	}
	defer func() { err = errors.Join(err, client.Close()) }()
	return store.Sync(ctx, malysisv1grpc.NewMalwareAnalysisServiceClient(client.Connection()))
}

func (s steps) syncBundle(ctx context.Context, cfg *config.RuntimeConfig, creds *cloud.Credentials, store *malysisbundle.Store) (state malysisbundle.State, err error) {
	if store == nil {
		store, err = OpenBundleStore(cfg)
		if err != nil {
			return state, err
		}
		defer func() { err = errors.Join(err, store.Close()) }()
	}
	_, err = s.fetchBundle(ctx, store, creds)
	return store.State(), err
}

func recordBundleAttempt(cfg *config.RuntimeConfig, fetchErr error) {
	status := audit.BundleAttemptFailed
	switch {
	case fetchErr == nil:
		status = audit.BundleAttemptOK
	case errors.Is(fetchErr, malysisbundle.ErrNotEntitled), errors.Is(fetchErr, malysisbundle.ErrUpgradeRequired):
		status = audit.BundleAttemptUnavailable
	}
	if err := audit.WriteBundleAttempt(cfg.MalysisBundleLastRunPath(), status); err != nil {
		log.Warnf("Cannot record the SafeDep Threat Intel bundle sync attempt: %v", err)
	}
}

// RequireBundle reads a fresh local publication directly. A missing or unusable
// file always gets a repair attempt, even after a recent background sync.
func RequireBundle(ctx context.Context, cfg *config.RuntimeConfig, timeout time.Duration) (malysisbundle.State, error) {
	return defaultSteps.requireBundle(ctx, cfg, timeout)
}

func (s steps) requireBundle(ctx context.Context, cfg *config.RuntimeConfig, timeout time.Duration) (malysisbundle.State, error) {
	if !cfg.MalysisBundleSyncEnabled() {
		return malysisbundle.State{}, ErrBundleSyncDisabled
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	state, err := BundleState(cfg)
	if err != nil {
		return state, err
	}
	if bundleCurrent(cfg, state) {
		return state, nil
	}
	lockWait := fetchLockWait
	if !state.Readable {
		lockWait = timeout
		if lockWait <= 0 {
			lockWait = DefaultBundleTimeout
		}
	}
	res, err := s.run(ctx, cfg, Plan{Bundle: stepRequireBundle, LockTimeout: lockWait})
	if err == nil && res.BundleRan {
		return res.Bundle, res.BundleErr
	}
	// Another process may have published while this command waited for the lock.
	state, readErr := BundleState(cfg)
	if err == nil && readErr == nil && !bundleCurrent(cfg, state) {
		return state, errors.New("required bundle refresh did not run")
	}
	return state, errors.Join(err, readErr)
}

func bundleCurrent(cfg *config.RuntimeConfig, state malysisbundle.State) bool {
	return state.Readable && audit.BundleFetchSucceededRecently(cfg)
}

func DescribeBundle(state malysisbundle.State) string {
	if !state.Readable {
		return "No readable SafeDep Threat Intel bundle"
	}
	return fmt.Sprintf("SafeDep Threat Intel bundle revision %d, generated at %s", state.Revision, state.GeneratedAt.UTC().Format(time.RFC3339))
}
