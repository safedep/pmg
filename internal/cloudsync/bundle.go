package cloudsync

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"buf.build/gen/go/safedep/api/grpc/go/safedep/services/malysis/v1/malysisv1grpc"
	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
)

const DefaultBundleTimeout = 15 * time.Minute

func OpenBundleStore(cfg *config.RuntimeConfig, opts ...malysisbundle.StoreOption) (*malysisbundle.Store, error) {
	if cfg.StateDir() == "" {
		return nil, errors.New("missing PMG state directory for the SafeDep Threat Intel bundle")
	}
	return malysisbundle.NewStore(cfg.MalysisBundleDir(), opts...)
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

// The modification time paces background attempts, including failures. A strict
// sync may reuse a recent successful check. It must retry a failed check so a
// retained older reader cannot hide a required upgrade.
func recordBundleAttempt(cfg *config.RuntimeConfig, fetchErr error) {
	status := "failed"
	switch {
	case fetchErr == nil:
		status = "ok"
	case errors.Is(fetchErr, malysisbundle.ErrNotEntitled), errors.Is(fetchErr, malysisbundle.ErrUpgradeRequired):
		status = "unavailable"
	}
	if err := os.WriteFile(cfg.MalysisBundleLastRunPath(), []byte(status), 0o600); err != nil {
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
		return malysisbundle.State{}, nil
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
	return state, errors.Join(err, readErr)
}

func bundleCurrent(cfg *config.RuntimeConfig, state malysisbundle.State) bool {
	if !state.Readable || audit.BundleFetchDue(cfg) {
		return false
	}
	last, err := os.ReadFile(cfg.MalysisBundleLastRunPath())
	return err == nil && string(last) == "ok"
}

func DescribeBundle(state malysisbundle.State) string {
	if !state.Readable {
		return "No readable SafeDep Threat Intel bundle"
	}
	return fmt.Sprintf("SafeDep Threat Intel bundle revision %d, generated at %s", state.Revision, state.GeneratedAt.UTC().Format(time.RFC3339))
}
