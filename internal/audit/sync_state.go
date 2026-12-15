package audit

import (
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/safedep/pmg/config"
)

// NewSyncLock returns an unlocked file lock at the given path. The same path
// must be used by manual `pmg cloud sync` and the auto-sync background child
// so they serialize against each other.
func NewSyncLock(path string) *flock.Flock {
	return flock.New(path)
}

// ReadLastSyncAttempt returns the timestamp of the most recent sync attempt
// (success or failure). A missing or unparseable file resolves to the zero
// time so callers can treat "never attempted" as "infinitely old".
func ReadLastSyncAttempt(path string) time.Time {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}
	}

	secs, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return time.Time{}
	}

	return time.Unix(secs, 0)
}

// WriteLastSyncAttempt records the current time as the latest sync attempt.
// Both the success and failure code paths must call this so a failing cloud
// endpoint does not trigger an attempt on every PMG invocation.
func WriteLastSyncAttempt(path string) error {
	contents := []byte(strconv.FormatInt(time.Now().Unix(), 10))
	return os.WriteFile(path, contents, 0o600)
}

// SyncCooldownElapsed reports whether enough time has passed since the last
// recorded sync attempt to allow a new one.
func SyncCooldownElapsed(path string, minInterval time.Duration) bool {
	last := ReadLastSyncAttempt(path)
	if last.IsZero() {
		return true
	}
	return attemptAge(last) >= minInterval
}

// attemptAge returns the time since a recorded attempt. An attempt in the
// future means that the clock moved back after the write. It counts as
// infinitely old, so the next run tries again.
func attemptAge(at time.Time) time.Duration {
	age := time.Since(at)
	if age < 0 {
		return math.MaxInt64
	}
	return age
}

// BundleAttemptStatus is the on-disk value in malysis-bundle.lastrun.
type BundleAttemptStatus string

const (
	BundleAttemptOK          BundleAttemptStatus = "ok"
	BundleAttemptFailed      BundleAttemptStatus = "failed"
	BundleAttemptUnavailable BundleAttemptStatus = "unavailable"

	bundleRetryInterval = 5 * time.Minute
)

func WriteBundleAttempt(path string, status BundleAttemptStatus) error {
	return os.WriteFile(path, []byte(status), 0o600)
}

// ReadBundleAttempt returns the status and the time of the last bundle sync
// attempt.
func ReadBundleAttempt(path string) (BundleAttemptStatus, time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", time.Time{}, err
	}
	status, err := readBundleAttempt(path)
	return status, info.ModTime(), err
}

func readBundleAttempt(path string) (BundleAttemptStatus, error) {
	data, err := os.ReadFile(path)
	return BundleAttemptStatus(data), err
}

func BundleFetchDue(cfg *config.RuntimeConfig) bool {
	if !cfg.MalysisBundleSyncEnabled() {
		return false
	}
	path := cfg.MalysisBundleLastRunPath()
	info, err := os.Stat(path)
	if err != nil {
		return true
	}
	age := attemptAge(info.ModTime())
	if age < bundleRetryInterval {
		return false
	}
	if age >= cfg.MalysisBundleRefreshInterval() {
		return true
	}
	status, err := readBundleAttempt(path)
	return err != nil || (status != BundleAttemptOK && status != BundleAttemptUnavailable)
}

// A strict sync can reuse the local bundle only after a recent successful check.
func BundleFetchSucceededRecently(cfg *config.RuntimeConfig) bool {
	path := cfg.MalysisBundleLastRunPath()
	info, err := os.Stat(path)
	if err != nil || attemptAge(info.ModTime()) >= cfg.MalysisBundleRefreshInterval() {
		return false
	}
	status, err := readBundleAttempt(path)
	return err == nil && status == BundleAttemptOK
}
