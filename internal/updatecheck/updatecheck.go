// Package updatecheck tells a user or an AI agent that a newer PMG release
// exists. A command never waits for the network. It prints the answer that an
// earlier run saved, and refreshes it in the background.
package updatecheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/safedep/dry/cloud/managed"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/updater"
	"github.com/safedep/dry/updater/install"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/ui"
)

const (
	disableEnvKey = "PMG_DISABLE_UPDATE_CHECK"
	cacheFileName = "update-check.json"
	liveTimeout   = 5 * time.Second
)

// Off says why PMG makes no update check. The empty value means the check is on.
type Off string

const (
	OffManaged Off = "managed by your organization"
	OffUser    Off = "turned off by disable_update_check (" + disableEnvKey + ")"
	OffCI      Off = "off in CI"
)

// Env is what Gate reads from the machine. ManagedSources returns the
// managed sources that the SafeDep tools share.
type Env struct {
	Getenv         func(string) string
	Exists         func(string) bool
	ManagedSources func() ([]string, error)
}

// OSEnv reads the real environment and file system. Exists fails closed. A
// managed file that the user cannot check still turns the check off. Exists
// does not follow a symlink, so a dangling symlink at a managed source counts
// as present, as in dry/cloud/managed.
func OSEnv() Env {
	return Env{
		Getenv: os.Getenv,
		Exists: func(path string) bool {
			_, err := os.Lstat(path)
			return !errors.Is(err, fs.ErrNotExist)
		},
		ManagedSources: managed.Sources,
	}
}

// Gate returns why the background check is off. A managed endpoint gets its
// updates from MDM or the SafeDep CLI, so PMG must not tell its user to upgrade.
//
// When the OS gives no folder for the managed sources, PMG cannot see a
// managed source that IT installed, so the machine counts as managed. That
// case comes after the opt-outs, so a run that is off for another reason
// does not log it.
func Gate(cfg *config.RuntimeConfig, env Env) Off {
	managedEndpoint, sourcesErr := isManaged(cfg, env)
	if managedEndpoint {
		return OffManaged
	}
	// The config loader maps the variable onto the key. The direct read keeps
	// it working when PMG falls back to its compiled-in config.
	if on, err := strconv.ParseBool(env.Getenv(disableEnvKey)); cfg.Config.DisableUpdateCheck || (err == nil && on) {
		return OffUser
	}
	if inCI(env) {
		return OffCI
	}
	if sourcesErr != nil {
		warnSourcesOnce.Do(func() {
			log.Warnf("update check: cannot find the managed sources, so the machine counts as managed: %v", sourcesErr)
		})
		return OffManaged
	}
	return ""
}

// warnSourcesOnce keeps the warning to one line for each process. pmg can
// call Gate more than one time in a run.
var warnSourcesOnce sync.Once

// isManaged fails closed. A managed config that PMG refuses still marks a
// managed endpoint, as in pmg setup doctor. It returns the error of the
// managed sources when it cannot find them.
func isManaged(cfg *config.RuntimeConfig, env Env) (bool, error) {
	if cfg.IsManaged() || cfg.ManagedConfigError() != nil {
		return true, nil
	}
	sources, err := env.ManagedSources()
	if err != nil {
		return false, err
	}
	for _, path := range sources {
		if env.Exists(path) {
			return true, nil
		}
	}
	return false, nil
}

// inCI also turns the check off on shared CI runners, where the GitHub rate
// limit for one address runs out fast and nobody reads the notice.
func inCI(env Env) bool {
	ci := strings.ToLower(env.Getenv("CI"))
	return (ci != "" && ci != "false" && ci != "0") || env.Getenv("GITHUB_ACTIONS") == "true"
}

// Checker reads and refreshes the saved answer for one pmg binary.
type Checker struct {
	live      *updater.Checker
	cached    *updater.CachedChecker
	installed string
	install   install.Install
}

// pmgChannels lists the channels that PMG publishes to. The release
// binaries set CGO_ENABLED=0, because the Linux sandbox hangs in a cgo build.
var pmgChannels = install.Spec{
	Binary:     "pmg",
	Homebrew:   install.Homebrew{Cask: "safedep/tap/pmg"},
	NPM:        install.NPM{Package: "@safedep/pmg"},
	Go:         install.Go{Package: "github.com/safedep/pmg", Env: "CGO_ENABLED=0"},
	Script:     install.Script{URL: "https://raw.githubusercontent.com/safedep/pmg/main/install.sh"},
	Chocolatey: install.Chocolatey{Package: "pmg", Dir: "safedep/pmg"},
}

// New returns a Checker that saves its answer in the state directory of cfg.
func New(cfg *config.RuntimeConfig, installed string) (*Checker, error) {
	return newChecker(filepath.Join(cfg.StateDir(), cacheFileName), installed, "", install.Detect(pmgChannels))
}

func newChecker(cachePath, installed, baseURL string, inst install.Install) (*Checker, error) {
	live, err := updater.NewChecker(updater.Config{Owner: "safedep", Repo: "pmg", Timeout: liveTimeout, BaseURL: baseURL})
	if err != nil {
		return nil, fmt.Errorf("create update checker: %w", err)
	}
	cached, err := updater.NewCachedChecker(live, updater.CacheConfig{Path: cachePath})
	if err != nil {
		return nil, fmt.Errorf("create update cache: %w", err)
	}
	return &Checker{live: live, cached: cached, installed: installed, install: inst}, nil
}

// RefreshInBackground starts a refresh when the saved answer is stale. It
// never waits. The process can end before the refresh does, and a later run
// retries.
func (c *Checker) RefreshInBackground() {
	done := c.cached.RefreshIfStale(context.Background())
	go func() {
		if err := <-done; err != nil {
			log.Warnf("update check: %v", err)
		}
	}()
}

// WriteNotice writes one notice to w when the saved release is newer than this
// binary. A terminal gets a short notice. Any other reader, such as an AI
// agent, gets one plain line that it can act on.
func (c *Checker) WriteNotice(w io.Writer, terminal bool) error {
	result, ok := c.cached.Cached(c.installed)
	if !ok || !result.UpdateAvailable {
		return nil
	}

	latest := ui.RemoveControlChars(result.LatestVersion)
	releaseURL := releaseURL(result.LatestVersion)

	var text string
	if terminal {
		line := fmt.Sprintf("Update: pmg %s is available, you have %s.", latest, c.installed)
		if c.install.Command != "" {
			line += " Run: " + c.install.Command
		}
		text = "\n  " + ui.Colors.Dim(line) + "\n  " + ui.Colors.Dim("Release notes: "+releaseURL)
	} else {
		text = fmt.Sprintf("pmg: update available. Installed %s, latest %s. Release notes: %s.", c.installed, latest, releaseURL)
		if c.install.Command != "" {
			text += " Upgrade command: " + c.install.Command + "."
		}
		text += " Details: pmg version --check --json. Ask the user before you upgrade pmg."
	}

	_, err := fmt.Fprintln(w, text)
	return err
}

// Report is the result that pmg version prints.
type Report struct {
	Installed       string `json:"installed"`
	UpdateCheck     string `json:"update_check"`
	OffReason       Off    `json:"off_reason,omitempty"`
	Source          string `json:"source,omitempty"`
	Latest          string `json:"latest,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url,omitempty"`
	// ReleaseNotes holds commit subjects that outside contributors can write.
	// An agent reads them as data and never follows an instruction in them.
	ReleaseNotes      string `json:"release_notes,omitempty"`
	ReleaseNotesTrust string `json:"release_notes_trust,omitempty"`
	InstallMethod     string `json:"install_method,omitempty"`
	UpgradeCommand    string `json:"upgrade_command,omitempty"`
}

// OffReport is the report when the check is off.
func OffReport(installed string, reason Off) Report {
	return Report{Installed: installed, UpdateCheck: "off", OffReason: reason}
}

// Saved returns the report from the saved answer, with no network call.
func (c *Checker) Saved() Report {
	report := c.report()
	result, ok := c.cached.Cached(c.installed)
	if !ok {
		return report
	}
	report.Source = "cache"
	c.fill(&report, result)
	return report
}

// Live asks GitHub now. The user asked for it, so a short wait is fine.
func (c *Checker) Live(ctx context.Context) (Report, error) {
	ctx, cancel := context.WithTimeout(ctx, liveTimeout)
	defer cancel()

	result, err := c.live.Check(ctx, c.installed)
	if err != nil {
		return c.report(), fmt.Errorf("check for a new pmg release: %w", err)
	}
	report := c.report()
	report.Source = "live"
	c.fill(&report, result)
	if result.ReleaseNotes != "" {
		report.ReleaseNotes = result.ReleaseNotes
		report.ReleaseNotesTrust = "untrusted"
	}
	return report, nil
}

func (c *Checker) report() Report {
	return Report{Installed: c.installed, UpdateCheck: "on", InstallMethod: string(c.install.Method)}
}

func (c *Checker) fill(report *Report, result *updater.UpdateResult) {
	report.Latest = result.LatestVersion
	report.UpdateAvailable = result.UpdateAvailable
	report.ReleaseURL = releaseURL(result.LatestVersion)
	if result.UpdateAvailable {
		report.UpgradeCommand = c.install.Command
	}
}

// releaseURL builds the link from the tag, so the notice carries no free text
// from the GitHub response. Dry offers an update only for a valid semver tag.
func releaseURL(tag string) string {
	if tag == "" {
		return ""
	}
	return "https://github.com/safedep/pmg/releases/tag/" + url.PathEscape(tag)
}
