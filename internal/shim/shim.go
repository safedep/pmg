package shim

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/alias"
	"github.com/safedep/pmg/internal/fsutil"
	"github.com/safedep/pmg/internal/platform"
)

const (
	shimMarker       = "PMG shims"
	shimScriptMarker = "# PMG shim - do not edit, managed by pmg setup"
	// legacyUserDirName is the pre-XDG per-user PMG directory in $HOME.
	legacyUserDirName = ".pmg"
	// shimPMGBinVar is the shell variable in every shim script that holds the
	// pmg binary path. parseShimPMGBin reads it back, so the name is shared.
	shimPMGBinVar  = "PMG_BIN"
	pmgCommandName = "pmg"
)

type ShimConfig struct {
	BinDir  string
	HomeDir string
	// CleanupBinDirs lists per-user shim directories Remove must clear in
	// addition to BinDir, so an uninstall strands nothing when more than one
	// layout is populated. Empty for managers that own a single directory
	// (system install, tests).
	CleanupBinDirs  []string
	PMGBin          string
	PackageManagers []string
	Shells          []alias.Shell
	// SkipUserPath skips the per-user PATH registration: the shell rc edits
	// on Unix, the HKCU\Environment write on Windows. Used by system install,
	// which relies on the system profile or ENV PATH instead.
	SkipUserPath bool
	// System marks a system-wide install and names its layout. Install then
	// validates the pmg binary for multi-user use, protects the objects it
	// owns, hardens every shim and puts the shim directory on every user's
	// PATH. nil for a per-user install.
	System *systemLayout
}

type ShimManager struct {
	config ShimConfig
}

func NewShimManager(config ShimConfig) *ShimManager {
	return &ShimManager{config: config}
}

func NewDefaultShimManager() (*ShimManager, error) {
	homeDir, err := config.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("failed to get home directory: %w", err)
	}

	aliasCfg := alias.DefaultConfig()
	pmgBin, err := stableExecutable()
	if err != nil {
		return nil, err
	}

	binDir, err := UserBinDir()
	if err != nil {
		return nil, err
	}

	cleanupBinDirs, err := otherUserBinDirs(binDir)
	if err != nil {
		return nil, err
	}

	return &ShimManager{config: ShimConfig{
		BinDir:          binDir,
		HomeDir:         homeDir,
		CleanupBinDirs:  cleanupBinDirs,
		PMGBin:          pmgBin,
		PackageManagers: aliasCfg.PackageManagers,
		Shells:          aliasCfg.Shells,
	}}, nil
}

func (m *ShimManager) Install() error {
	if m.config.PMGBin == "" {
		pmgBin, err := stableExecutable()
		if err != nil {
			return err
		}
		m.config.PMGBin = pmgBin
	}

	if sys := m.config.System; sys != nil {
		// System shims hard-code this binary path for every user; validating
		// here (not at construction) keeps Remove usable when the installed
		// binary is no longer suitable.
		if err := sys.validateBinary(m.config.PMGBin); err != nil {
			return err
		}
	}

	if err := os.MkdirAll(m.config.BinDir, 0o755); err != nil {
		return fmt.Errorf("failed to create shim directory %s: %w", m.config.BinDir, err)
	}

	if sys := m.config.System; sys != nil {
		if err := sys.protect(); err != nil {
			return err
		}
	}

	for _, pm := range m.config.PackageManagers {
		if err := m.writeShimScript(pm); err != nil {
			return fmt.Errorf("failed to write shim for %s: %w", pm, err)
		}
	}

	if sys := m.config.System; sys != nil {
		if err := sys.installPath(); err != nil {
			return fmt.Errorf("failed to put the system shims on PATH: %w", err)
		}
	}

	if m.config.SkipUserPath {
		return nil
	}

	if err := m.installPath(); err != nil {
		return fmt.Errorf("failed to add shims to PATH: %w", err)
	}

	return nil
}

func (m *ShimManager) Remove() error {
	// Best-effort: a failure removing the shim directory must not skip profile
	// and rc cleanup, otherwise a rerun is needed to fully uninstall.
	var errs []error
	for _, dir := range append([]string{m.config.BinDir}, m.config.CleanupBinDirs...) {
		if dir == "" {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove shim directory %s: %w", dir, err))
			continue
		}
		// Drops the now-childless wrappers pmg created (~/.pmg, and the
		// safedep/pmg tree under the data dir). Stops at the first directory
		// that still holds something, and never walks out of the home dir.
		pruneEmptyParents(dir, m.config.HomeDir)
	}

	if sys := m.config.System; sys != nil {
		if err := sys.removePath(); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove the system shims from PATH: %w", err))
		}
	}

	if !m.config.SkipUserPath {
		if err := m.removePath(); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove shims from PATH: %w", err))
		}
	}

	return errors.Join(errs...)
}

func (m *ShimManager) IsInstalled() (bool, error) {
	if sys := m.config.System; sys != nil {
		return sys.pathInstalled(), nil
	}
	return m.pathInstalled()
}

func (m *ShimManager) GetBinDir() string {
	return m.config.BinDir
}

// UserBinDir returns the per-user PMG shim directory. Installs predating the
// XDG layout keep using ~/.pmg/bin for as long as their shims are there, so an
// upgrade never strands a shim outside PATH; a fresh install (or a reinstall
// after `pmg setup remove`) resolves to the data directory instead.
func UserBinDir() (string, error) {
	legacyDir, err := LegacyUserBinDir()
	if err != nil {
		return "", err
	}

	if shimsPresent(legacyDir) {
		return legacyDir, nil
	}

	return DataUserBinDir()
}

// DataUserBinDir returns the per-user shim directory under the data directory,
// ignoring any legacy install.
func DataUserBinDir() (string, error) {
	dataDir, err := config.UserDataDir()
	if err != nil {
		return "", fmt.Errorf("failed to get data directory: %w", err)
	}

	return filepath.Join(dataDir, "bin"), nil
}

// LegacyUserBinDir returns the pre-XDG shim directory (~/.pmg/bin).
func LegacyUserBinDir() (string, error) {
	homeDir, err := config.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	return filepath.Join(homeDir, legacyUserDirName, "bin"), nil
}

func (m *ShimManager) writeShimScript(pm string) error {
	shimPath := filepath.Join(m.config.BinDir, shimFileName(pm))
	content := shimScript(m.config.PMGBin, pm)

	// A second install must not touch a shim that is already correct. A
	// system shim stays only when only root can change it: a chown does not
	// revoke a write handle that another account opened before it.
	if regularFileHolds(shimPath, content) {
		if m.config.System == nil {
			return os.Chmod(shimPath, 0o755)
		}
		if systemShimProtected(shimPath) {
			return nil
		}
	}

	if m.config.System != nil {
		return replaceSystemShim(shimPath, content)
	}

	if err := os.WriteFile(shimPath, []byte(content), 0o755); err != nil {
		return err
	}
	// WriteFile honors the process umask (e.g. root umask 077 births the shim
	// as 0700); chmod so the shim stays executable by every user.
	return os.Chmod(shimPath, 0o755)
}

// regularFileHolds reports whether path is a regular file, not a link, with
// exactly content.
func regularFileHolds(path, content string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && string(data) == content
}

// Footprint names the entries of this install that pmg owns: the shim
// folder, each shim in it, and the entry that puts the folder on PATH.
func (m *ShimManager) Footprint() []toolcontract.Wrote {
	scope := toolcontract.ScopeUser
	if m.config.System != nil {
		scope = toolcontract.ScopeSystem
	}

	var entries []toolcontract.Wrote
	if info, err := os.Lstat(m.config.BinDir); err == nil && info.IsDir() {
		entries = append(entries, toolcontract.Wrote{Kind: toolcontract.WroteDirectory, Path: m.config.BinDir})
		for _, path := range shimFiles(m.config.BinDir) {
			entries = append(entries, toolcontract.Wrote{Kind: toolcontract.WroteFile, Path: path})
		}
	}

	switch {
	case m.config.System != nil:
		entries = append(entries, m.config.System.pathFootprint()...)
	case !m.config.SkipUserPath:
		entries = append(entries, m.userPathFootprint()...)
	}

	for i := range entries {
		entries[i].Scope = scope
	}
	return entries
}

// replaceSystemShim writes and secures a sibling first, then renames it over
// the live shim. The live shim is never absent or half written: a failure
// before the rename leaves the old shim in place, and PATH never falls
// through to the real manager. A write into the existing entry would follow
// a link planted under the shim's name, and the rename replaces the entry
// itself, link or file, without following it.
func replaceSystemShim(shimPath, content string) error {
	tmp := shimPath + ".tmp"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o755)
	}
	if err == nil {
		err = platform.ProtectSystemPath(tmp, 0o755)
	}
	if err == nil {
		err = os.Rename(tmp, shimPath)
	}
	if err != nil {
		if rmErr := os.Remove(tmp); rmErr != nil && !os.IsNotExist(rmErr) {
			err = errors.Join(err, rmErr)
		}
		return err
	}
	return nil
}

func currentExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to resolve pmg executable: %w", err)
	}

	return filepath.Abs(exe)
}

// stableExecutable returns the pmg path a per-user shim should name.
// os.Executable resolves symlinks, so for an install that keeps each version
// in its own directory (mise, asdf, Homebrew, Nix) it gives a path that goes
// stale on upgrade. The PATH entry for pmg is the stable alias those tools
// maintain, so it is preferred when it is the running binary and only the
// current user or root can retarget it (see trustedAlias).
//
// The system install does not use this. Its shims must name the validated,
// root-owned binary, not an alias that can change later.
func stableExecutable() (string, error) {
	exe, err := currentExecutable()
	if err != nil {
		return "", err
	}

	return stableExecutablePath(exe), nil
}

func stableExecutablePath(exe string) string {
	onPath, err := exec.LookPath(pmgCommandName)
	if err != nil || !filepath.IsAbs(onPath) {
		return exe
	}

	if !fsutil.SameFile(onPath, exe) || !trustedAlias(onPath) {
		return exe
	}

	return filepath.Clean(onPath)
}

func (m *ShimManager) addPathToShells() error {
	primary := alias.PrimaryShellName()
	for _, shell := range m.config.Shells {
		files, err := shell.InstallRcFiles(m.config.HomeDir, shell.Name() == primary)
		if err != nil {
			log.Warnf("Warning: skipping %s (%s)", shell.Name(), err)
			continue
		}

		for _, configPath := range files {
			m.addPathToFile(configPath, shell)
		}
	}

	return nil
}

// addPathToFile appends the shell's PATH export to a single config file unless
// it is already present. A missing file is a no-op.
func (m *ShimManager) addPathToFile(configPath string, shell alias.Shell) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Warnf("Warning: skipping %s (%s)", configPath, err)
		}
		return
	}

	if strings.Contains(string(data), shimMarker) {
		return
	}

	f, err := os.OpenFile(configPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Warnf("Warning: skipping %s (%s)", configPath, err)
		return
	}

	_, err = fmt.Fprintf(f, "\n%s", shell.PathExport(m.config.BinDir))
	if closeErr := f.Close(); closeErr != nil {
		log.Warnf("Warning: failed to close %s: %s", configPath, closeErr)
	}
	if err != nil {
		log.Warnf("Warning: failed to write PATH export to %s: %s", configPath, err)
	}
}

func (m *ShimManager) removePathFromShells() error {
	drop := func(line string) bool {
		return strings.Contains(line, shimMarker)
	}

	for _, shell := range m.config.Shells {
		for _, configPath := range shell.CandidateRcFiles(m.config.HomeDir) {
			if err := alias.RewriteFileDroppingLines(configPath, drop); err != nil {
				log.Warnf("Warning: failed to update %s: %s", configPath, err)
			}
		}
	}

	return nil
}

// otherUserBinDirs returns the per-user shim directories that are not binDir,
// so Remove can clear a layout that is populated but not currently preferred.
func otherUserBinDirs(binDir string) ([]string, error) {
	legacyBinDir, err := LegacyUserBinDir()
	if err != nil {
		return nil, err
	}

	dataBinDir, err := DataUserBinDir()
	if err != nil {
		return nil, err
	}

	var dirs []string
	for _, dir := range []string{legacyBinDir, dataBinDir} {
		if !fsutil.SamePath(dir, binDir) {
			dirs = append(dirs, dir)
		}
	}

	return dirs, nil
}

// pmgOwnedDirNames are the directory names pmg creates around its shim dir.
// Pruning stops as soon as it walks out of them, so shared roots such as
// ~/.local/share are never removed even when pmg left them empty.
var pmgOwnedDirNames = map[string]bool{
	legacyUserDirName: true,
	"safedep":         true,
	"pmg":             true,
}

// pruneEmptyParents removes the empty pmg-owned parent directories of dir. It
// stops at the first non-empty one, at any directory pmg did not create, and
// never at or above stopAt. A stopAt outside dir's ancestry (e.g. a system
// install) prunes nothing.
func pruneEmptyParents(dir, stopAt string) {
	if stopAt == "" {
		return
	}

	for parent := filepath.Dir(dir); pmgOwnedDirNames[filepath.Base(parent)] && insideDir(parent, stopAt); parent = filepath.Dir(parent) {
		if err := os.Remove(parent); err != nil {
			return
		}
	}
}

// insideDir reports whether path is strictly inside dir, so dir itself is
// never removed.
func insideDir(path, dir string) bool {
	return fsutil.PathWithinDir(path, dir) && !fsutil.SamePath(path, dir)
}

// UserShimsInstalled reports whether the per-user shim directory contains at
// least one shim script.
func UserShimsInstalled() bool {
	binDir, err := UserBinDir()
	if err != nil {
		return false
	}
	return shimsPresent(binDir)
}
