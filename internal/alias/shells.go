package alias

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/safedep/dry/log"

	"github.com/safedep/pmg/internal/platform"
)

type Shell interface {
	Source(rcPath string) string
	PathExport(binDir string) string
	Name() string

	// InstallRcFiles returns the rc files PMG should write its source/PATH lines
	// into. Existing files are always included. When create is true (the user's
	// primary shell) and no rc file exists, it creates the canonical one so the
	// lines have somewhere to live.
	InstallRcFiles(homeDir string, create bool) ([]string, error)

	// CandidateRcFiles returns every rc file this shell might use, for removal
	// and install detection. The files need not exist.
	CandidateRcFiles(homeDir string) []string
}

// aliasSourceMarker tags every source line pmg writes into a shell rc file.
// Detection and removal match on it rather than on the rc file name, which is
// a plain filename and would also match unrelated user-managed paths.
const aliasSourceMarker = "# PMG source aliases"

var commentForRemovingShellSource = "# remove aliases by running `pmg setup remove` or deleting the line"
var commentForRemovingShellShims = "# remove PMG shims by running `pmg setup remove` or deleting the line"

func defaultPathExport(binDir string) string {
	return fmt.Sprintf("%s\nexport PATH=\"%s:$PATH\"  # PMG shims\n", commentForRemovingShellShims, binDir)
}

func defaultShellSource(rcPath string) string {
	return fmt.Sprintf("%s \n[ -f '%s' ] && source '%s'  %s\n", commentForRemovingShellSource, rcPath, rcPath, aliasSourceMarker)
}

// DetectShell attempts to detect the current shell from the SHELL environment
// variable. Windows sets none, so the parent process names the shell there.
func DetectShell() (string, error) {
	shellEnv := os.Getenv("SHELL")
	if shellEnv == "" {
		if parent, err := platform.ParentProcessName(); err == nil {
			if name := shellFromProcessName(parent); name != "" {
				return name, nil
			}
		}
		return "", fmt.Errorf("SHELL environment variable not set")
	}

	parts := strings.Split(shellEnv, "/")
	shellName := parts[len(parts)-1]

	return shellName, nil
}

// shellFromProcessName maps a parent image name to a shell. Only a known
// shell counts: an MDM agent, an IDE task or the go tool is a parent too.
func shellFromProcessName(image string) string {
	switch name := strings.TrimSuffix(strings.ToLower(image), ".exe"); name {
	case "pwsh", "powershell", "cmd", "bash":
		return name
	}
	return ""
}

// PrimaryShellName returns the user's main shell. It reads $SHELL and falls back
// to the OS default (zsh on macOS, bash elsewhere) when $SHELL is unset. The
// result decides which shell gets its rc file created when none exists yet.
func PrimaryShellName() string {
	if name, err := DetectShell(); err == nil && name != "" {
		return name
	}

	return platform.DefaultShell()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// ensureFile creates an empty file, and any missing parent directories, when it
// does not already exist.
func ensureFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("failed to create directory for %s: %w", path, err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to create %s: %w", path, err)
	}

	return f.Close()
}

// firstExistingFile returns the first of names (joined with homeDir) that exists,
// or "" when none do.
func firstExistingFile(homeDir string, names []string) string {
	for _, name := range names {
		path := filepath.Join(homeDir, name)
		if fileExists(path) {
			return path
		}
	}

	return ""
}

// singleRcFile resolves shells that use one rc file (zsh, fish): return it when
// present, create it when create is set, otherwise skip.
func singleRcFile(path string, create bool) ([]string, error) {
	if fileExists(path) {
		return []string{path}, nil
	}

	if !create {
		return nil, nil
	}

	if err := ensureFile(path); err != nil {
		return nil, err
	}

	return []string{path}, nil
}

// RcFilesWith returns each candidate rc file of shells under homeDir that
// holds a line for which match is true. It skips a file that it cannot read.
func RcFilesWith(shells []Shell, homeDir string, match func(line string) bool) []string {
	var files []string
	for _, shell := range shells {
		for _, path := range shell.CandidateRcFiles(homeDir) {
			data, err := os.ReadFile(path)
			if err != nil {
				if !os.IsNotExist(err) {
					log.Warnf("Warning: could not read %s (%s)", path, err)
				}
				continue
			}
			if slices.ContainsFunc(strings.Split(string(data), "\n"), match) {
				files = append(files, path)
			}
		}
	}
	return files
}

// RewriteFileDroppingLines rewrites path, removing every line for which drop
// returns true (the line is passed without its trailing newline). It preserves
// the rest of the file byte for byte and its permissions, replaces the file
// atomically via a temp file, and skips the write when no line is dropped. A
// missing file is a no-op. It reads the file in one shot rather than scanning,
// so it has no per-line length limit.
func RewriteFileDroppingLines(path string, drop func(line string) bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	var b strings.Builder
	b.Grow(len(data))

	dropped := false
	for _, line := range strings.SplitAfter(string(data), "\n") {
		// SplitAfter keeps the newline on each line; the final element is the
		// empty remainder after the last newline.
		if line == "" {
			continue
		}
		if drop(strings.TrimRight(line, "\r\n")) {
			dropped = true
			continue
		}
		b.WriteString(line)
	}

	if !dropped {
		return nil
	}

	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	return writeFileAtomic(path, []byte(b.String()), info.Mode())
}

// writeFileAtomic writes data to a temp file in the target directory, then
// renames it over path so a crash never leaves a half-written file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tempFile, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	tempPath := tempFile.Name()

	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		_ = os.Remove(tempPath)
		return err
	}

	if err := tempFile.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	if err := os.Chmod(tempPath, perm); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	return nil
}
