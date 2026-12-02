package updatecheck

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/safedep/dry/log"
)

// Install is how this pmg binary was installed, and the command that upgrades
// it. Command is empty when PMG cannot tell. A wrong command installs a second
// copy and leaves this one old, so the notice never stops.
type Install struct {
	Method  string
	Command string
}

const installScriptCommand = "curl -fsSL https://raw.githubusercontent.com/safedep/pmg/main/install.sh | sh"

// installHost is what detectInstall reads, so a test can describe any machine.
type installHost struct {
	executable string
	home       string
	windows    bool
	getenv     func(string) string
	exists     func(string) bool
}

func currentInstall() Install {
	exe, err := os.Executable()
	if err != nil {
		log.Debugf("update check: cannot find the pmg binary: %v", err)
		return Install{}
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	home, err := os.UserHomeDir()
	if err != nil {
		log.Debugf("update check: cannot find the home directory: %v", err)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		log.Debugf("update check: cannot find the config directory: %v", err)
	}
	return detectInstall(installHost{
		executable: exe,
		home:       home,
		windows:    os.PathSeparator == '\\',
		getenv:     withGoEnvFile(os.Getenv, os.ReadFile, configDir),
		// A Chocolatey command needs proof. Unlike the managed gate, a stat
		// error here means no.
		exists: func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		},
	})
}

// withGoEnvFile adds GOBIN and GOPATH from the file that go env -w writes.
// The process environment wins, as it does for the go command.
func withGoEnvFile(getenv func(string) string, readFile func(string) ([]byte, error), configDir string) func(string) string {
	saved := map[string]string{}
	file := getenv("GOENV")
	if file == "" && configDir != "" {
		file = filepath.Join(configDir, "go", "env")
	}
	if file != "" && file != "off" {
		data, err := readFile(file)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Debugf("update check: cannot read the go env file %s: %v", file, err)
		}
		for line := range strings.Lines(string(data)) {
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok && (key == "GOBIN" || key == "GOPATH") {
				saved[key] = value
			}
		}
	}
	return func(key string) string {
		if value := getenv(key); value != "" {
			return value
		}
		return saved[key]
	}
}

// detectInstall reads the resolved path of the binary. Homebrew and mise link
// the binary from their own trees, so the caller resolves symlinks first.
func detectInstall(h installHost) Install {
	exe := slashPath(h.executable)
	dir := path.Dir(exe)

	switch {
	case strings.Contains(exe, "/Caskroom/pmg/"):
		return Install{Method: "homebrew", Command: "brew upgrade --cask safedep/tap/pmg"}
	case strings.Contains(exe, "/mise/installs/"):
		return Install{Method: "mise"}
	case strings.Contains(exe, "/node_modules/@safedep/pmg"):
		return npmInstall(exe)
	case isChocolatey(h, dir):
		return Install{Method: "chocolatey", Command: "choco upgrade pmg"}
	case dir == goBinDir(h):
		return goInstall(h)
	case isInstallScript(h, dir):
		return Install{Method: "install-script", Command: installScriptCommand}
	}
	return Install{}
}

// npmInstall gives a command only for the npm global root. pnpm, bun, npx and
// a project dependency keep their own copy, which npm install -g never replaces.
func npmInstall(exe string) Install {
	for _, other := range []string{"/.pnpm/", "/_npx/", "/.bun/"} {
		if strings.Contains(exe, other) {
			return Install{Method: "npm"}
		}
	}
	if strings.Contains(exe, "/lib/node_modules/@safedep/pmg/") ||
		strings.Contains(strings.ToLower(exe), "/npm/node_modules/@safedep/pmg/") {
		return Install{Method: "npm", Command: "npm install -g @safedep/pmg@latest"}
	}
	return Install{Method: "npm"}
}

// isChocolatey needs the pmg package in Chocolatey and the binary in the
// directory where that package puts it. The MSI installs to the same directory,
// and a go install or ZIP copy can sit on the same machine.
func isChocolatey(h installHost, dir string) bool {
	root, programFiles := h.getenv("ChocolateyInstall"), h.getenv("ProgramFiles")
	if root == "" || programFiles == "" {
		return false
	}
	return strings.EqualFold(dir, slashPath(programFiles)+"/safedep/pmg") &&
		h.exists(filepath.Join(root, "lib", "pmg"))
}

// goInstall leaves out CGO_ENABLED=0 on Windows, where the POSIX variable
// prefix is not valid. The cgo hang that it prevents is in the Linux sandbox.
func goInstall(h installHost) Install {
	if h.windows {
		return Install{Method: "go", Command: "go install github.com/safedep/pmg@latest"}
	}
	return Install{Method: "go", Command: "CGO_ENABLED=0 go install github.com/safedep/pmg@latest"}
}

// isInstallScript follows the choice in install.sh. The script installs into
// $HOME/.local/bin when PATH has that exact entry, else into /usr/local/bin.
// The PATH match is literal, as in the script, so a trailing slash counts.
func isInstallScript(h installHost, dir string) bool {
	if h.home == "" {
		return false
	}
	if slices.Contains(filepath.SplitList(h.getenv("PATH")), h.home+"/.local/bin") {
		return dir == slashPath(h.home)+"/.local/bin"
	}
	return dir == "/usr/local/bin"
}

// goBinDir is where go install writes: GOBIN, else the bin directory of the
// first GOPATH entry, else ~/go/bin. A copy in any other directory stays old
// after go install.
func goBinDir(h installHost) string {
	if gobin := h.getenv("GOBIN"); gobin != "" {
		return slashPath(gobin)
	}
	if gopath := filepath.SplitList(h.getenv("GOPATH")); len(gopath) > 0 && gopath[0] != "" {
		return slashPath(gopath[0]) + "/bin"
	}
	if h.home != "" {
		return slashPath(h.home) + "/go/bin"
	}
	return ""
}

// slashPath cleans a path with forward slashes on every OS, so one rule
// matches a Windows path in a test on Linux.
func slashPath(p string) string {
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}
