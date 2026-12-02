package updatecheck

import (
	"path"
	"path/filepath"
	"slices"
	"strings"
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
	case slices.Contains(goBinDirs(h), dir):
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

// isChocolatey needs the binary in the directory where the Chocolatey package
// puts it. A go install or ZIP copy on the same machine is not Chocolatey's.
func isChocolatey(h installHost, dir string) bool {
	root, programFiles := h.getenv("ChocolateyInstall"), h.getenv("ProgramFiles")
	if root == "" || programFiles == "" {
		return false
	}
	return strings.EqualFold(dir, slashPath(programFiles)+"/safedep/pmg")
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
// ~/.local/bin when that directory is on PATH, else into /usr/local/bin.
func isInstallScript(h installHost, dir string) bool {
	if h.home == "" {
		return false
	}
	localBin := slashPath(h.home) + "/.local/bin"
	onPath := slices.ContainsFunc(filepath.SplitList(h.getenv("PATH")), func(p string) bool {
		return slashPath(p) == localBin
	})
	if onPath {
		return dir == localBin
	}
	return dir == "/usr/local/bin"
}

func goBinDirs(h installHost) []string {
	var dirs []string
	if gobin := h.getenv("GOBIN"); gobin != "" {
		dirs = append(dirs, slashPath(gobin))
	}
	if gopath := h.getenv("GOPATH"); gopath != "" {
		for _, p := range filepath.SplitList(gopath) {
			dirs = append(dirs, slashPath(p)+"/bin")
		}
	} else if h.home != "" {
		dirs = append(dirs, slashPath(h.home)+"/go/bin")
	}
	return dirs
}

// slashPath cleans a path with forward slashes on every OS, so one rule
// matches a Windows path in a test on Linux.
func slashPath(p string) string {
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}
