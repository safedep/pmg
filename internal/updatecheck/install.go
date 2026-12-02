package updatecheck

import (
	"path/filepath"
	"strings"
)

// Install is how this pmg binary was installed, and the command that upgrades
// it. Command is empty when PMG cannot tell, because a wrong command is worse
// than none.
type Install struct {
	Method  string
	Command string
}

const installScriptCommand = "curl -fsSL https://raw.githubusercontent.com/safedep/pmg/main/install.sh | sh"

// installHost is what detectInstall reads, so a test can describe any machine.
type installHost struct {
	executable string
	home       string
	getenv     func(string) string
	exists     func(string) bool
}

// detectInstall reads the resolved path of the binary. Homebrew and mise link
// the binary from their own trees, so the caller resolves symlinks first.
func detectInstall(h installHost) Install {
	exe := filepath.ToSlash(h.executable)
	dir := filepath.Dir(filepath.Clean(h.executable))

	switch {
	case strings.Contains(exe, "/Caskroom/pmg/"):
		return Install{Method: "homebrew", Command: "brew upgrade --cask safedep/tap/pmg"}
	case strings.Contains(exe, "/node_modules/@safedep/pmg"):
		return Install{Method: "npm", Command: "npm install -g @safedep/pmg@latest"}
	case strings.Contains(exe, "/mise/installs/"):
		return Install{Method: "mise"}
	}

	if root := h.getenv("ChocolateyInstall"); root != "" && h.exists(filepath.Join(root, "lib", "pmg")) {
		return Install{Method: "chocolatey", Command: "choco upgrade pmg"}
	}

	for _, goBin := range goBinDirs(h) {
		if dir == goBin {
			return Install{Method: "go", Command: "CGO_ENABLED=0 go install github.com/safedep/pmg@latest"}
		}
	}

	if (h.home != "" && dir == filepath.Join(h.home, ".local", "bin")) || filepath.ToSlash(dir) == "/usr/local/bin" {
		return Install{Method: "install-script", Command: installScriptCommand}
	}

	return Install{}
}

func goBinDirs(h installHost) []string {
	var dirs []string
	if gobin := h.getenv("GOBIN"); gobin != "" {
		dirs = append(dirs, filepath.Clean(gobin))
	}
	if gopath := h.getenv("GOPATH"); gopath != "" {
		for _, p := range filepath.SplitList(gopath) {
			dirs = append(dirs, filepath.Join(p, "bin"))
		}
	} else if h.home != "" {
		dirs = append(dirs, filepath.Join(h.home, "go", "bin"))
	}
	return dirs
}
