package updatecheck

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDetectInstall(t *testing.T) {
	home := filepath.FromSlash("/home/dev")
	tests := []struct {
		name       string
		executable string
		env        map[string]string
		exists     string
		want       Install
	}{
		{
			name:       "homebrew cask",
			executable: "/opt/homebrew/Caskroom/pmg/1.6.2/pmg",
			want:       Install{Method: "homebrew", Command: "brew upgrade --cask safedep/tap/pmg"},
		},
		{
			name:       "npm platform package",
			executable: "/usr/lib/node_modules/@safedep/pmg/node_modules/@safedep/pmg-linux-x64/bin/pmg",
			want:       Install{Method: "npm", Command: "npm install -g @safedep/pmg@latest"},
		},
		{
			name:       "mise has no command",
			executable: "/home/dev/.local/share/mise/installs/github-safedep-pmg/1.6.2/pmg",
			want:       Install{Method: "mise"},
		},
		{
			name:       "chocolatey",
			executable: `C:\Program Files\SafeDep\pmg\pmg.exe`,
			env:        map[string]string{"ChocolateyInstall": `C:\ProgramData\chocolatey`},
			exists:     filepath.Join(`C:\ProgramData\chocolatey`, "lib", "pmg"),
			want:       Install{Method: "chocolatey", Command: "choco upgrade pmg"},
		},
		{
			name:       "msi without chocolatey has no command",
			executable: `C:\Program Files\SafeDep\pmg\pmg.exe`,
			env:        map[string]string{"ChocolateyInstall": `C:\ProgramData\chocolatey`},
			want:       Install{},
		},
		{
			name:       "go install in the default GOPATH",
			executable: filepath.Join(home, "go", "bin", "pmg"),
			want:       Install{Method: "go", Command: "CGO_ENABLED=0 go install github.com/safedep/pmg@latest"},
		},
		{
			name:       "go install in GOBIN",
			executable: filepath.FromSlash("/opt/gobin/pmg"),
			env:        map[string]string{"GOBIN": filepath.FromSlash("/opt/gobin")},
			want:       Install{Method: "go", Command: "CGO_ENABLED=0 go install github.com/safedep/pmg@latest"},
		},
		{
			name:       "install script in the user bin directory",
			executable: filepath.Join(home, ".local", "bin", "pmg"),
			want:       Install{Method: "install-script", Command: installScriptCommand},
		},
		{
			name:       "install script in /usr/local/bin",
			executable: "/usr/local/bin/pmg",
			want:       Install{Method: "install-script", Command: installScriptCommand},
		},
		{
			name:       "an unknown path has no command",
			executable: "/usr/bin/pmg",
			want:       Install{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detectInstall(installHost{
				executable: tt.executable,
				home:       home,
				getenv:     func(key string) string { return tt.env[key] },
				exists:     func(path string) bool { return tt.exists != "" && path == tt.exists },
			})
			assert.Equal(t, tt.want, got)
		})
	}
}
