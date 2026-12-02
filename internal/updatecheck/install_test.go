package updatecheck

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDetectInstall(t *testing.T) {
	const (
		npmCommand   = "npm install -g @safedep/pmg@latest"
		goCommand    = "CGO_ENABLED=0 go install github.com/safedep/pmg@latest"
		chocoRoot    = `C:\ProgramData\chocolatey`
		programFiles = `C:\Program Files`
	)
	pathList := func(dirs ...string) string { return strings.Join(dirs, string(filepath.ListSeparator)) }
	localBinPath := pathList("/usr/bin", "/home/dev/.local/bin")
	systemBinPath := pathList("/usr/bin", "/usr/local/bin")
	tests := []struct {
		name       string
		executable string
		windows    bool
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
			name:       "npm global root",
			executable: "/usr/lib/node_modules/@safedep/pmg/node_modules/@safedep/pmg-linux-x64/bin/pmg",
			want:       Install{Method: "npm", Command: npmCommand},
		},
		{
			name:       "npm global root on windows",
			executable: `C:\Users\dev\AppData\Roaming\npm\node_modules\@safedep\pmg\node_modules\@safedep\pmg-win32-x64\bin\pmg.exe`,
			want:       Install{Method: "npm", Command: npmCommand},
		},
		{
			name:       "pnpm global has no command",
			executable: "/home/dev/.local/share/pnpm/global/5/.pnpm/@safedep+pmg-linux-x64@1.6.2/node_modules/@safedep/pmg-linux-x64/bin/pmg",
			want:       Install{Method: "npm"},
		},
		{
			name:       "bun global has no command",
			executable: "/home/dev/.bun/install/global/node_modules/@safedep/pmg-linux-x64/bin/pmg",
			want:       Install{Method: "npm"},
		},
		{
			name:       "npx cache has no command",
			executable: "/home/dev/.npm/_npx/abc123/node_modules/@safedep/pmg-linux-x64/bin/pmg",
			want:       Install{Method: "npm"},
		},
		{
			name:       "project dependency has no command",
			executable: "/work/app/node_modules/@safedep/pmg-linux-x64/bin/pmg",
			want:       Install{Method: "npm"},
		},
		{
			name:       "mise has no command",
			executable: "/home/dev/.local/share/mise/installs/github-safedep-pmg/1.6.2/pmg",
			want:       Install{Method: "mise"},
		},
		{
			name:       "mise npm backend has no command",
			executable: "/home/dev/.local/share/mise/installs/npm-safedep-pmg/1.6.2/lib/node_modules/@safedep/pmg/bin/pmg",
			want:       Install{Method: "mise"},
		},
		{
			name:       "chocolatey",
			executable: `C:\Program Files\SafeDep\pmg\pmg.exe`,
			windows:    true,
			env:        map[string]string{"ChocolateyInstall": chocoRoot, "ProgramFiles": programFiles},
			exists:     filepath.Join(chocoRoot, "lib", "pmg"),
			want:       Install{Method: "chocolatey", Command: "choco upgrade pmg"},
		},
		{
			name:       "msi on a machine with chocolatey but no pmg package has no command",
			executable: `C:\Program Files\SafeDep\pmg\pmg.exe`,
			windows:    true,
			env:        map[string]string{"ChocolateyInstall": chocoRoot, "ProgramFiles": programFiles},
			want:       Install{},
		},
		{
			name:       "msi without chocolatey has no command",
			executable: `C:\Program Files\SafeDep\pmg\pmg.exe`,
			windows:    true,
			env:        map[string]string{"ProgramFiles": programFiles},
			want:       Install{},
		},
		{
			name:       "go install on a chocolatey machine",
			executable: `C:\Users\dev\go\bin\pmg.exe`,
			windows:    true,
			env:        map[string]string{"ChocolateyInstall": chocoRoot, "ProgramFiles": programFiles, "GOBIN": `C:\Users\dev\go\bin`},
			exists:     filepath.Join(chocoRoot, "lib", "pmg"),
			want:       Install{Method: "go", Command: "go install github.com/safedep/pmg@latest"},
		},
		{
			name:       "go install in the default GOPATH",
			executable: "/home/dev/go/bin/pmg",
			want:       Install{Method: "go", Command: goCommand},
		},
		{
			name:       "go install in GOBIN",
			executable: "/opt/gobin/pmg",
			env:        map[string]string{"GOBIN": "/opt/gobin"},
			want:       Install{Method: "go", Command: goCommand},
		},
		{
			name:       "GOPATH bin when GOBIN points elsewhere has no command",
			executable: "/home/dev/go/bin/pmg",
			env:        map[string]string{"GOBIN": "/opt/gobin"},
			want:       Install{},
		},
		{
			name:       "go install in the first GOPATH entry",
			executable: "/work/gopath/bin/pmg",
			env:        map[string]string{"GOPATH": pathList("/work/gopath", "/home/dev/go")},
			want:       Install{Method: "go", Command: goCommand},
		},
		{
			name:       "a later GOPATH entry has no command",
			executable: "/home/dev/go/bin/pmg",
			env:        map[string]string{"GOPATH": pathList("/work/gopath", "/home/dev/go")},
			want:       Install{},
		},
		{
			name:       "install script in the user bin directory",
			executable: "/home/dev/.local/bin/pmg",
			env:        map[string]string{"PATH": localBinPath},
			want:       Install{Method: "install-script", Command: installScriptCommand},
		},
		{
			name:       "install script in /usr/local/bin",
			executable: "/usr/local/bin/pmg",
			env:        map[string]string{"PATH": systemBinPath},
			want:       Install{Method: "install-script", Command: installScriptCommand},
		},
		{
			name:       "/usr/local/bin when the script would pick the user bin directory",
			executable: "/usr/local/bin/pmg",
			env:        map[string]string{"PATH": pathList(localBinPath, "/usr/local/bin")},
			want:       Install{},
		},
		{
			name:       "user bin directory with a trailing slash in PATH has no command",
			executable: "/home/dev/.local/bin/pmg",
			env:        map[string]string{"PATH": pathList("/usr/bin", "/home/dev/.local/bin/")},
			want:       Install{},
		},
		{
			name:       "/usr/local/bin with a trailing slash user bin entry in PATH",
			executable: "/usr/local/bin/pmg",
			env:        map[string]string{"PATH": pathList("/usr/bin", "/home/dev/.local/bin/", "/usr/local/bin")},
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
				home:       "/home/dev",
				windows:    tt.windows,
				getenv:     func(key string) string { return tt.env[key] },
				exists:     func(path string) bool { return tt.exists != "" && path == tt.exists },
			})
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestWithGoEnvFile(t *testing.T) {
	configDir := filepath.FromSlash("/home/dev/.config")
	defaultFile := filepath.Join(configDir, "go", "env")
	tests := []struct {
		name  string
		env   map[string]string
		files map[string]string
		key   string
		want  string
	}{
		{"saved GOBIN", nil, map[string]string{defaultFile: "GOBIN=/opt/gobin\nGOPROXY=direct\n"}, "GOBIN", "/opt/gobin"},
		{"process GOBIN wins", map[string]string{"GOBIN": "/env/bin"}, map[string]string{defaultFile: "GOBIN=/opt/gobin\n"}, "GOBIN", "/env/bin"},
		{"GOENV names the file", map[string]string{"GOENV": "/custom/env"}, map[string]string{"/custom/env": "GOPATH=/work/gopath\n"}, "GOPATH", "/work/gopath"},
		{"GOENV off ignores the file", map[string]string{"GOENV": "off"}, map[string]string{defaultFile: "GOBIN=/opt/gobin\n"}, "GOBIN", ""},
		{"other keys come only from the process", nil, map[string]string{defaultFile: "ChocolateyInstall=/x\n"}, "ChocolateyInstall", ""},
		{"no file", nil, nil, "GOBIN", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := withGoEnvFile(
				func(key string) string { return tt.env[key] },
				func(path string) ([]byte, error) {
					data, ok := tt.files[path]
					if !ok {
						return nil, fs.ErrNotExist
					}
					return []byte(data), nil
				},
				configDir,
			)
			assert.Equal(t, tt.want, getenv(tt.key))
		})
	}
}
