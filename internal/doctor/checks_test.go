package doctor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/safedep/pmg/internal/ui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvaluateProtectionResult(t *testing.T) {
	tests := []struct {
		name       string
		pm         string
		pkg        string
		output     string
		err        error
		wantStatus CheckStatus
	}{
		{
			name:       "blocked with headline in output",
			pm:         "npm",
			pkg:        "safedep-test-pkg@0.1.3",
			output:     "✗ " + ui.MalwareBlockedHeadline + "\n  safedep-test-pkg@0.1.3\n",
			err:        fmt.Errorf("exit status 1"),
			wantStatus: StatusPass,
		},
		{
			name:       "not blocked",
			pm:         "npm",
			pkg:        "safedep-test-pkg@0.1.3",
			output:     "",
			err:        nil,
			wantStatus: StatusFail,
		},
		{
			name:       "pmg binary not found",
			pm:         "npm",
			pkg:        "safedep-test-pkg@0.1.3",
			err:        &exec.Error{Name: "pmg", Err: exec.ErrNotFound},
			wantStatus: StatusWarn,
		},
		{
			name:       "non-zero exit without block headline is inconclusive",
			pm:         "npm",
			pkg:        "safedep-test-pkg@0.1.3",
			output:     "npm is not installed\n",
			err:        fmt.Errorf("exit status 127"),
			wantStatus: StatusWarn,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := evaluateProtectionResult(tt.pm, tt.pkg, tt.output, tt.err)
			assert.Equal(t, tt.wantStatus, result.Status)
		})
	}
}

func TestRunProtectionCheckSkipsWhenOnlyShimOnPath(t *testing.T) {
	tmp := t.TempDir()
	// ~/.pmg/bin suffix is stripped by FilterPMGFromPath, so a shim here must
	// not be mistaken for a real npm binary.
	shimDir := filepath.Join(tmp, ".pmg", "bin")
	require.NoError(t, os.MkdirAll(shimDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(shimDir, "npm"), []byte("#!/bin/sh\n"), 0o755))

	t.Setenv("PATH", shimDir)

	tc := ProtectionTestCase{
		PackageManager: "npm",
		Package:        "safedep-test-pkg@0.1.3",
		InstallArgs:    []string{"install", "safedep-test-pkg@0.1.3"},
	}

	result := RunProtectionCheck(tc, filepath.Join(tmp, "nonexistent-pmg"))
	assert.Equal(t, StatusWarn, result.Status)
	assert.Contains(t, result.Message, "not available")
}

func TestResolveProtectionBinary(t *testing.T) {
	tests := []struct {
		name       string
		available  []string
		tc         ProtectionTestCase
		wantBinary string
		wantFound  bool
	}{
		{
			name:       "primary preferred when both available",
			available:  []string{"pip", "pip3"},
			tc:         ProtectionTestCase{PackageManager: "pip", Fallbacks: []string{"pip3"}},
			wantBinary: "pip",
			wantFound:  true,
		},
		{
			name:       "falls back to pip3 when pip is absent",
			available:  []string{"pip3"},
			tc:         ProtectionTestCase{PackageManager: "pip", Fallbacks: []string{"pip3"}},
			wantBinary: "pip3",
			wantFound:  true,
		},
		{
			name:      "none available",
			tc:        ProtectionTestCase{PackageManager: "pip", Fallbacks: []string{"pip3"}},
			wantFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			binDir := t.TempDir()
			for _, name := range tt.available {
				// LookPath on Windows needs a PATHEXT extension to find a file.
				require.NoError(t, os.WriteFile(filepath.Join(binDir, name+exeSuffix()), []byte("#!/bin/sh\n"), 0o755))
			}
			t.Setenv("PATH", binDir)

			binary, found := resolveProtectionBinary(tt.tc)
			assert.Equal(t, tt.wantFound, found)
			assert.Equal(t, tt.wantBinary, binary)
		})
	}
}

func TestRunProtectionCheckReportsAllCandidatesWhenNoneAvailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	tc := ProtectionTestCase{
		PackageManager: "pip",
		Fallbacks:      []string{"pip3"},
		Package:        "safedep-test-pkg==0.0.4",
		InstallArgs:    []string{"install", "safedep-test-pkg==0.0.4"},
	}

	result := RunProtectionCheck(tc, "pmg")
	assert.Equal(t, StatusWarn, result.Status)
	assert.Contains(t, result.Message, "pip/pip3 is not available")
}

func TestProtectionTestCases(t *testing.T) {
	cases := ProtectionTestCases()
	require.GreaterOrEqual(t, len(cases), 2)

	hasNpm := false
	hasPip := false
	for _, tc := range cases {
		if tc.PackageManager == "npm" {
			hasNpm = true
			assert.False(t, tc.NeedsVenv)
			assert.Empty(t, tc.Fallbacks)
			assert.Contains(t, tc.InstallArgs, "--no-cache")
			assert.Contains(t, tc.InstallArgs, "--prefer-online")
		}
		if tc.PackageManager == "pip" {
			hasPip = true
			assert.True(t, tc.NeedsVenv)
			assert.Equal(t, []string{"pip3"}, tc.Fallbacks)
			assert.Contains(t, tc.InstallArgs, "--no-cache-dir")
		}
	}
	assert.True(t, hasNpm)
	assert.True(t, hasPip)
}

func TestPrependPath(t *testing.T) {
	env := []string{"HOME=/home/user", "PATH=/usr/bin:/bin", "TERM=xterm"}
	result := prependPath(env, "/tmp/venv/bin")

	require.Len(t, result, 3)
	assert.Equal(t, "HOME=/home/user", result[0])
	assert.True(t, strings.HasPrefix(result[1], "PATH=/tmp/venv/bin"))
	assert.Contains(t, result[1], "/usr/bin:/bin")
	assert.Equal(t, "TERM=xterm", result[2])
}

func TestPrependPathMixedCase(t *testing.T) {
	for _, key := range []string{"Path", "path", "pAtH"} {
		t.Run(key, func(t *testing.T) {
			env := []string{key + "=/existing", "OTHER=value"}
			result := prependPath(env, "/venv/bin")
			expected := []string{key + "=/existing", "OTHER=value", "PATH=/venv/bin"}
			if runtime.GOOS == "windows" {
				expected = []string{key + "=/venv/bin" + string(os.PathListSeparator) + "/existing", "OTHER=value"}
			}
			assert.Equal(t, expected, result)
			assert.Equal(t, []string{key + "=/existing", "OTHER=value"}, env)
		})
	}
}

func TestPrependPathWhenMissing(t *testing.T) {
	result := prependPath([]string{"OTHER=value"}, "/venv/bin")
	assert.Equal(t, []string{"OTHER=value", "PATH=/venv/bin"}, result)
}

func TestVenvPipPath(t *testing.T) {
	for _, state := range []string{"missing", "directory", "file"} {
		t.Run(state, func(t *testing.T) {
			root := t.TempDir()
			expected := filepath.Join(root, "bin", "pip")
			if runtime.GOOS == "windows" {
				expected = filepath.Join(root, "Scripts", "pip.exe")
			}
			require.NoError(t, os.MkdirAll(filepath.Dir(expected), 0o755))
			switch state {
			case "directory":
				require.NoError(t, os.Mkdir(expected, 0o755))
			case "file":
				require.NoError(t, os.WriteFile(expected, []byte("pip"), 0o755))
			}
			path, err := venvPipPath(root)
			if state == "file" {
				require.NoError(t, err)
				assert.Equal(t, expected, path)
			} else {
				require.Error(t, err)
				assert.Empty(t, path)
			}
		})
	}
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}
