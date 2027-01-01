// Package toolcontract runs the conformance harness of the SafeDep tool
// contract against a pmg binary.
package toolcontract

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/safedep/dry/toolcontract/conformance"
	"github.com/stretchr/testify/require"
)

// disposableHostEnv lets the harness run where it changes more than its own
// temporary folders. As root the system case installs and removes the system
// shims of this machine. On Windows the setup case adds the shim folder to
// the PATH of the user in the registry and removes it again.
const disposableHostEnv = "PMG_CONFORMANCE_DISPOSABLE_HOST"

// binaryEnv names a pmg binary to test in place of a fresh build. A CI job
// that installs a release of pmg exports PMG_BIN for that release, so the
// harness reads a name of its own.
const binaryEnv = "PMG_CONFORMANCE_BIN"

// The paths that the system case leaves behind on purpose: setup remove
// --system keeps the managed config and the product folder. The test removes
// each one that did not exist before it ran.
var systemLeftovers = []string{"/etc/safedep/pmg/config.yml", "/usr/local/lib/pmg"}

// The SafeDep CLI drives pmg only through the fixed commands of the tool
// contract. A change that breaks one of them breaks the CLI, so CI runs the
// harness against the real binary.
func TestToolContract(t *testing.T) {
	if (os.Geteuid() == 0 || runtime.GOOS == "windows") && os.Getenv(disposableHostEnv) != "1" {
		t.Skipf("the harness changes this machine as root and on Windows. Set %s=1 on a disposable host", disposableHostEnv)
	}

	binary := os.Getenv(binaryEnv)
	if binary == "" {
		binary = buildPMG(t)
	}
	binary, err := filepath.Abs(binary)
	require.NoError(t, err)

	if os.Geteuid() == 0 && runtime.GOOS == "linux" {
		removeNewLeftovers(t)
	}

	conformance.Run(t, conformance.Tool{Binary: binary, Name: "pmg"})
}

// buildPMG builds pmg into a folder that every account can search. The system
// install accepts only a binary that root owns, in a folder that no other
// account can write.
func buildPMG(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{filepath.Dir(dir), dir} {
		require.NoError(t, os.Chmod(d, 0o755))
	}
	binary := filepath.Join(dir, "pmg")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	out, err := exec.Command("go", "build", "-o", binary, "github.com/safedep/pmg").CombinedOutput()
	require.NoError(t, err, string(out))
	return binary
}

func removeNewLeftovers(t *testing.T) {
	t.Helper()
	for _, path := range systemLeftovers {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		t.Cleanup(func() {
			require.NoError(t, os.RemoveAll(path))
		})
	}
}
