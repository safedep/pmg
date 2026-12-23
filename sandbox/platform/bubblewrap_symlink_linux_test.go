//go:build linux

package platform

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/safedep/pmg/sandbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// symlinkFixture returns a directory with an absolute symlink to a file and
// one to a directory, as update-alternatives and a merged /usr create them.
func symlinkFixture(t *testing.T) (file, fileLink, dir, dirLink string) {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	file = filepath.Join(root, "python3")
	fileLink = filepath.Join(root, "python")
	dir = filepath.Join(root, "usrbin")
	dirLink = filepath.Join(root, "bin")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o755))
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Symlink(file, fileLink))
	require.NoError(t, os.Symlink(dir, dirLink))

	return file, fileLink, dir, dirLink
}

func TestBubblewrapMountsOnSymlinkTargets(t *testing.T) {
	file, fileLink, dir, dirLink := symlinkFixture(t)

	args := argSliceToString(translateForTest(t, &sandbox.SandboxPolicy{
		Name:            "test",
		PackageManagers: []string{"npm"},
		Filesystem: sandbox.FilesystemPolicy{
			AllowRead: []string{"/"},
			DenyWrite: []string{dirLink + "/**"},
		},
		Process: sandbox.ProcessPolicy{DenyExec: []string{fileLink}},
	}))

	assert.Contains(t, args, "--ro-bind /dev/null "+file+" ")
	assert.NotContains(t, args, " "+fileLink+" ")
	assert.Contains(t, args, "--ro-bind-try "+dir+" "+dir+" ")
	assert.NotContains(t, args, " "+dirLink+" ")
}

// A symlink that no earlier mount exposes does not exist in the sandbox:
// bwrap creates the mount point, and the path must stay as the policy has it.
func TestBubblewrapKeepsUnexposedSymlinkPath(t *testing.T) {
	_, _, dir, dirLink := symlinkFixture(t)

	got := resolveSymlinkMounts([]string{
		"--ro-bind-try", dirLink, dirLink,
		"--ro-bind-try", dirLink, dirLink,
	})

	assert.Equal(t, []string{
		"--ro-bind-try", dirLink, dirLink,
		"--ro-bind-try", dirLink, dirLink,
	}, got, "%s must not be rewritten to %s", dirLink, dir)
}

// The mount point of a bound directory symlink is a real directory in the
// sandbox, so a relative link inside it stays under that mount point.
func TestBubblewrapResolvesRelativeLinkInSandboxView(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	tools := filepath.Join(root, "tools")
	alias := filepath.Join(root, "alias")
	require.NoError(t, os.Mkdir(tools, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(tools, "python3"), []byte("x"), 0o755))
	require.NoError(t, os.Symlink("python3", filepath.Join(tools, "python")))
	require.NoError(t, os.Symlink(tools, alias))

	got := resolveSymlinkMounts([]string{
		"--ro-bind-try", alias, alias,
		"--ro-bind", "/dev/null", filepath.Join(alias, "python"),
	})

	assert.Equal(t, []string{
		"--ro-bind-try", alias, alias,
		"--ro-bind", "/dev/null", filepath.Join(alias, "python3"),
	}, got)
}

// A --remount-ro belongs to the --tmpfs before it, even when an earlier mount
// on the same path was moved to a symlink target.
func TestBubblewrapRemountFollowsItsTmpfs(t *testing.T) {
	_, _, _, dirLink := symlinkFixture(t)
	root := filepath.Dir(dirLink)
	target := filepath.Join(root, "usrbin")

	got := resolveSymlinkMounts([]string{
		"--ro-bind", root, root,
		"--tmpfs", dirLink, "--remount-ro", dirLink,
		"--tmpfs", root, "--remount-ro", root,
		"--tmpfs", dirLink, "--remount-ro", dirLink,
	})

	assert.Equal(t, []string{
		"--ro-bind", root, root,
		"--tmpfs", target, "--remount-ro", target,
		"--tmpfs", root, "--remount-ro", root,
		"--tmpfs", dirLink, "--remount-ro", dirLink,
	}, got)
}

func TestBubblewrapStartsWithSymlinkDenies(t *testing.T) {
	requireBubblewrap(t)
	_, fileLink, _, dirLink := symlinkFixture(t)

	args := translateForTest(t, &sandbox.SandboxPolicy{
		Name:            "test",
		PackageManagers: []string{"npm"},
		Filesystem: sandbox.FilesystemPolicy{
			AllowRead: []string{"/"},
			DenyWrite: []string{dirLink + "/**"},
		},
		Process: sandbox.ProcessPolicy{DenyExec: []string{fileLink}},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The masked file reads as empty through the symlink.
	args = append(args, "--", "/bin/sh", "-c", `test ! -s "$1"`, "sh", fileLink)
	out, err := exec.CommandContext(ctx, "bwrap", args...).CombinedOutput()
	require.NoError(t, err, "bwrap: %s", out)
}
