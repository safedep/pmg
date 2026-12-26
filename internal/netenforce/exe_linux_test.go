//go:build linux

package netenforce

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/safedep/pmg/internal/netenforce/bpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func selfIdentity(t *testing.T) fileIdentity {
	t.Helper()
	fd, err := unix.Open("/proc/self/exe", unix.O_PATH|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { _ = unix.Close(fd) }()
	id, err := identify(fd)
	require.NoError(t, err)
	return id
}

func TestExePathChecksTheRecordedFile(t *testing.T) {
	id := selfIdentity(t)
	exe, err := os.Readlink("/proc/self/exe")
	require.NoError(t, err)
	pid := uint32(os.Getpid())

	assert.Equal(t, exe, exePath(pid, id.Dev, id.Inode))
	assert.Empty(t, exePath(pid, id.Dev, id.Inode+1), "another inode is another file")
	assert.Empty(t, exePath(pid, id.Dev+1, id.Inode), "another device is another file")
	assert.Empty(t, exePath(pid, 0, 0), "a record without a file names none")
	assert.Empty(t, exePath(0, id.Dev, id.Inode), "a process outside the PID namespace")
}

func TestIsFileRefusesAFileThatItCannotIdentify(t *testing.T) {
	assert.False(t, isFile(-1, 0, 0))
}

func TestExePathsLearn(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not installed")
	}
	sleep, err = filepath.EvalSymlinks(sleep)
	require.NoError(t, err)
	sleepFile, err := statExecutable(sleep)
	require.NoError(t, err)
	shFile, err := statExecutable("/bin/sh")
	require.NoError(t, err)
	if shFile.Inode == sleepFile.Inode && shFile.Dev == sleepFile.Dev {
		t.Skip("sh and sleep are one file on this host")
	}

	live := startProcess(t, exec.Command(sleep, "30"))

	gone := exec.Command(sleep, "0")
	require.NoError(t, gone.Run())

	// The shell replaces its image with sleep, so the process no longer
	// runs the file of the first exec.
	replaced := startProcess(t, exec.Command("/bin/sh", "-c", "exec "+sleep+" 30"))
	require.Eventually(t, func() bool {
		exe, err := os.Readlink(procExe(replaced))
		return err == nil && exe == sleep
	}, 5*time.Second, 10*time.Millisecond)

	tests := []struct {
		name     string
		tgid     uint32
		dev, ino uint64
		want     string
	}{
		{"a process that runs the file", live, sleepFile.Dev, sleepFile.Inode, sleep},
		{"another inode", live, sleepFile.Dev, sleepFile.Inode + 1, ""},
		{"a process that exited", uint32(gone.Process.Pid), sleepFile.Dev, sleepFile.Inode, ""},
		{"the first file of a process that ran a second exec", replaced, shFile.Dev, shFile.Inode, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := newExePaths()
			require.NoError(t, err)
			assert.Equal(t, tc.want, paths.learn(tc.tgid, tc.dev, tc.ino))
			assert.Equal(t, tc.want, paths.path(0, tc.dev, tc.ino), "without a process only the cache answers")
		})
	}
}

// startProcess starts cmd and returns its pid. The cleanup stops it.
func startProcess(t *testing.T, cmd *exec.Cmd) uint32 {
	t.Helper()
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return uint32(cmd.Process.Pid)
}

// A hard link has the device and inode of the original file. The cache
// holds one path for the two, so a program that is alive must get the
// path that it runs.
func TestExePathsPreferTheLiveProcess(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not installed")
	}
	src, err := os.ReadFile(sleep)
	require.NoError(t, err)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	// A multi-call binary finds its applet from the name of its file or
	// from argv, so the two files have the name sleep. A copy with another
	// name exits immediately on a host where sleep is such a binary.
	orig, link := filepath.Join(dir, "orig", "sleep"), filepath.Join(dir, "link", "sleep")
	require.NoError(t, os.Mkdir(filepath.Dir(orig), 0o755))
	require.NoError(t, os.Mkdir(filepath.Dir(link), 0o755))
	require.NoError(t, os.WriteFile(orig, src, 0o755))
	require.NoError(t, os.Link(orig, link))
	file, err := statExecutable(orig)
	require.NoError(t, err)

	run := func(path string) uint32 {
		return startProcess(t, exec.Command(path, "30"))
	}
	paths, err := newExePaths()
	require.NoError(t, err)

	require.Equal(t, link, paths.learn(run(link), file.Dev, file.Inode))
	assert.Equal(t, orig, paths.path(run(orig), file.Dev, file.Inode), "a program that is alive gets its own path")
	assert.Equal(t, orig, paths.path(0, file.Dev, file.Inode), "the cache holds the path that it learned last")
}

// A job can delete a program, and a new file can get its inode number. The
// kernel sends no second exec event for that inode, so a cached path counts
// only while the file at that path is the file of the key.
func TestExePathsDropAPathThatIsNotTheFile(t *testing.T) {
	tests := []struct {
		name   string
		change func(t *testing.T, path string)
		kept   bool
	}{
		{"the file is at the path", func(*testing.T, string) {}, true},
		{
			"the file is gone",
			func(t *testing.T, path string) { require.NoError(t, os.Remove(path)) },
			false,
		},
		{
			// The two files exist at one time, so they have two inodes.
			"another file is at the path",
			func(t *testing.T, path string) {
				other := path + ".new"
				require.NoError(t, os.WriteFile(other, []byte("new"), 0o755))
				require.NoError(t, os.Rename(other, path))
			},
			false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "program")
			require.NoError(t, os.WriteFile(path, []byte("old"), 0o755))
			file, err := statExecutable(path)
			require.NoError(t, err)
			key := bpf.EnforceExeKey{Dev: file.Dev, Ino: file.Inode}
			paths, err := newExePaths()
			require.NoError(t, err)
			paths.cache.Add(key, path)

			tc.change(t, path)

			want := ""
			if tc.kept {
				want = path
			}
			assert.Equal(t, want, paths.path(0, file.Dev, file.Inode), "without a process only the cache answers")
			assert.Equal(t, tc.kept, paths.cache.Contains(key))
		})
	}
}

func TestTraceExeReadsTheLinkWithoutARecord(t *testing.T) {
	exe, err := os.Readlink("/proc/self/exe")
	require.NoError(t, err)
	assert.Equal(t, exe, traceExe(Decision{PID: uint32(os.Getpid())}))
	assert.Empty(t, traceExe(Decision{PID: uint32(os.Getpid()), ExeInode: 1, ExeDev: 1}), "a record that does not match names nothing")
}

// On a file system that is not btrfs, stat(2) and the mount table agree,
// so the identity matches a plain stat. A btrfs host is where they differ,
// and this test cannot run there.
func TestIdentityAgreesWithStatOutsideBtrfs(t *testing.T) {
	var fs unix.Statfs_t
	require.NoError(t, unix.Statfs("/proc/self/exe", &fs))
	if fs.Type == unix.BTRFS_SUPER_MAGIC {
		t.Skip("btrfs reports the subvolume device from stat")
	}
	var st unix.Stat_t
	require.NoError(t, unix.Stat("/proc/self/exe", &st))
	id := selfIdentity(t)
	assert.Equal(t, mkdev(unix.Major(st.Dev), unix.Minor(st.Dev)), id.Dev)
	assert.Equal(t, st.Ino, id.Inode)
	assert.True(t, id.Regular)
}

func TestMountDeviceFrom(t *testing.T) {
	// A btrfs root. stat reports 0:38 for a file on the subvolume, and the
	// super block is 0:35.
	mountinfo := strings.Join([]string{
		"22 1 0:35 /root / rw,relatime shared:1 - btrfs /dev/vda2 rw,compress=zstd:1,subvol=/root",
		"28 22 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=4k",
		"41 22 254:1 / /boot rw,relatime shared:3 - ext4 /dev/vda1 rw",
	}, "\n")

	dev, err := mountDeviceFrom(strings.NewReader(mountinfo), 22)
	require.NoError(t, err)
	assert.Equal(t, mkdev(0, 35), dev)

	dev, err = mountDeviceFrom(strings.NewReader(mountinfo), 41)
	require.NoError(t, err)
	assert.Equal(t, mkdev(254, 1), dev)

	_, err = mountDeviceFrom(strings.NewReader(mountinfo), 99)
	assert.Error(t, err, "a mount that is not listed is an error, not a zero device")
}
