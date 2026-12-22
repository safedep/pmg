//go:build linux

package netenforce

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/safedep/pmg/internal/netenforce/bpf"
	"golang.org/x/sys/unix"
)

// fileIdentity is a file as the BPF programs see it, by the super block's
// device and the inode.
type fileIdentity struct {
	Dev     uint64
	Inode   uint64
	Regular bool
}

// identify returns the identity of an open file. stat(2) reports the file
// system's own device number. On btrfs that is the anonymous device of
// the subvolume, not the s_dev of the super block the BPF programs read,
// so the kernel's mount table is asked for the super block's device.
func identify(fd int) (fileIdentity, error) {
	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID, &stx); err != nil {
		return fileIdentity{}, err
	}
	id := fileIdentity{
		Dev:     mkdev(stx.Dev_major, stx.Dev_minor),
		Inode:   stx.Ino,
		Regular: stx.Mode&unix.S_IFMT == unix.S_IFREG,
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return id, nil
	}
	dev, err := mountDevice(stx.Mnt_id)
	if err != nil {
		return fileIdentity{}, err
	}
	id.Dev = dev
	return id, nil
}

func mountDevice(mountID uint64) (uint64, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	return mountDeviceFrom(f, mountID)
}

// mountDeviceFrom reads the super block's major:minor of one mount from
// mountinfo, whose fields are "id parent major:minor root mountpoint ...".
func mountDeviceFrom(r io.Reader, mountID uint64) (uint64, error) {
	want := strconv.FormatUint(mountID, 10)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || fields[0] != want {
			continue
		}
		major, minor, ok := strings.Cut(fields[2], ":")
		if !ok {
			break
		}
		maj, err := strconv.ParseUint(major, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("enforce: mountinfo device %q: %w", fields[2], err)
		}
		min, err := strconv.ParseUint(minor, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("enforce: mountinfo device %q: %w", fields[2], err)
		}
		return mkdev(uint32(maj), uint32(min)), nil
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("enforce: mount %d is not in mountinfo", mountID)
}

// mkdev is the kernel's MKDEV, major << 20 | minor, the encoding of s_dev.
func mkdev(major, minor uint32) uint64 {
	return uint64(major)<<20 | uint64(minor)
}

func procExe(tgid uint32) string {
	return "/proc/" + strconv.FormatUint(uint64(tgid), 10) + "/exe"
}

// exePath names the executable of a process, when it is still the file
// the kernel saw at connect. A process can exec another binary after it
// connected, or exit and leave its pid to another process, so the path
// counts only when the file's identity matches the kernel's record. The
// link is opened once, so the check and the read see the same file. It is
// "" for a process outside the daemon's PID namespace. The comm still
// names it then.
func exePath(tgid uint32, dev, ino uint64) string {
	if tgid == 0 || ino == 0 {
		return ""
	}
	fd, err := unix.Open(procExe(tgid), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = unix.Close(fd) }()
	if !isFile(fd, dev, ino) {
		return ""
	}
	exe, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return ""
	}
	return exe
}

// isFile reports whether the open file has the device and inode that the
// kernel recorded.
func isFile(fd int, dev, ino uint64) bool {
	id, err := identify(fd)
	return err == nil && id.Dev == dev && id.Inode == ino
}

const exePathCacheSize = 8192

// exePaths maps the device and inode of an executable to its path, so the
// daemon can name a program after its process exited. A cache that drops
// the entry that was idle for the longest time still learns new programs
// when the daemon runs for days.
//
// A new file can get the inode number of a deleted executable, and the
// kernel sends no second exec event for that device and inode. So path
// returns a cached path only while the file at that path has the device
// and inode of the key. The daemon opens the path in its own mount
// namespace. A program that exited in a container with another root
// file system gets no path.
//
// A hard link gives two paths to one file. The cache holds the path that
// it learned last, so a program that exited can get the other name. Both
// names are the same file.
type exePaths struct {
	cache *lru.Cache[bpf.EnforceExeKey, string]
}

func newExePaths() (*exePaths, error) {
	cache, err := lru.New[bpf.EnforceExeKey, string](exePathCacheSize)
	if err != nil {
		return nil, fmt.Errorf("enforce: create the executable path cache: %w", err)
	}
	return &exePaths{cache: cache}, nil
}

// learn caches the path of the executable when the process still runs it.
func (p *exePaths) learn(tgid uint32, dev, ino uint64) string {
	exe := exePath(tgid, dev, ino)
	if exe != "" {
		p.cache.Add(bpf.EnforceExeKey{Dev: dev, Ino: ino}, exe)
	}
	return exe
}

// path asks the process for its path. It uses the cache only when the
// process gives no path, so a program that is alive never gets the path of
// another program. It drops a cached path whose file is gone or is another
// file, because no path is better than a wrong path.
func (p *exePaths) path(tgid uint32, dev, ino uint64) string {
	if exe := p.learn(tgid, dev, ino); exe != "" {
		return exe
	}
	key := bpf.EnforceExeKey{Dev: dev, Ino: ino}
	exe, ok := p.cache.Get(key)
	if !ok {
		return ""
	}
	fd, err := unix.Open(exe, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err == nil {
		defer func() { _ = unix.Close(fd) }()
		if isFile(fd, dev, ino) {
			return exe
		}
	}
	p.cache.Remove(key)
	return ""
}

// traceExe names the executable for the decision trace. A decision the
// kernel took before it read the executable has no record to check, and
// the trace still wants the name, so it reads the link as is.
func traceExe(d Decision) string {
	if d.ExeInode != 0 {
		return exePath(d.PID, d.ExeDev, d.ExeInode)
	}
	exe, err := os.Readlink(procExe(d.PID))
	if err != nil {
		return ""
	}
	return exe
}
